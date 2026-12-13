"""Bounded session broker. Metadata may return; secrets never cross the client socket."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import ctypes
import fcntl
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import socket
import stat
import tempfile
import threading
import time

from .browser import BridgeError
from .clipboard import copy_secret
from .extension import data_dir
from .performance import format_log_event, performance_event
from .screen import LockMonitor
from .session import CredentialLookupError, PasswordSession
from .aliases import AliasStore
from .protocol import (FEATURES, MAX_PACKET, PROTOCOL, validate_catalog, validate_copy,
                       validate_login, validate_select, validate_warm)


DEFAULT_IDLE = 1800
MAX_LIFETIME = 1800
CATALOG_TTL = MAX_LIFETIME


class SessionExpired(BridgeError):
    pass


class RequestCancelled(BridgeError):
    pass


class WarmSessionRequestCancelled(RequestCancelled):
    """A stale prefix query ended after producing a reusable browser session."""


class SessionManager:
    def __init__(self, monitor, session_factory=PasswordSession, copier=copy_secret,
                 clock=time.monotonic, wall_clock=time.time, idle=DEFAULT_IDLE, maximum=MAX_LIFETIME,
                 log=lambda event: None, alias_store=None, ui_factory=None, perf_clock=time.perf_counter):
        self.monitor, self.factory, self.copier = monitor, session_factory, copier
        self.clock, self.wall = clock, wall_clock
        self.idle, self.maximum = idle, maximum
        self.started = self.last_activity = self.last_tick = self.last_poke = clock()
        self.last_wall = wall_clock()
        self.session = None
        self.busy = False
        self.expired = False
        self.cancelled = threading.Event()
        self.request_cancelled = threading.Event()
        self.starting_session = False
        self.catalog_pairing_committed = False
        self.prewarmed_unpaired = False
        self.log = log
        self.perf_clock = perf_clock
        self.alias_store = alias_store
        self.ui_factory = ui_factory
        self.password_cache = {}
        self.copy_cache = {}
        self.catalog_cache = {}

    def clear_cache(self):
        self.password_cache.clear()
        self.copy_cache.clear()
        self.catalog_cache.clear()

    def record_performance(self, phase, started):
        self.log(performance_event(phase, started, self.perf_clock))

    def cache_session_valid(self):
        """A cache hit must honor Apple invalidation before the next idle tick."""
        self.guard()
        if self.session is not None and self.session.state().get('paired'):
            self.guard()
            return True
        self.clear_cache()
        return False

    def get_cached_password(self, domain, identity):
        from .accounts import Account, identity_key
        key = (domain, identity_key(identity))
        if key not in self.password_cache or not self.cache_session_valid():
            return None
        return Account(dict(identity), self.password_cache[key])

    def put_cached_password(self, domain, account):
        from .accounts import identity_key
        if account.kind == 'password' and account.value and not account.duplicate:
            self.password_cache[domain, identity_key(account.identity)] = account.value

    def drop_cached_password(self, domain, identity):
        from .accounts import identity_key
        self.password_cache.pop((domain, identity_key(identity)), None)

    def _prune_passwords(self, domain, accounts):
        """A newer full catalog supersedes stale or ambiguous alias bindings."""
        from .accounts import identity_key
        if self.password_cache:
            unique = {identity_key(item.identity) for item in accounts if not item.duplicate}
            for key in list(self.password_cache):
                if key[0] == domain and key[1] not in unique:
                    del self.password_cache[key]
        # The legacy copy endpoint has no identity to revalidate.
        for key in list(self.copy_cache):
            if key[0] == domain:
                del self.copy_cache[key]

    def start_session(self, domain='', username='', mode='password_list'):
        if self.session is None:
            self.clear_cache()
            started = self.perf_clock()
            candidate = self.factory(domain, username, mode, guard=self.guard)
            self.starting_session = True
            try:
                candidate.__enter__()
                self.session = candidate
                self.prewarmed_unpaired = True
                if self.request_cancelled.is_set():
                    # Alfred starts a query as soon as a short prefix is typed.
                    # Finish the one expensive browser startup, but do not pair or
                    # query that stale prefix. The newest rerun can reuse the browser.
                    candidate.clear_scope()
                    self.last_poke = self.clock()  # give Alfred's 0.5s rerun a warm-session grace period
                    raise WarmSessionRequestCancelled('Alfred 搜索内容已更新。')
            finally:
                self.starting_session = False
                self.record_performance('browser_startup', started)
            return True
        return False

    def ensure_session(self, domain, username, mode, complete_catalog_pairing=False):
        self.start_session(domain, username, mode)
        self.session.set_scope(domain, username, mode)
        paired_now = False
        if not self.session.state().get('paired'):
            self.clear_cache()
            self.log('pair_requested')
            started = self.perf_clock()
            if complete_catalog_pairing:
                # Once the user is entering Apple's PIN, finish this metadata
                # lookup even if Alfred replaces its Script Filter process.
                # The result remains secret-free and is cached for the rerun.
                self.catalog_pairing_committed = True
            try:
                self.session.pair()
                paired_now = True
            finally:
                self.record_performance('pairing', started)
            self.prewarmed_unpaired = False
            self.log('paired')
        return paired_now

    def guard(self):
        now, wall = self.clock(), self.wall()
        reason = None
        if (self.request_cancelled.is_set() and not self.starting_session and
                not self.catalog_pairing_committed):
            raise RequestCancelled('Alfred 搜索内容已更新。')
        if self.cancelled.is_set():
            reason = 'manual_lock'
        elif self.monitor.blocked():
            reason = 'screen_locked'
        elif now - self.started >= self.maximum:
            reason = 'maximum_lifetime'
        elif now - self.last_tick > 15 or wall - self.last_wall > 15 or wall < self.last_wall - 5:
            reason = 'sleep_or_clock_gap'
        elif not self.busy and now - self.last_activity >= self.idle:
            reason = 'idle_expired'
        self.last_tick, self.last_wall = now, wall
        if reason:
            if not self.expired:
                self.log(reason)
            self.expired = True
            raise SessionExpired('会话已锁定或超时，请解锁后重新运行复制命令。')

    def close_session(self):
        self.clear_cache()
        owned, self.session = self.session, None
        self.prewarmed_unpaired = False
        if owned:
            owned.__exit__(None, None, None)

    def tick(self):
        try:
            self.guard()
        except SessionExpired:
            self.close_session()
            raise
        if self.session and self.clock() - self.last_poke >= 2:
            self.last_poke = self.clock()
            try:
                state = self.session.state()
                reusable_prewarm = (self.prewarmed_unpaired and
                                    state.get('nativeReady', True))
                if not state.get('paired') and not reusable_prewarm:
                    self.close_session()
                    self.log('apple_session_expired')
            except SessionExpired:
                raise
            except Exception:
                self.close_session()
                self.log('browser_disconnected')

    def warm(self, request):
        request = validate_warm(request)
        self.guard()
        self.busy = True
        created = False
        try:
            created = self.start_session()
            if created:
                self.idle = request['idle_seconds']
            self.session.clear_scope()
            if created:
                self.log('prewarmed')
            return {'ok': True, 'message': '浏览器已预热；首次读取时仍需 Apple 配对。'}
        except BaseException:
            self.close_session()
            raise
        finally:
            if created:
                self.last_activity = self.clock()
            self.busy = False

    def copy(self, request):
        request = validate_copy(request)
        self.guard()
        self.busy = True
        self.idle = request['idle_seconds']
        value = None
        try:
            cache_key = (request['domain'], request['username'])
            if (request['mode'] == 'password' and cache_key in self.copy_cache and
                    self.cache_session_valid()):
                value = self.copy_cache[cache_key]
                self.copier(value, request['clear_after'])
                self.guard()
                self.log('password_cache_hit')
                self.log('copied')
                return {'ok': True, 'message': '密码已复制。'}
            self.ensure_session(request['domain'], request['username'], request['mode'])
            self.guard()
            value = self.session.read(request['mode'])
            self.guard()  # a lock arriving during the read must prevent clipboard delivery
            if request['mode'] == 'password':
                self.copy_cache[cache_key] = value
            self.copier(value, request['clear_after'])
            self.guard()
            self.log('copied')
            return {'ok': True, 'message': ('密码' if request['mode'] == 'password' else '验证码') + '已复制。'}
        except CredentialLookupError:
            raise  # keep pairing when the user only needs to refine the username
        except BaseException:
            self.close_session()
            raise
        finally:
            value = None
            try:
                if self.session:
                    self.session.clear_scope()
            except Exception:
                self.close_session()
            self.last_activity = self.clock()
            self.busy = False

    def _metadata_accounts(self, domain, kind):
        from .accounts import account_list
        mode = kind + '_list'
        paired_now = self.ensure_session(
            domain, '', mode, complete_catalog_pairing=True)
        started = self.perf_clock()
        try:
            self.guard()
            self.log(kind + '_metadata_requested')
            accounts = account_list(
                self.session.entries(mode), kind, domain, metadata_only=True)
            return accounts, paired_now
        finally:
            self.record_performance(kind + '_metadata', started)
            if self.session:
                self.session.clear_scope()

    @staticmethod
    def _public_accounts(accounts):
        return [{'identity': dict(account.identity), 'duplicate': account.duplicate,
                 'has_otp': account.has_otp} for account in accounts]

    def _metadata_catalog(self, domain):
        """Fetch password and OTP metadata together; use one parallel worker turn on real sessions."""
        from .accounts import account_list
        from .session import decode_entries
        self.start_session(domain, '', 'catalog')
        if (isinstance(self.session, PasswordSession) and
                type(self.session).entries is PasswordSession.entries):
            paired_now = False
            batch = None
            if not self.prewarmed_unpaired:
                started = self.perf_clock()
                self.guard()
                try:
                    fast = self.session.catalog_fast(domain)
                except BaseException:
                    self.record_performance('metadata_batch', started)
                    raise
                if isinstance(fast, dict) and fast.get('paired'):
                    self.log('password_metadata_requested')
                    self.log('otp_metadata_requested')
                    self.record_performance('metadata_batch', started)
                    batch = fast
            if batch is None:
                paired_now = self.ensure_session(
                    domain, '', 'catalog', complete_catalog_pairing=True)
                started = self.perf_clock()
                try:
                    self.guard()
                    self.log('password_metadata_requested')
                    self.log('otp_metadata_requested')
                    batch = self.session.catalog_queries()
                finally:
                    self.record_performance('metadata_batch', started)
                    if self.session:
                        self.session.clear_scope()
            if not isinstance(batch, dict) or not {'password', 'otp'} <= batch.keys():
                raise BridgeError('账号列表批量响应格式无效。')
            # Worker timings measure each concurrent request independently;
            # the batch wall time must not be attributed to both requests.
            timings = batch.get('timings', {})
            if isinstance(timings, dict):
                for phase in ('password_metadata', 'otp_metadata'):
                    duration = timings.get(phase)
                    if type(duration) is int and 0 <= duration <= MAX_LIFETIME * 1000:
                        self.log(f'perf|{phase}|{duration}')
            pw_raw, otp_raw = batch['password'], batch['otp']
            pw_accounts = account_list(
                decode_entries(pw_raw), 'password', domain, metadata_only=True)
            otp_data = otp_raw.get('data') if isinstance(otp_raw, dict) else None
            otp_status = (otp_data.get('STATUS', otp_raw.get('status'))
                          if isinstance(otp_data, dict) else
                          otp_raw.get('status') if isinstance(otp_raw, dict) else None)
            if otp_status == 9:
                decode_entries(otp_raw)
            try:
                otp_accounts = account_list(
                    decode_entries(otp_raw), 'otp', domain, metadata_only=True)
                otp_known = True
            except BridgeError:
                self.log('otp_metadata_unavailable')
                otp_accounts = []
                otp_known = False
            return pw_accounts, otp_accounts, otp_known, paired_now

        pw_accounts, paired_now = self._metadata_accounts(domain, 'password')
        try:
            otp_accounts, otp_paired = self._metadata_accounts(domain, 'otp')
            paired_now |= otp_paired
            otp_known = True
        except (RequestCancelled, SessionExpired):
            raise
        except BridgeError:
            if not self.cache_session_valid():
                raise
            self.log('otp_metadata_unavailable')
            otp_accounts = []
            otp_known = False
        return pw_accounts, otp_accounts, otp_known, paired_now

    def store_otp_catalog(self, domain, codes):
        """Update both listings after a full site lookup, including recovery."""
        otp = (self.clock(), 'otp', codes, bool(codes))
        self.catalog_cache[domain, 'otp'] = otp
        cached = self.catalog_cache.get((domain, 'password'))
        if cached is None:
            return
        stamp, mode, accounts, _ = cached
        if mode == 'otp' or not accounts:
            self.catalog_cache[domain, 'password'] = otp if codes else (stamp, 'password', [], False)
            return
        # A matching username makes the action available. Site/factor checks
        # are still mandatory in fresh_code before any code can be copied.
        users = {code.username for code in codes}
        for account in accounts:
            account.has_otp = account.username in users
        self.catalog_cache[domain, 'password'] = (stamp, 'password', accounts, bool(codes))

    def catalog(self, request):
        request = validate_catalog(request)
        self.guard()
        self.busy = True
        self.idle = request['idle_seconds']
        started = self.perf_clock()
        warm_cancel = False
        used_scope = False
        paired_now = False
        self.catalog_pairing_committed = False
        try:
            domain = request['domain']
            key = (domain, request['mode'])
            cached = self.catalog_cache.get(key)
            if (cached and self.clock() - cached[0] <= CATALOG_TTL and
                    self.cache_session_valid()):
                self.log('catalog_cache_hit')
            elif request['mode'] == 'otp':
                used_scope = True
                codes, paired_now = self._metadata_accounts(domain, 'otp')
                used_scope = False
                self.store_otp_catalog(domain, codes)
            else:
                used_scope = True
                passwords, codes, known, paired_now = self._metadata_catalog(domain)
                used_scope = False
                self._prune_passwords(domain, passwords)
                # Unknown OTP presence keeps the lookup action available. Only
                # a confirmed nonempty OTP-only list should switch the mode.
                self.catalog_cache[key] = (self.clock(), 'password', passwords, True)
                if known:
                    self.store_otp_catalog(domain, codes)
                else:
                    self.catalog_cache.pop((domain, 'otp'), None)
            _, mode, accounts, site_has_otp = self.catalog_cache[key]
            return {'ok': True, 'mode': mode, 'accounts': self._public_accounts(accounts),
                    'fallback': request['mode'] == 'password' and mode == 'otp',
                    'has_otp': site_has_otp,
                    'paired_now': paired_now}
        except WarmSessionRequestCancelled:
            warm_cancel = True
            raise
        except RequestCancelled:
            # A replaced Alfred query must not discard an otherwise valid
            # paired browser. The next Script Filter run can reuse it.
            raise
        except BaseException:
            self.close_session()
            raise
        finally:
            self.record_performance('catalog_total', started)
            try:
                if self.session and used_scope and not warm_cancel:
                    self.session.clear_scope()
            except Exception:
                self.close_session()
            self.catalog_pairing_committed = False
            self.last_activity = self.clock()
            self.busy = False

    def select(self, request):
        from .login_flow import LoginFlow
        request = validate_select(request)
        self.guard()
        self.busy = True
        self.idle = request['idle_seconds']
        try:
            flow_request = {
                'op': 'login', 'domain': request['domain'],
                'username': request['identity']['username'], 'alias': '', 'save_alias': '',
                'clear_after': request['clear_after'], 'idle_seconds': request['idle_seconds'],
                'display': request['display'], 'display_seconds': request['display_seconds'],
            }
            store = self.alias_store or AliasStore()
            flow = LoginFlow(self, store, flow_request)
            if self.ui_factory:
                flow.ui = self.ui_factory(self, flow)
            return (flow.copy_selected_otp(request['identity']) if request['op'] == 'select_otp'
                    else flow.run_selected(request['identity']))
        except CredentialLookupError:
            raise
        except BaseException:
            self.close_session()
            raise
        finally:
            try:
                if self.session:
                    self.session.clear_scope()
            except Exception:
                self.close_session()
            self.last_activity = self.clock()
            self.busy = False

    def login(self, request):
        from .login_flow import LoginFlow
        request = validate_login(request)
        self.guard()
        self.busy = True
        self.idle = request['idle_seconds']
        try:
            store = self.alias_store or AliasStore()
            flow = LoginFlow(self, store, request)
            if self.ui_factory:
                flow.ui = self.ui_factory(self, flow)
            return flow.run()
        except CredentialLookupError:
            raise
        except BaseException:
            self.close_session()
            raise
        finally:
            try:
                if self.session:
                    self.session.clear_scope()
            except Exception:
                self.close_session()
            self.last_activity = self.clock()
            self.busy = False


def peer_uid(connection):
    libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
    libc.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if libc.getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        raise BridgeError('无法验证本地连接身份。')
    return uid.value


def read_message(connection):
    connection.settimeout(0.25)
    data, deadline = b'', time.monotonic() + 2
    while b'\n' not in data and time.monotonic() < deadline:
        try:
            part = connection.recv(min(4096, MAX_PACKET + 1 - len(data)))
        except socket.timeout:
            continue
        if not part:
            break
        data += part
        if len(data) > MAX_PACKET:
            raise BridgeError('本地请求过大。')
    if b'\n' not in data:
        raise BridgeError('本地请求不完整。')
    message = json.loads(data.split(b'\n', 1)[0])
    if not isinstance(message, dict):
        raise BridgeError('本地请求格式无效。')
    return message


def authorize(message, token, uid):
    if uid != os.geteuid() or type(message.get('v')) is not int or message['v'] != PROTOCOL:
        raise BridgeError('本地请求未通过身份检查。')
    presented = message.get('token')
    if (not isinstance(presented, str) or not presented.isascii() or len(presented) != 64 or
            not hmac.compare_digest(presented, token)):
        raise BridgeError('本地请求未通过身份检查。')
    return {k: v for k, v in message.items() if k not in ('token', 'v')}


def send_result(connection, result):
    try:
        connection.settimeout(1)
        connection.sendall(json.dumps(result, ensure_ascii=False, separators=(',', ':')).encode() + b'\n')
        return True
    except OSError:
        return False
    finally:
        connection.close()


def metadata_write(root, token):
    fd, temporary = tempfile.mkstemp(prefix='session-meta-', dir=str(root))
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump({'v': PROTOCOL, 'pid': os.getpid(), 'token': token,
                       **dict.fromkeys(FEATURES, True)}, stream)
        os.replace(temporary, root / 'session.json')
    finally:
        Path(temporary).unlink(missing_ok=True)


class EventLogger:
    """One private append descriptor per broker, one unbuffered write per event."""

    def __init__(self, root):
        self.fd = None
        path = root / 'session.log'
        try:
            if path.exists() and path.lstat().st_size > 65536:
                os.replace(path, root / 'session.log.1')
            self.fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                              os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            if not stat.S_ISREG(os.fstat(self.fd).st_mode):
                self.close()
        except OSError:
            self.close()

    def __call__(self, event):
        payload = format_log_event(event)
        if payload is None or self.fd is None:
            return
        with contextlib.suppress(OSError):
            os.write(self.fd, f'{int(time.time())} {payload}\n'.encode('ascii'))

    def close(self):
        if self.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = None


def perform(manager, request):
    started = manager.perf_clock()
    try:
        operations = {'warm': manager.warm, 'copy': manager.copy, 'login': manager.login,
                      'catalog': manager.catalog, 'select': manager.select, 'select_otp': manager.select}
        operation = operations.get(request.get('op'))
        if operation is None:
            raise BridgeError('不支持的会话操作。')
        return operation(request)
    except BridgeError as error:
        return {'ok': False, 'message': str(error)}
    except Exception:
        manager.log('request_failed')
        return {'ok': False, 'message': '复制失败，原始响应未输出。请重试。'}
    finally:
        manager.record_performance('request_total', started)


def serve(root=None, monitor_factory=LockMonitor, session_factory=PasswordSession,
          copier=copy_secret, ready=None, ui_factory=None):
    serve_started = time.perf_counter()
    root = Path(root) if root is not None else data_dir()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    lock = os.open(root / 'session.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(lock)
        return 0
    listener = monitor = manager = executor = future = pending = active_operation = None
    completion = None
    socket_path = root / 'session.sock'
    owned_socket = False
    log = EventLogger(root)
    try:
        monitor = monitor_factory()
        manager = SessionManager(monitor, session_factory, copier, log=log,
                                 alias_store=AliasStore(root), ui_factory=ui_factory)
        manager.guard()
        if socket_path.exists():
            if not stat.S_ISSOCK(socket_path.lstat().st_mode):
                raise BridgeError('会话地址被其他文件占用。')
            socket_path.unlink()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        socket_path.chmod(0o600)
        owned_socket = True
        listener.listen(4)
        token = secrets.token_hex(32)
        metadata_write(root, token)
        executor = ThreadPoolExecutor(max_workers=1)
        # One worker, one outstanding request. Only a wakeup byte crosses this
        # private pipe. The listener thread still owns replies and stop/status.
        completion = os.pipe()
        log('started')
        log(performance_event('broker_startup', serve_started))
        if ready:
            ready.set()
        while True:
            if future is None:
                manager.tick()
            if manager.cancelled.is_set() or manager.expired:
                break
            # Retain the safety heartbeat, but never wait for its next tick to
            # deliver a completed request. Free the slot before accepting more.
            readers = [listener, completion[0]]
            if pending is not None and not manager.request_cancelled.is_set():
                readers.append(pending)
            readable = select.select(readers, [], [], 0.1)[0]
            if completion[0] in readable:
                os.read(completion[0], 1)
                result = future.result()
                delivered = send_result(pending, result)
                if active_operation == 'catalog' and delivered and result.get('ok'):
                    manager.record_performance('catalog_reply', submitted)
                result = None
                pending = future = active_operation = None
                manager.request_cancelled.clear()
                continue
            if pending in readable:
                # One request per connection. EOF (Alfred replaced the filter)
                # or extra input cancels it. Never poll a disconnected socket.
                manager.request_cancelled.set()
            if listener not in readable:
                continue
            connection, _ = listener.accept()
            try:
                request = authorize(read_message(connection), token, peer_uid(connection))
                if request == {'op': 'stop'}:
                    manager.cancelled.set()
                    send_result(connection, {'ok': True, 'message': '正在关闭会话。'})
                elif request == {'op': 'status'}:
                    send_result(connection, {'ok': True, 'active': manager.session is not None,
                                             'busy': future is not None,
                                             'idle_remaining': max(0, int(manager.idle - (manager.clock() - manager.last_activity)))})
                elif request.get('op') in ('warm', 'copy', 'login', 'catalog', 'select', 'select_otp'):
                    validators = {'copy': validate_copy, 'login': validate_login,
                                  'catalog': validate_catalog, 'select': validate_select, 'select_otp': validate_select,
                                  'warm': validate_warm}
                    request = validators[request['op']](request)
                    if future is not None:
                        if active_operation == request['op'] == 'catalog':
                            send_result(connection, {'ok': False, 'catalog_busy': True,
                                                     'message': '正在更新账号列表…'})
                            continue
                        if active_operation == 'warm':
                            if request['op'] == 'warm':
                                send_result(connection, {'ok': True, 'message': '浏览器正在预热。'})
                            else:
                                send_result(connection, {'ok': False, 'message': '浏览器正在预热，请稍候。',
                                                         'warming': True})
                            continue
                        raise BridgeError('已有复制操作进行中，请完成或取消配对后重试。')
                    manager.request_cancelled.clear()
                    pending = connection
                    active_operation = request['op']
                    submitted = manager.perf_clock()
                    future = executor.submit(perform, manager, request)
                    future.add_done_callback(lambda _: os.write(completion[1], b'\0'))
                else:
                    raise BridgeError('不支持的会话操作。')
            except BridgeError as error:
                send_result(connection, {'ok': False, 'message': str(error)})
            except Exception:
                send_result(connection, {'ok': False, 'message': '本地请求无效。'})
    except SessionExpired:
        pass
    except Exception:
        log('startup_or_service_failed')
        return 1
    finally:
        if manager:
            manager.cancelled.set()
        if listener:
            listener.close()
        if executor:
            executor.shutdown(wait=True)
        if completion:
            for fd in completion:
                os.close(fd)
        if pending:
            send_result(pending, {'ok': False, 'message': '会话已关闭。'})
        if manager:
            with contextlib.suppress(Exception):
                manager.close_session()
        if monitor:
            with contextlib.suppress(Exception):
                monitor.close()
        if owned_socket:
            socket_path.unlink(missing_ok=True)
            (root / 'session.json').unlink(missing_ok=True)
        log('stopped')
        log.close()
        os.close(lock)
    return 0
