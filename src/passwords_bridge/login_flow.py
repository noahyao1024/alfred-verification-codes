"""Account picker -> password -> optional fresh OTP, entirely inside the broker."""

from .accounts import Account, account_list, otp_matches, resolve_identity, resolve_otp_metadata, same_site
from .aliases import AliasExists, alias_name
from .browser import BridgeError
from .local_ui import LocalUI
from .session import CredentialLookupError


class LoginFlow:
    def __init__(self, manager, store, request, ui=None):
        self.manager, self.store, self.request = manager, store, request
        self.started = manager.perf_clock()
        self.ui = ui or LocalUI(manager.guard, self.keepalive)
        self.domain, self.username = request['domain'], request['username']
        self.binding = None
        if request['alias']:
            self.binding = store.get(request['alias'])
            self.domain = self.binding['domain']
            self.username = self.binding['identity']['username']
        self.did_password = self.did_otp = False

    def keepalive(self):
        if self.manager.session and not self.manager.session.state().get('paired'):
            raise BridgeError('Apple 配对已失效，请重新查询账号。')

    def fetch(self, kind, username=None):
        user = self.username if username is None else username
        self.manager.ensure_session(self.domain, user, kind)
        started = self.manager.perf_clock()
        try:
            self.manager.guard()
            events = {
                'password': 'password_requested',
                'password_list': 'password_metadata_requested',
                'otp': 'otp_requested',
                'otp_list': 'otp_metadata_requested',
            }
            self.manager.log(events[kind])
            base_kind = 'password' if kind == 'password_list' else ('otp' if kind == 'otp_list' else kind)
            return account_list(self.manager.session.entries(kind), base_kind,
                                self.domain, user, metadata_only=kind in ('password_list', 'otp_list'))
        finally:
            phase = {
                'password': 'password_value', 'password_list': 'password_metadata',
                'otp': 'otp_value', 'otp_list': 'otp_metadata',
            }[kind]
            self.manager.record_performance(phase, started)
            self.manager.session.clear_scope()

    def load_password(self, identity, force_refresh=False):
        if force_refresh:
            self.manager.drop_cached_password(self.domain, identity)
        else:
            cached = self.manager.get_cached_password(self.domain, identity)
            if cached is not None:
                self.manager.log('password_cache_hit')
                return cached
        resolved = resolve_identity(self.fetch('password', identity['username']), identity)
        self.manager.put_cached_password(self.domain, resolved)
        return resolved

    def save_alias(self, account, name=''):
        if account.duplicate:
            raise CredentialLookupError('同名重复记录不能绑定稳定别名，请先在「密码」App 中区分。')
        if not name:
            name = self.ui.text('设置别名', '输入简短别名，例如 gh-work。以后输入 pass gh-work 即可使用。')
        if name is None:
            return False
        name = alias_name(name)
        binding = {'domain': self.domain, 'identity': account.identity}
        try:
            self.store.put(name, binding)
        except AliasExists:
            if not self.ui.confirm('更新已有别名？', name + ' 将绑定：\n' + account.label + '\n' + account.username):
                return False
            self.store.put(name, binding, replace=True)
        self.manager.log('alias_saved')
        return True

    def copy(self, account):
        if not account.value:
            raise CredentialLookupError('账号值尚未读取，未修改剪贴板。')
        self.manager.guard()
        self.manager.copier(account.value, self.request['clear_after'])
        self.manager.guard()
        self.did_password |= account.kind == 'password'
        self.did_otp |= account.kind == 'otp'
        self.manager.log('copied_password' if account.kind == 'password' else 'copied_otp')

    def cached_otp_accounts(self):
        from .broker import CATALOG_TTL
        cached = self.manager.catalog_cache.get((self.domain, 'otp'))
        if (cached and self.manager.clock() - cached[0] <= CATALOG_TTL and
                self.manager.cache_session_valid()):
            return list(cached[2])
        return None

    def account_has_otp(self, primary):
        if primary.kind != 'password':
            return False
        codes = self.cached_otp_accounts()
        if codes is None:
            try:
                # This cache is keyed by domain, so populate it with the whole
                # website catalogue, never just the selected alias's username.
                codes = self.fetch('otp_list', '')
                self.manager.store_otp_catalog(self.domain, codes)
            except BridgeError:
                if not self.manager.cache_session_valid():
                    raise
                self.manager.log('otp_metadata_unavailable')
                return True
        return bool(otp_matches(primary, codes))

    def fresh_code(self, primary, identity=None):
        if identity is not None:
            return resolve_identity(self.fetch('otp', primary.username), identity)
        values_loaded = False
        cached = self.cached_otp_accounts()
        if cached is not None:
            codes = [item for item in cached if not primary.username or item.username == primary.username]
        else:
            try:
                codes = self.fetch('otp_list', primary.username)
            except BridgeError:
                # A cancelled PIN or expired pairing is not a metadata error.
                if not self.manager.cache_session_valid():
                    raise
                self.manager.log('otp_metadata_unavailable')
                # Compatibility fallback is allowed only after the user explicitly
                # requests an OTP, never while they are merely choosing a password.
                codes, values_loaded = self.fetch('otp', primary.username), True
        matches = otp_matches(primary, codes) if primary.kind == 'password' else codes
        if not matches:
            raise CredentialLookupError('这个账号没有可用验证码。')
        exact_site = len(matches) == 1 and same_site(primary, matches[0])
        # The OTP button already confirms a single exact match. Broader domains
        # or multiple factors require their own explicit selection.
        selected = matches[0] if exact_site and not matches[0].duplicate else self.ui.choose(
            matches, '选择验证码', '核对网站和用户名；确认后复制当前验证码。')
        if selected is None:
            return None
        if values_loaded and exact_site and not selected.duplicate:
            return selected  # already fresh, and no picker delay occurred
        # Selection uses metadata only. Read the secret once, after confirmation.
        return resolve_otp_metadata(self.fetch('otp', primary.username), selected.identity)

    def run(self):
        # A bound alias already supplies exact metadata. Resolve its one secret
        # read directly instead of scanning either account catalogue first.
        if self.binding:
            identity = self.binding['identity']
            if identity['kind'] == 'otp':
                primary = resolve_otp_metadata(self.fetch('otp'), identity)
                return self.present(primary, False)
            return self.run_selected(identity)

        try:
            passwords = self.fetch('password_list')
        except BridgeError:
            if self.request['save_alias'] or not self.manager.cache_session_valid():
                raise
            self.manager.log('password_metadata_unavailable')
            passwords = self.fetch('password')
        codes, otp_unknown = [], bool(passwords)
        if not passwords:
            try:
                codes = self.fetch('otp_list')
            except BridgeError:
                if self.request['save_alias'] or not self.manager.cache_session_valid():
                    raise
                self.manager.log('otp_metadata_unavailable')
                codes = self.fetch('otp')
            otp_unknown = False
        accounts = passwords or codes
        if not accounts:
            raise CredentialLookupError('这个网站没有匹配的密码或验证码。')
        self.manager.record_performance('time_to_picker', self.started)
        picker_started = self.manager.perf_clock()
        try:
            primary = self.ui.choose(accounts, '选择账号', self.domain + ' · 可搜索用户名、名称或网站；优先复制密码。')
        finally:
            self.manager.record_performance('picker_interaction', picker_started)
        if primary is None:
            return {'ok': True, 'message': '已取消账号选择，未复制新内容。'}
        if primary.duplicate:
            raise CredentialLookupError('这些记录的可见标识完全相同，请先在「密码」App 中区分。')
        if self.request['save_alias']:
            saved = self.save_alias(primary, self.request['save_alias'])
            return {'ok': True, 'message': '别名已保存。' if saved else '已取消保存别名。'}
        if primary.kind == 'password':
            if primary.value:
                self.manager.put_cached_password(self.domain, primary)
            else:
                primary = self.load_password(primary.identity)
        elif primary.kind == 'otp':
            primary = resolve_otp_metadata(self.fetch('otp', primary.username), primary.identity)
        has_otp = primary.kind == 'password' and (otp_unknown or bool(otp_matches(primary, codes)))
        return self.present(primary, has_otp)

    def run_selected(self, identity):
        """Copy one exact Alfred result without opening another account picker."""
        if identity['kind'] == 'password':
            # Resolve optional display metadata before loading a password so a
            # re-pair during that lookup cannot carry an old secret across it.
            has_otp = self.request['display'] and self.account_has_otp(Account(identity, ''))
            return self.present(self.load_password(identity), has_otp)
        primary = resolve_otp_metadata(self.fetch('otp', identity['username']), identity)
        return self.present(primary, False)

    def copy_selected_otp(self, identity):
        """Copy a password row's matching OTP without reading/showing its password."""
        if identity['kind'] == 'otp':
            return self.run_selected(identity)
        code = self.fresh_code(Account(identity, ''))
        if code is None:
            return {'ok': True, 'message': '已取消验证码选择。'}
        self.copy(code)
        return {'ok': True, 'message': '验证码已复制。'}

    def present(self, primary, has_otp):
        current = primary
        self.copy(current)
        if current.kind == 'otp' or not self.request['display']:
            return {'ok': True, 'message': '验证码已复制。' if current.kind == 'otp' else '密码已复制。'}
        while True:
            action = self.ui.copied(current, current.value, has_otp,
                                    self.request['display'], self.request['display_seconds'],
                                    can_password=primary.kind == 'password' and current.kind == 'otp')
            if action in ('done', 'cancel', None):
                break
            try:
                if action == 'alias':
                    # Editing happens in Alfred's key-capable search field, not
                    # another osascript alert fighting for keyboard focus.
                    return {'ok': True, 'message': '',
                            'alias_target': {'domain': self.domain, 'identity': primary.identity}}
                if action == 'password' and primary.kind == 'password':
                    primary = self.load_password(primary.identity)
                    current = primary
                elif action == 'refresh_password' and primary.kind == 'password':
                    primary = self.load_password(primary.identity, force_refresh=True)
                    current = primary
                elif action == 'otp' and primary.kind == 'password':
                    selected = self.fresh_code(primary)
                    if selected is None:
                        continue
                    current = selected
                elif action == 'refresh' and current.kind == 'otp':
                    current = self.fresh_code(primary, current.identity)
                else:
                    raise BridgeError('不支持的窗口操作。')
                self.copy(current)
                if current.kind == 'otp':
                    return {'ok': True, 'message': '验证码已复制。'}
            except CredentialLookupError as error:
                self.ui.message('未复制验证码', str(error))
            except AliasExists as error:
                self.ui.message('别名未保存', str(error))
        message = '密码和验证码已分别复制。' if self.did_password and self.did_otp else ('密码已复制。' if self.did_password else '验证码已复制。')
        return {'ok': True, 'message': message}
