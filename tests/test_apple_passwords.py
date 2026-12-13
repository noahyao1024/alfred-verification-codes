import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("apple_passwords", ROOT / "src/apple-passwords.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
from passwords_bridge import clipboard, extension, session
from passwords_bridge.browser import BridgeError


class QueryTests(unittest.TestCase):
    def test_url_and_literal_username(self):
        self.assertEqual(app.parse_query("https://GitHub.com/login?a=b Jane Doe"), ("github.com", "Jane Doe"))
        self.assertEqual(app.parse_query("例子.测试 me@example.com"), ("xn--fsqu00a.xn--0zwm56d", "me@example.com"))
        self.assertEqual(app.parse_query("example.com --show $(echo literal)"), ("example.com", "--show $(echo literal)"))

    def test_bad_sites_fail_before_password_access(self):
        for query in ("", "--show", "https://user:secret@example.com", "file:///etc/passwd",
                      "https://", "example..com", "$(touch-x).com", "[broken"):
            with self.subTest(query=query), self.assertRaises(BridgeError):
                app.parse_query(query)

    def test_clear_delay_is_bounded(self):
        for value in ("-1", "NaN", "1.5", "90000"):
            with patch.dict(os.environ, {"CLEAR_CLIPBOARD_AFTER": value}), self.assertRaises(BridgeError):
                app.clear_seconds()

    def test_catalog_uses_one_keyword_path(self):
        self.assertEqual(app.catalog_query('github'), ('github.com', '', 'password'))
        self.assertEqual(app.catalog_query('github ali'), ('github.com', 'ali', 'password'))
        self.assertEqual(app.catalog_query('github.com ali'), ('github.com', 'ali', 'password'))
        self.assertEqual(app.catalog_query('https://github.com/login ali'), ('github.com', 'ali', 'password'))
        self.assertEqual(app.catalog_query('http://intranet ali'), ('intranet', 'ali', 'password'))
        self.assertEqual(app.catalog_query('codes github'), ('github.com', '', 'otp'))
        self.assertEqual(app.catalog_query('github 中文'), ('github.com', '中文', 'password'))
        self.assertIsNone(app.catalog_query('g'))

    def test_catalog_skips_non_ascii_and_non_website_tokens(self):
        for query in ('你好', '你好.com', 'https://例子.测试', 'hello!', 'foo_bar',
                      '--show', 'a', '🙂'):
            with self.subTest(query=query):
                self.assertIsNone(app.catalog_query(query))


class FrontendTests(unittest.TestCase):
    def test_no_secret_in_notification(self):
        for mode in ("password", "otp"):
            with patch.object(app, "request_copy", return_value={'ok': True, 'message': 'copied'}) as request, \
                 patch.dict(os.environ, {"CLEAR_CLIPBOARD_AFTER": "45", 'SESSION_IDLE_SECONDS': '300'}):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    status = app.main([mode, "example.com --show literal user"])
            self.assertEqual(status, 0)
            request.assert_called_once_with(mode, "example.com", "--show literal user", 45, 300)
            self.assertNotIn("FAKE-SECRET", output.getvalue())

    def test_unexpected_exception_text_is_not_forwarded(self):
        for error in (ValueError("FAKE-SECRET"), RuntimeError("FAKE-SECRET")):
            with patch.object(app, "request_copy", side_effect=error):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    status = app.main(["password", "example.com"])
            self.assertEqual(status, 1)
            self.assertNotIn("FAKE-SECRET", output.getvalue())

    def test_setup_does_not_pair_or_read_credentials(self):
        with patch.object(app, "setup") as prepare, patch.object(app, "request_copy") as read:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(app.main(["pair"]), 0)
            prepare.assert_called_once()
            read.assert_not_called()

    def test_invalid_mode_never_starts_session(self):
        with patch.object(app, "request_copy") as read, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app.main(["save", "example.com"]), 1)
            read.assert_not_called()

    def test_manual_lock_does_not_start_or_read_a_session(self):
        with patch.object(app, 'lock_session', return_value={'ok': True, 'message': 'locked'}) as lock, \
             patch.object(app, 'AliasEditor'), \
             patch.object(app, 'request_copy') as copy, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(app.main(['lock']), 0)
            lock.assert_called_once()
            copy.assert_not_called()

    def test_opening_empty_pass_menu_starts_nonblocking_prewarm(self):
        menu = {'items': [{'title': 'ready', 'valid': False}]}
        output = io.StringIO()
        with patch.object(app, 'start_prewarm') as warm, \
             patch.object(app, 'direct_menu', return_value=menu) as direct, \
             contextlib.redirect_stdout(output):
            self.assertEqual(app.main(['--menu', '']), 0)
        warm.assert_called_once_with()
        direct.assert_called_once_with('')
        self.assertEqual(json.loads(output.getvalue()), menu)

    def test_internal_warm_command_uses_configured_idle_limit(self):
        with patch.object(app, 'request_warm', return_value={'ok': True}) as warm, \
             patch.dict(os.environ, {'SESSION_IDLE_SECONDS': '600'}):
            self.assertEqual(app.main(['--warm']), 0)
        warm.assert_called_once_with(600)

    def test_direct_menu_returns_secret_free_alfred_results(self):
        identity = {'kind': 'password', 'username': 'alice', 'title': 'Personal',
                    'sites': ['github.com']}
        reply = {'ok': True, 'mode': 'password', 'fallback': False,
                 'accounts': [{'identity': identity, 'duplicate': False}]}
        with tempfile.TemporaryDirectory() as root, \
             patch.object(app, 'request_catalog', return_value=reply) as request, \
             patch.dict(os.environ, {'SESSION_IDLE_SECONDS': '300'}):
            result = app.direct_menu('github ali', app.AliasStore(root))
        request.assert_called_once_with('github.com', 'password', 300)
        self.assertEqual(json.loads(result['items'][0]['arg'])['action'], 'select')
        self.assertNotIn('SECRET-', json.dumps(result))

    def test_fresh_catalog_pairing_reruns_original_alfred_query_once(self):
        identity = {'kind': 'password', 'username': 'alice', 'title': 'Personal',
                    'sites': ['github.com']}
        fresh = {'ok': True, 'mode': 'password', 'fallback': False,
                 'accounts': [{'identity': identity, 'duplicate': False}],
                 'paired_now': True}
        cached = dict(fresh, paired_now=False)
        with tempfile.TemporaryDirectory() as root, \
             patch.object(app, 'request_catalog', side_effect=[fresh, cached]), \
             patch.object(app, 'open_alfred_search') as reopen, \
             patch.dict(os.environ, {'SESSION_IDLE_SECONDS': '300'}):
            first = app.direct_menu('github', app.AliasStore(root))
            second = app.direct_menu('github', app.AliasStore(root))
        self.assertEqual(first['rerun'], .2)
        self.assertNotIn('rerun', second)
        reopen.assert_called_once_with('github')

    def test_empty_bare_keyword_explains_no_website_boundary(self):
        reply = {'ok': True, 'mode': 'password', 'fallback': False, 'accounts': []}
        with tempfile.TemporaryDirectory() as root, \
             patch.object(app, 'request_catalog', return_value=reply) as request, \
             patch.dict(os.environ, {'SESSION_IDLE_SECONDS': '300'}):
            result = app.direct_menu('m4', app.AliasStore(root))
        request.assert_called_once_with('m4.com', 'password', 300)
        self.assertIn('m4', result['items'][0]['title'])
        self.assertIn('无网站条目', result['items'][0]['subtitle'])
        self.assertNotIn('验证码', json.dumps(result, ensure_ascii=False))
        self.assertFalse(result['items'][0]['valid'])

    def test_non_website_input_never_reaches_password_broker(self):
        with tempfile.TemporaryDirectory() as root, \
             patch.object(app, 'request_catalog') as request:
            for query in ('你好', '你好.com', 'hello!', 'foo_bar', '🙂'):
                with self.subTest(query=query):
                    result = app.direct_menu(query, app.AliasStore(root))
                    self.assertNotIn('xn--', json.dumps(result))
                    self.assertEqual(result['items'][0]['title'], '继续输入')
        request.assert_not_called()

    def test_exact_alias_wins_over_direct_localhost_routing(self):
        identity = {'kind': 'password', 'username': 'alice', 'title': 'Local',
                    'sites': ['localhost']}
        with tempfile.TemporaryDirectory() as root:
            store = app.AliasStore(root)
            store.put('localhost', {'domain': 'localhost', 'identity': identity})
            with patch.object(app, 'request_catalog') as request:
                result = app.direct_menu('localhost', store)
        self.assertEqual(json.loads(result['items'][0]['arg']),
                         {'action': 'login', 'alias': 'localhost'})
        request.assert_not_called()

    def test_selected_alfred_result_copies_silently_by_default_and_honors_show_override(self):
        identity = {'kind': 'password', 'username': 'alice', 'title': 'Personal',
                    'sites': ['example.com']}
        action = {'action': 'select', 'domain': 'example.com', 'identity': identity}
        with patch.object(app, 'request_selected', return_value={'ok': True, 'message': 'copied'}) as selected, \
             patch.dict(os.environ, {'CLEAR_CLIPBOARD_AFTER': '45', 'SESSION_IDLE_SECONDS': '300',
                                     'DISPLAY_SECONDS': '45'}, clear=True):
            self.assertEqual(app.interactive(action), (True, 'copied'))
            selected.assert_called_once_with('example.com', identity, 45, 300, False, 45)
        with patch.object(app, 'request_selected', return_value={'ok': True, 'message': 'copied'}) as selected, \
             patch.dict(os.environ, {'CLEAR_CLIPBOARD_AFTER': '45', 'SESSION_IDLE_SECONDS': '300',
                                     'SHOW_SECRETS': '0', 'DISPLAY_SECONDS': '45'}, clear=True):
            self.assertEqual(app.interactive(dict(action, display=True)), (True, 'copied'))
            selected.assert_called_once_with('example.com', identity, 45, 300, True, 45)

    def test_show_menu_supports_pshow_and_pass_show_for_sites_and_aliases(self):
        identity = {'kind': 'password', 'username': 'alice', 'title': 'Personal',
                    'sites': ['github.com']}
        reply = {'ok': True, 'mode': 'password', 'fallback': False, 'has_otp': False,
                 'accounts': [{'identity': identity, 'duplicate': False, 'has_otp': False}]}
        with tempfile.TemporaryDirectory() as root:
            store = app.AliasStore(root)
            store.put('gh-work', {'domain': 'github.com', 'identity': identity})
            alias_result = app.show_menu('gh-work', store, standalone=True)
            self.assertEqual(json.loads(alias_result['items'][0]['arg']),
                             {'action': 'login', 'alias': 'gh-work', 'display': True})
            with patch.object(app, 'request_catalog', return_value=reply), \
                 patch.dict(os.environ, {'SESSION_IDLE_SECONDS': '300'}):
                site_result = app.direct_menu('show github.com', store)
            self.assertEqual(len(site_result['items']), 1)
            self.assertIn('显示并复制密码', site_result['items'][0]['title'])
            self.assertEqual(json.loads(site_result['items'][0]['arg']),
                             {'action': 'select', 'domain': 'github.com',
                              'identity': identity, 'display': True})

    def test_otp_shortcut_routes_without_password_display(self):
        identity = {'kind': 'password', 'username': 'alice', 'title': 'Personal', 'sites': ['example.com']}
        with patch.object(app, 'request_selected', return_value={'ok': True, 'message': 'copied'}) as selected, \
             patch.dict(os.environ, {'CLEAR_CLIPBOARD_AFTER': '45', 'SESSION_IDLE_SECONDS': '300',
                                     'SHOW_SECRETS': '1', 'DISPLAY_SECONDS': '45'}):
            self.assertEqual(app.interactive({'action': 'select_otp', 'domain': 'example.com', 'identity': identity}), (True, 'copied'))
        selected.assert_called_once_with('example.com', identity, 45, 300, False, 45, otp=True)

    def test_idle_configuration_rejects_unbounded_values(self):
        for value in ('0', '-1', '1801', 'forever'):
            with patch.dict(os.environ, {'SESSION_IDLE_SECONDS': value}), self.assertRaises(BridgeError):
                app.idle_seconds()

    def test_idle_default_keeps_the_warm_session_for_thirty_minutes(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(app.idle_seconds(), 1800)

    def test_context_closes_before_secret_returns(self):
        events = []
        with patch.object(session, "PasswordSession") as constructor:
            owned = constructor.return_value
            owned.__enter__.return_value = owned
            owned.read.side_effect = lambda mode: events.append("read") or "fixture"
            owned.__exit__.side_effect = lambda *args: events.append("closed") or False
            self.assertEqual(session.read_secret("password", "example.com", "user"), "fixture")
            events.append("returned")
        self.assertEqual(events, ["read", "closed", "returned"])

    def test_pairing_failure_still_closes_session(self):
        with patch.object(session, "PasswordSession") as constructor:
            owned = constructor.return_value
            owned.__enter__.return_value = owned
            owned.pair.side_effect = BridgeError("cancelled")
            with self.assertRaises(BridgeError):
                session.read_secret("otp", "example.com", "user")
            owned.__exit__.assert_called_once()
            owned.read.assert_not_called()

    def test_pairing_challenge_has_a_short_bounded_wait(self):
        owned = session.PasswordSession('example.com')
        with patch.object(owned, 'wait_native_ready',
                          return_value={'nativeReady': True}) as ready, \
             patch.object(owned, 'request', return_value={'status': 0}) as request, \
             patch.object(owned, 'wait_state',
                          side_effect=session.PairingTimeout('timeout')) as wait, \
             patch.object(owned, 'prompt_pin') as prompt, \
             self.assertRaises(session.PairingTimeout):
            owned.pair()
        ready.assert_called_once_with()
        request.assert_called_once_with({'cmd': 2})
        self.assertEqual(wait.call_args_list[0].args, ('MSG1Set',))
        self.assertEqual(wait.call_args_list[0].kwargs, {'timeout': 12})
        prompt.assert_not_called()

    def test_pairing_does_not_submit_pin_after_native_reconnect(self):
        owned = session.PasswordSession('example.com')
        with patch.object(owned, 'wait_native_ready',
                          side_effect=[{'nativeReady': True},
                                       {'nativeReady': True, 'state': 'NotInSession'}]), \
             patch.object(owned, 'request', return_value={'status': 0}) as request, \
             patch.object(owned, 'wait_state'), \
             patch.object(owned, 'prompt_pin', return_value='123456'), \
             self.assertRaisesRegex(BridgeError, '连接已重置'):
            owned.pair()
        request.assert_called_once_with({'cmd': 2})


class ResultTests(unittest.TestCase):
    def test_scope_clear_is_idempotent_but_retried_after_failed_cleanup(self):
        owned = session.PasswordSession('example.com', 'alice', 'password')
        with patch.object(owned, 'evaluate', side_effect=[BridgeError('failure'), True, True, True]) as evaluate:
            with self.assertRaises(BridgeError):
                owned.clear_scope()
            owned.clear_scope()
            owned.clear_scope()
            self.assertEqual(evaluate.call_count, 2)
            self.assertEqual((owned.domain, owned.username, owned.mode), ('', '', ''))
            owned.set_scope('example.com', 'alice', 'otp')
            owned.clear_scope()
            self.assertEqual(evaluate.call_count, 4)

    def test_script_filter_does_not_import_setup_or_broker(self):
        code = '''
import runpy, sys
app = runpy.run_path(sys.argv[1])
assert app['direct_menu']('help')['items']
assert 'passwords_bridge.broker' not in sys.modules
assert 'urllib.request' not in sys.modules
'''
        with tempfile.TemporaryDirectory() as home:
            subprocess.run([sys.executable, '-I', '-S', '-c', code, str(ROOT / 'src/apple-passwords.py')],
                           env=dict(os.environ, HOME=home), check=True, timeout=10)

    def test_metadata_listing_uses_native_ghost_search(self):
        owned = session.PasswordSession('example.com', 'alice', 'otp_list')
        with patch.object(owned, 'request', return_value={'data': {'STATUS': 0, 'Entries': []}}) as sender:
            self.assertEqual(owned.entries('otp_list'), [])
        request = sender.call_args.args[0]
        self.assertEqual(request['cmd'], 16)
        self.assertEqual(request['body']['ACT'], 5)
        self.assertEqual(request['body']['frameURLs'], ['https://example.com'])

    def test_password_metadata_listing_uses_login_names_ghost_search(self):
        owned = session.PasswordSession('example.com', 'alice', 'password_list')
        with patch.object(owned, 'request', return_value={'data': {'STATUS': 0, 'Entries': []}}) as sender:
            self.assertEqual(owned.entries('password_list'), [])
        request = sender.call_args.args[0]
        self.assertEqual(request['cmd'], 4)
        self.assertEqual(request['qid'], 'CmdGetLoginNames4URL')
        self.assertEqual(request['body'], {'ACT': 5, 'URL': 'example.com'})

    def test_password_formats_and_exact_username(self):
        rows = [{"USR": "alice", "PWD": "FAKE-A"}, {"USR": "bob", "PWD": "FAKE-B"}]
        self.assertEqual(session.select_secret({"data": {"STATUS": 0, "Entries": rows}}, "password", "bob"), "FAKE-B")
        self.assertEqual(session.select_secret({"data": {"STATUS": 0, "Entry_0": rows[0]}}, "password", ""), "FAKE-A")

    def test_otp_preserves_leading_zero(self):
        data = {"data": {"STATUS": 0, "Entries": [{"username": "alice", "code": "012345"}]}}
        self.assertEqual(session.select_secret(data, "otp", "alice"), "012345")

    def test_ambiguous_missing_and_invalid_results_fail_closed(self):
        for data in ({"STATUS": 0, "Entries": [{"USR": "a", "PWD": "one"}, {"USR": "b", "PWD": "two"}]},
                     {"STATUS": 0, "Entries": []}, {"STATUS": 0, "Entries": [{"PWD": "Not Included"}]},
                     {"STATUS": 3}, {"STATUS": 9}, {"STATUS": False}, {}):
            with self.subTest(data=data), self.assertRaises(BridgeError):
                session.select_secret({"data": data}, "password", "")

    def test_error_payload_is_not_exposed(self):
        with self.assertRaises(BridgeError) as captured:
            session.select_secret({"status": 100, "error": "FAKE-SECRET"}, "password", "")
        self.assertNotIn("FAKE-SECRET", str(captured.exception))


class ClipboardTests(unittest.TestCase):
    def test_secret_only_on_stdin_and_timer_holds_only_counter(self):
        result = subprocess.CompletedProcess([], 0, b"42\n", b"")
        with patch.object(clipboard.subprocess, "run", return_value=result) as writer, \
             patch.object(clipboard.subprocess, "Popen") as timer:
            clipboard.copy_secret("FAKE-SECRET", 45)
        self.assertEqual(writer.call_args.kwargs["input"], b"FAKE-SECRET")
        self.assertNotIn("FAKE-SECRET", repr(writer.call_args.args))
        self.assertNotIn("FAKE-SECRET", repr(timer.call_args))
        self.assertIn("42", timer.call_args.args[0])
        self.assertEqual(timer.call_args.kwargs["stdin"], subprocess.DEVNULL)

    def test_disabled_timer_spawns_no_process(self):
        with patch.object(clipboard.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"1", b"")), \
             patch.object(clipboard.subprocess, "Popen") as timer:
            clipboard.copy_secret("fixture", 0)
            timer.assert_not_called()

    def test_clipboard_failure_is_not_reported_as_success(self):
        with patch.object(clipboard.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"FAKE-SECRET", b"")), \
             patch.object(clipboard.subprocess, "Popen") as timer, self.assertRaises(BridgeError):
            clipboard.copy_secret("fixture", 45)
        timer.assert_not_called()


class StandaloneOTPTests(unittest.TestCase):
    def test_copy_uses_protected_clipboard_without_showing_code_or_pairing(self):
        output = io.StringIO()
        with patch('totp.load', return_value='FIXTURE-SEED') as load, \
             patch('totp.code_for', return_value='012345') as generate, \
             patch.object(clipboard, 'copy_secret') as copy, \
             patch.object(app, 'request_copy') as apple, \
             patch.dict(os.environ, {'CLEAR_CLIPBOARD_AFTER': '30', 'SHOW_SECRETS': '1'}), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(app.main(['--local-otp', 'fixture']), 0)
        load.assert_called_once_with('fixture')
        generate.assert_called_once_with('FIXTURE-SEED')
        copy.assert_called_once_with('012345', 30)
        apple.assert_not_called()
        self.assertEqual(output.getvalue().strip(), '验证码已复制。')

    def test_copy_failure_redacts_keychain_and_parser_errors(self):
        for error in (ValueError('FIXTURE-SEED'), SystemExit('FIXTURE-SEED')):
            output = io.StringIO()
            with patch('totp.load', side_effect=error), patch.object(clipboard, 'copy_secret') as copy, \
                 contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertEqual(app.main(['--local-otp', 'fixture']), 1)
            copy.assert_not_called()
            self.assertNotIn('FIXTURE-SEED', output.getvalue())

    def test_failed_keychain_save_never_prints_seed_or_updates_index(self):
        import totp
        failed = subprocess.CompletedProcess([], 1, b'', b'FIXTURE-SEED')
        with patch.object(totp, 'code_for'), patch.object(totp, 'index_save') as save, \
             patch.object(totp.subprocess, 'run', return_value=failed), \
             patch.object(sys, 'stdin', io.StringIO('FIXTURE-SEED')), \
             patch.object(sys, 'argv', ['totp.py', '--store', 'fixture']), \
             self.assertRaises(SystemExit) as error:
            totp.main()
        self.assertNotIn('FIXTURE-SEED', str(error.exception))
        save.assert_not_called()

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS script entry points')
    def test_otpadd_does_not_forward_errors_or_clear_failed_input(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shutil.copyfile(ROOT / 'src/add-otp.sh', root / 'add-otp.sh')
            (root / 'totp.py').write_text('import sys\nprint(sys.stdin.read())\nsys.exit("fake diagnostic")\n')
            for name, body in [('pbpaste', 'echo FIXTURE-SEED'), ('pbcopy', 'touch cleared')]:
                path = root / name
                path.write_text('#!/bin/sh\n' + body + '\n')
                path.chmod(0o700)
            result = subprocess.run(['/bin/bash', 'add-otp.sh'], cwd=root, capture_output=True,
                                    env={'PATH': temp + ':/usr/bin:/bin'}, text=True, check=True)
            self.assertIn('Could not store', result.stdout)
            self.assertNotIn('FIXTURE-SEED', result.stdout + result.stderr)
            self.assertNotIn('fake diagnostic', result.stdout + result.stderr)
            self.assertFalse((root / 'cleared').exists())


class ExtensionTests(unittest.TestCase):
    def test_exact_digest_required(self):
        fixture = b"reviewed extension fixture"
        with patch.dict(extension.ARCHIVE_DIGESTS, {extension.VERSION: hashlib.sha256(fixture).hexdigest()}):
            self.assertEqual(extension.verify(fixture), fixture)
            with self.assertRaises(BridgeError):
                extension.verify(fixture + b"modified")
            with self.assertRaises(BridgeError):
                extension.verify(fixture, '3.4.0')
            with self.assertRaises(BridgeError):
                extension.verify(fixture, 'unknown')

    def test_setup_requires_current_digest_and_does_not_clobber_old_archive(self):
        with tempfile.TemporaryDirectory() as root, \
             patch.object(extension, 'data_dir', return_value=Path(root)), \
             patch('urllib.request.urlopen') as download:
            old, new = b'old fixture', b'new fixture'
            cached = extension.archive_path('3.4.0')
            cached.write_bytes(old)
            response = download.return_value.__enter__.return_value
            response.url = 'https://clients2.googleusercontent.com/fixture'
            pins = {'3.4.0': hashlib.sha256(old).hexdigest(), extension.VERSION: hashlib.sha256(new).hexdigest()}
            with patch.dict(extension.ARCHIVE_DIGESTS, pins):
                response.read.return_value = old
                with self.assertRaises(BridgeError):
                    extension.setup()
                self.assertFalse(extension.archive_path().exists())
                response.read.return_value = new
                extension.setup()
                extension.setup()
            self.assertEqual(download.call_count, 2)
            self.assertEqual(cached.read_bytes(), old)
            self.assertEqual(extension.archive_path().read_bytes(), new)

    def test_prepare_uses_previous_cache_offline_only_if_current_file_is_absent(self):
        with tempfile.TemporaryDirectory() as root, \
             patch.object(extension, 'data_dir', return_value=Path(root)), \
             patch('urllib.request.urlopen') as network:
            old = b'old fixture'
            extension.archive_path('3.4.0').write_bytes(old)
            destination = Path(root) / 'unpacked'
            with patch.object(extension, 'extract') as unpack:
                extension.prepare(destination)
                unpack.assert_called_once_with(old, destination, '3.4.0')
            extension.archive_path().write_bytes(b'corrupt')
            with self.assertRaisesRegex(BridgeError, '校验失败'):
                extension.prepare(destination)
            network.assert_not_called()

    def test_missing_cache_does_not_auto_download_during_copy(self):
        with patch.object(extension, "archive_path", return_value=Path("/missing-extension-fixture.crx")), \
             patch("urllib.request.urlopen") as network, self.assertRaises(BridgeError):
            extension.prepare(Path("unused"))
        network.assert_not_called()


@unittest.skipUnless(sys.platform == "darwin", "macOS pasteboard required")
class NativeClipboardTests(unittest.TestCase):
    def test_native_markers_and_copy_generation_guard(self):
        result = subprocess.run(["/usr/bin/osascript", "-l", "JavaScript",
                                 str(ROOT / "src/secure-clipboard.js"), "--selftest"],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("selftest passed", result.stdout)


@unittest.skipUnless(shutil.which("node"), "Node required only for JS development tests")
class JavaScriptPolicyTests(unittest.TestCase):
    def test_read_only_scope_and_crypto_routing(self):
        result = subprocess.run([shutil.which("node"), str(ROOT / "tests/bridge_policy.test.js")],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Bridge policy tests passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
