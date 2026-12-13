"""Interactive login tests use synthetic entries and an injected local UI."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from passwords_bridge import broker, client
from passwords_bridge.accounts import account_list, resolve_identity, resolve_otp_metadata
from passwords_bridge.aliases import AliasStore, AliasExists
from passwords_bridge.browser import BridgeError
from passwords_bridge.menu import catalog_menu, menu, validate_action
from passwords_bridge.local_ui import LocalUI
from passwords_bridge.broker import SessionExpired
from passwords_bridge.performance import format_log_event, stats_menu
from passwords_bridge.session import CredentialLookupError
from test_session_reuse import FakeSession, Monitor


def login_request(**changes):
    base = {'op': 'login', 'domain': 'example.com', 'username': '', 'alias': '', 'save_alias': '',
            'clear_after': 0, 'idle_seconds': 300, 'display': True, 'display_seconds': 45}
    return dict(base, **changes)


def catalog_request(**changes):
    return dict({'op': 'catalog', 'mode': 'password', 'domain': 'example.com',
                 'idle_seconds': 300}, **changes)


def select_request(identity, **changes):
    return dict({'op': 'select', 'domain': 'example.com', 'identity': identity,
                 'clear_after': 0, 'idle_seconds': 300, 'display': False,
                 'display_seconds': 45}, **changes)


PASSWORDS = [
    {'USR': 'alice', 'PWD': 'SECRET-ALICE', 'customTitle': 'Personal', 'sites': ['example.com']},
    {'USR': 'bob', 'PWD': 'SECRET-BOB', 'customTitle': 'Work', 'sites': ['example.com']},
]


class CatalogSession(FakeSession):
    passwords = PASSWORDS
    codes = [{'username': 'alice', 'domain': 'example.com', 'code': '111111'}]
    password_queries = 0
    password_metadata_queries = 0
    otp_queries = 0
    otp_metadata_queries = 0
    def entries(self, kind):
        user = self.scope[1]
        if kind == 'password_list':
            self.password_metadata_queries += 1
            return [dict(row, PWD='Not Included') for row in self.passwords if not user or row['USR'] == user]
        if kind == 'password':
            self.password_queries += 1
            return [dict(row) for row in self.passwords if not user or row['USR'] == user]
        if kind == 'otp_list':
            self.otp_metadata_queries += 1
            return [{key: value for key, value in row.items() if key != 'code'} for row in self.codes
                    if not user or row['username'] == user]
        self.otp_queries += 1
        return [dict(row, code=str(self.otp_queries).zfill(6)) for row in self.codes
                if not user or row['username'] == user]


class UI:
    def __init__(self, choices=None, actions=None, texts=None, confirm=False):
        self.choices = list(choices or [0])
        self.actions = list(actions or ['done'])
        self.texts = list(texts or [])
        self.confirmed = confirm
        self.pickers, self.panels, self.messages = [], [], []
    def choose(self, rows, *args):
        self.pickers.append([row.identity for row in rows])
        index = self.choices.pop(0) if self.choices else 0
        return None if index is None else rows[index]
    def copied(self, account, value, has_otp, show, timeout, can_password=False):
        self.panels.append((account.kind, value, has_otp, show, can_password))
        return self.actions.pop(0) if self.actions else 'done'
    def text(self, *args): return self.texts.pop(0) if self.texts else None
    def confirm(self, *args): return self.confirmed
    def message(self, title, message): self.messages.append((title, message))


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AliasStore(self.tmp.name)
        self.instances, self.copies, self.logs = [], [], []
        self.factory = type('CatalogFixture', (CatalogSession,), {'instances': self.instances})
        self.ui = UI()
        self.manager = broker.SessionManager(Monitor(), self.factory,
            lambda value, seconds: self.copies.append(value), alias_store=self.store,
            ui_factory=lambda manager, flow: self.ui, log=self.logs.append)
    def tearDown(self):
        self.manager.close_session()
        self.tmp.cleanup()

    def test_password_first_no_automatic_otp_overwrite(self):
        result = self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE'])
        self.assertTrue(self.ui.panels[0][2])
        self.assertNotIn('SECRET-', json.dumps(result))
        self.assertIsNone(self.instances[0].scope)
        self.assertEqual(self.instances[0].otp_queries, 0)
        self.assertEqual(self.instances[0].otp_metadata_queries, 0)
        self.assertTrue(any(event.startswith('perf|time_to_picker|') for event in self.logs))

    def test_selected_account_not_first_account_is_copied(self):
        self.ui = UI(choices=[1])
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-BOB'])
        self.assertTrue(self.ui.panels[0][2])  # OTP discovery is deferred until the button is used.

    def test_otp_is_fetched_after_confirmation_and_not_from_prefetch(self):
        self.ui = UI(actions=['otp', 'done'])
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE', '000001'])
        self.assertEqual(len(self.ui.pickers), 1)  # one exact OTP needs no second account prompt
        self.assertEqual(self.instances[0].pairs, 1)
        self.assertEqual(self.instances[0].otp_metadata_queries, 1)
        self.assertEqual(self.instances[0].otp_queries, 1)

    def test_otp_refresh_fetches_another_current_value(self):
        self.ui = UI(actions=['otp'])
        self.manager.login(login_request())
        identity = account_list(self.factory.codes, 'otp', 'example.com')[0].identity
        self.ui = UI()
        self.manager.select(select_request(identity))
        self.assertEqual(self.copies, ['SECRET-ALICE', '000001', '000002'])
        self.assertEqual(self.ui.panels, [])

    def test_otp_only_account_is_listed_and_copied(self):
        self.factory.passwords = []
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['000001'])
        self.assertEqual(self.ui.panels, [])

    def test_other_user_otp_never_overwrites_password(self):
        self.ui = UI(actions=['otp', 'done'], choices=[1])
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-BOB'])
        self.assertTrue(self.ui.messages)

    def test_broader_otp_domain_requires_explicit_choice(self):
        self.factory.codes = [{'username': 'alice', 'domain': 'other.example.com', 'code': '111111'}]
        self.ui = UI(actions=['otp', 'done'], choices=[0, None])
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE'])
        self.assertEqual(len(self.ui.pickers), 2)

    def test_missing_hosts_cannot_count_as_exact_otp_match(self):
        self.factory.codes = [{'username': 'alice', 'domain': 'https:///one'}]
        identity = account_list([dict(PASSWORDS[0], sites=['https:///two'])],
                                'password', 'example.com')[0].identity
        self.ui = UI(choices=[None])
        self.manager.select(select_request(identity, op='select_otp'))
        self.assertEqual(len(self.ui.pickers), 1)
        self.assertEqual(self.instances[0].otp_queries, 0)
        self.assertEqual(self.copies, [])

    def test_bind_alias_copies_nothing_and_persists_only_metadata(self):
        self.manager.login(login_request(save_alias='personal'))
        self.assertEqual(self.copies, [])
        self.assertEqual(self.instances[0].password_queries, 0)
        self.assertEqual(self.instances[0].password_metadata_queries, 1)
        saved = (Path(self.tmp.name) / 'aliases.json').read_text()
        self.assertNotIn('SECRET-', saved)
        self.assertNotIn('000001', saved)
        self.assertEqual(self.store.get('personal')['identity']['username'], 'alice')

    def test_alias_survives_order_and_password_changes(self):
        self.manager.login(login_request(save_alias='personal'))
        self.ui = UI()
        self.factory.passwords = [PASSWORDS[1], dict(PASSWORDS[0], PWD='NEW-SECRET')]
        self.manager.login(login_request(domain='', alias='personal', display=False))
        self.assertEqual(self.copies, ['NEW-SECRET'])
        self.assertEqual(self.ui.pickers, [])
        self.assertEqual(self.ui.panels, [])
        self.assertEqual(self.instances[0].password_queries, 1)
        self.assertEqual(self.instances[0].password_metadata_queries, 1)  # initial binding only
        self.assertEqual(self.instances[0].otp_metadata_queries, 0)

    def test_catalog_batches_password_and_otp_metadata_and_caches_both(self):
        first = self.manager.catalog(catalog_request())
        self.manager.catalog_cache = {
            key: (cached[0] - 60, *cached[1:])
            for key, cached in self.manager.catalog_cache.items()
        }
        second = self.manager.catalog(catalog_request())
        otp_cached = self.manager.catalog(catalog_request(mode='otp'))
        self.assertEqual(first['mode'], 'password')
        self.assertTrue(first['has_otp'])
        self.assertEqual([item['has_otp'] for item in first['accounts']], [True, False])
        self.assertEqual(len(first['accounts']), 2)
        self.assertTrue(first['paired_now'])
        self.assertFalse(second['paired_now'])
        self.assertEqual(first | {'paired_now': False}, second)
        self.assertEqual(otp_cached['mode'], 'otp')
        self.assertFalse(otp_cached['paired_now'])
        self.assertEqual(self.instances[0].password_metadata_queries, 1)
        self.assertEqual(self.instances[0].otp_metadata_queries, 1)
        self.assertNotIn('SECRET-', json.dumps(first))
        self.assertIn('catalog_cache_hit', self.logs)

    def test_otp_shortcut_reuses_cached_catalog_metadata_without_second_scan(self):
        catalog = self.manager.catalog(catalog_request())
        identity = catalog['accounts'][0]['identity']
        result = self.manager.select(select_request(identity, op='select_otp'))
        self.assertTrue(result['ok'])
        self.assertEqual(self.copies, ['000001'])
        self.assertEqual(self.instances[0].otp_metadata_queries, 1)  # from catalog only
        self.assertEqual(self.instances[0].otp_queries, 1)

    def test_otp_presence_uses_exact_user_and_still_confirms_other_sites(self):
        self.factory.codes = [{'username': 'ALICE', 'domain': 'example.com'},
                              {'username': 'bob', 'domain': 'other.example.com'}]
        rows = self.manager.catalog(catalog_request())['accounts']
        self.assertEqual([row['has_otp'] for row in rows], [False, True])
        self.ui = UI(choices=[None])
        self.manager.select(select_request(rows[1]['identity'], op='select_otp'))
        self.assertEqual(len(self.ui.pickers), 1)
        self.assertEqual(self.instances[0].otp_queries, 0)
        self.assertEqual(self.copies, [])

    def test_recovered_otp_metadata_repairs_password_catalog_without_rescan(self):
        original = self.factory.entries
        def unavailable(session, kind):
            if kind == 'otp_list':
                raise BridgeError('unavailable')
            return original(session, kind)
        with patch.object(self.factory, 'entries', unavailable):
            first = self.manager.catalog(catalog_request())
        self.assertEqual([row['has_otp'] for row in first['accounts']], [True, True])
        self.manager.catalog(catalog_request(mode='otp'))
        recovered = self.manager.catalog(catalog_request())
        self.assertEqual([row['has_otp'] for row in recovered['accounts']], [True, False])
        self.assertEqual(self.instances[0].password_metadata_queries, 1)
        self.assertEqual(self.copies, [])

    def test_cancelled_otp_pairing_does_not_prompt_a_second_time(self):
        self.manager.warm({'op': 'warm', 'idle_seconds': 300})
        attempts = []
        def cancel():
            attempts.append(True)
            raise BridgeError('cancelled')
        self.instances[0].on_pair = cancel
        identity = account_list(PASSWORDS, 'password', 'example.com')[0].identity
        with self.assertRaisesRegex(BridgeError, 'cancelled'):
            self.manager.select(select_request(identity, op='select_otp'))
        self.assertEqual(attempts, [True])
        self.assertEqual(self.instances[0].otp_queries, 0)
        self.assertEqual(self.copies, [])

    def test_password_cache_is_scoped_to_the_requested_domain(self):
        sites = ['a.example.com', 'b.example.com']
        self.factory.passwords = [dict(PASSWORDS[0], sites=sites)]
        identity = account_list(self.factory.passwords, 'password', sites[0])[0].identity
        self.manager.select(select_request(identity, domain=sites[0]))
        self.factory.passwords = [dict(self.factory.passwords[0], PWD='FIXTURE-B')]
        self.store.put('second', {'identity': identity, 'domain': sites[1]})
        self.manager.login(login_request(domain='', alias='second', display=False))
        self.manager.select(select_request(identity, domain=sites[0]))
        self.assertEqual(self.copies, ['SECRET-ALICE', 'FIXTURE-B', 'SECRET-ALICE'])
        self.assertEqual(self.instances[0].password_queries, 2)

    def test_fresh_duplicate_catalog_invalidates_old_alias_password(self):
        identity = account_list(PASSWORDS, 'password', 'example.com')[0].identity
        self.store.put('first', {'identity': identity, 'domain': 'example.com'})
        request = login_request(domain='', alias='first', display=False)
        self.manager.login(request)
        self.factory.passwords = [PASSWORDS[0], dict(PASSWORDS[0], PWD='DUPLICATE')]
        rows = self.manager.catalog(catalog_request())['accounts']
        self.assertTrue(all(row['duplicate'] for row in rows))
        with self.assertRaises(CredentialLookupError):
            self.manager.login(request)
        self.assertEqual(self.copies, ['SECRET-ALICE'])

    def test_show_mode_hides_otp_button_when_account_has_no_otp(self):
        catalog = self.manager.catalog(catalog_request())
        bob = catalog['accounts'][1]['identity']
        self.ui = UI(actions=['done'])
        self.manager.select(select_request(bob, display=True))
        self.assertEqual(self.ui.panels[0][2], False)  # has_otp is False for bob
        self.store.put('bob-work', {'domain': 'example.com', 'identity': bob})
        self.manager.catalog_cache.clear()
        self.ui = UI(actions=['done'])
        self.manager.login(login_request(domain='', alias='bob-work', display=True))
        self.assertEqual(self.ui.panels[0][2], False)

    def test_show_alias_does_not_poison_another_accounts_otp_cache(self):
        alice, bob = [account.identity for account in account_list(PASSWORDS, 'password', 'example.com')]
        self.store.put('bob-work', {'domain': 'example.com', 'identity': bob})
        self.manager.login(login_request(domain='', alias='bob-work', display=True))
        self.assertFalse(self.ui.panels[0][2])
        result = self.manager.select(select_request(alice, op='select_otp'))
        self.assertTrue(result['ok'])
        self.assertEqual(self.copies[-1], '000001')
        self.assertEqual(self.instances[0].otp_metadata_queries, 1)

    def test_invalidated_otp_lookup_cannot_continue_to_show_or_copy_password(self):
        original_entries = self.factory.entries
        def entries(session, kind):
            if kind == 'otp_list':
                session.paired = False
                raise BridgeError('Apple 配对已失效。')
            return original_entries(session, kind)
        self.factory.entries = entries
        alice = account_list(PASSWORDS, 'password', 'example.com')[0].identity
        self.store.put('work', {'domain': 'example.com', 'identity': alice})
        with self.assertRaises(BridgeError):
            self.manager.login(login_request(domain='', alias='work', display=True))
        self.assertEqual(self.copies, [])
        self.assertEqual(self.ui.panels, [])
        self.assertIsNone(self.manager.session)

    def test_warm_real_session_uses_single_turn_parallel_catalog_fast(self):
        from passwords_bridge.session import PasswordSession
        calls = []
        class FastRealSession(PasswordSession):
            paired = False
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def state(self): return {'paired': self.paired, 'nativeReady': True}
            def set_scope(self, domain, username, mode): calls.append(('set_scope', domain, mode))
            def clear_scope(self): calls.append(('clear_scope',))
            def pair(self):
                calls.append(('pair',))
                self.paired = True
            def catalog_queries(self):
                calls.append(('catalog_queries',))
                return {'password': {'data': {'STATUS': 0, 'Entries': list(PASSWORDS)}},
                        'otp': {'data': {'STATUS': 0, 'Entries': []}}}
            def catalog_fast(self, domain):
                calls.append(('catalog_fast', domain))
                return {'paired': self.paired,
                        'password': {'data': {'STATUS': 0, 'Entries': list(PASSWORDS)}},
                        'otp': {'data': {'STATUS': 0, 'Entries': []}}}
        manager = broker.SessionManager(Monitor(), FastRealSession,
                                        lambda value, seconds: None, log=self.logs.append)
        try:
            first = manager.catalog(catalog_request(domain='first.example'))
            second = manager.catalog(catalog_request(domain='second.example'))
        finally:
            manager.close_session()
        self.assertFalse(first['has_otp'])
        self.assertFalse(second['has_otp'])
        self.assertTrue(all(not item['has_otp'] for item in second['accounts']))
        # Second domain on an already paired session runs in one catalog_fast turn,
        # without extra set_scope or clear_scope CDP round-trips.
        self.assertEqual(calls[-1], ('catalog_fast', 'second.example'))
        self.assertNotIn(('set_scope', 'second.example', 'catalog'), calls)

    def test_selected_password_revalidates_apple_session_before_cache_use(self):
        identity = self.manager.catalog(catalog_request())['accounts'][0]['identity']
        self.manager.select(select_request(identity, display=False))
        owned = self.manager.session
        owned.paired = False
        owned.passwords = [dict(PASSWORDS[0], PWD='SYNTHETIC-ROTATED')]
        result = self.manager.select(select_request(identity, display=False))
        self.assertTrue(result['ok'])
        self.assertEqual(owned.pairs, 2)
        self.assertEqual(owned.password_queries, 2)
        self.assertEqual(self.copies[-1], 'SYNTHETIC-ROTATED')
        self.assertIsNone(owned.scope)

    def test_cancelled_repair_never_copies_cached_alias_password(self):
        identity = self.manager.catalog(catalog_request())['accounts'][0]['identity']
        self.store.put('work', {'domain': 'example.com', 'identity': identity})
        request = login_request(domain='', alias='work', display=False)
        self.manager.login(request)
        self.copies.clear()
        owned = self.manager.session
        owned.paired = False
        def cancel(): raise BridgeError('配对已取消。')
        owned.on_pair = cancel
        with self.assertRaises(BridgeError): self.manager.login(request)
        self.assertEqual(self.copies, [])
        self.assertEqual(self.manager.password_cache, {})
        self.assertTrue(owned.closed)

    def test_catalog_revalidates_session_and_drops_stale_metadata(self):
        self.manager.catalog(catalog_request())
        owned = self.manager.session
        owned.paired = False
        owned.passwords = [PASSWORDS[1]]
        result = self.manager.catalog(catalog_request())
        self.assertTrue(result['paired_now'])
        self.assertEqual(owned.pairs, 2)
        self.assertEqual(owned.password_metadata_queries, 2)
        self.assertEqual([record['identity']['username'] for record in result['accounts']], ['bob'])
        self.assertEqual(self.copies, [])

    def test_catalog_falls_back_to_otp_only_when_no_password_exists(self):
        self.factory.passwords = []
        result = self.manager.catalog(catalog_request())
        cached = self.manager.catalog(catalog_request())
        self.assertEqual(result['mode'], 'otp')
        self.assertTrue(result['paired_now'])
        self.assertFalse(cached['paired_now'])
        self.assertEqual(result | {'paired_now': False}, cached)
        self.assertEqual(len(result['accounts']), 1)
        self.assertEqual(self.instances[0].password_metadata_queries, 1)
        self.assertEqual(self.instances[0].otp_metadata_queries, 1)
        self.assertNotIn('111111', json.dumps(result))

    def test_entirely_empty_catalog_stays_in_requested_password_mode(self):
        self.factory.passwords = []
        self.factory.codes = []
        result = self.manager.catalog(catalog_request())
        self.assertEqual(result, {
            'ok': True, 'mode': 'password', 'accounts': [], 'fallback': False,
            'has_otp': False, 'paired_now': True,
        })
        self.assertEqual(self.instances[0].password_metadata_queries, 1)
        self.assertEqual(self.instances[0].otp_metadata_queries, 1)

    def test_catalog_finishes_after_alfred_disconnects_during_pairing(self):
        manager = self.manager
        class CancelDuringPair(self.factory):
            def pair(self):
                manager.request_cancelled.set()
                self.guard()
                super().pair()
        manager.factory = CancelDuringPair
        result = manager.catalog(catalog_request())
        owned = self.instances[0]
        self.assertTrue(result['paired_now'])
        self.assertIs(manager.session, owned)
        self.assertFalse(owned.closed)
        self.assertEqual(owned.password_metadata_queries, 1)
        self.assertFalse(manager.catalog_pairing_committed)

    def test_cancelled_paired_catalog_preserves_session_for_next_query(self):
        self.manager.catalog(catalog_request())
        owned = self.instances[0]
        self.manager.catalog_cache.clear()
        original_entries = owned.entries
        def cancel_during_entries(kind):
            self.manager.request_cancelled.set()
            self.manager.guard()
            return original_entries(kind)
        owned.entries = cancel_during_entries
        with self.assertRaises(broker.RequestCancelled):
            self.manager.catalog(catalog_request(domain='other.example'))
        self.assertIs(self.manager.session, owned)
        self.assertFalse(owned.closed)
        self.assertFalse(self.manager.catalog_pairing_committed)

    def test_alfred_selection_skips_picker_and_metadata_scans(self):
        identity = account_list(PASSWORDS, 'password', 'example.com', metadata_only=True)[1].identity
        result = self.manager.select(select_request(identity))
        self.assertTrue(result['ok'])
        self.assertEqual(self.copies, ['SECRET-BOB'])
        self.assertEqual(self.ui.pickers, [])
        self.assertEqual(self.instances[0].password_queries, 1)
        self.assertEqual(self.instances[0].password_metadata_queries, 0)
        self.assertEqual(self.instances[0].otp_metadata_queries, 0)
        self.assertNotIn('SECRET-', json.dumps(result))

    def test_repeated_password_login_reuses_session_cache_until_refreshed_or_locked(self):
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE'])
        self.assertEqual(self.instances[0].password_queries, 1)
        self.factory.passwords = [dict(PASSWORDS[0], PWD='ROTATED-SECRET'), PASSWORDS[1]]
        self.ui = UI()
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE', 'SECRET-ALICE'])
        self.assertEqual(self.instances[0].password_queries, 1)  # served from session cache without Touch ID read
        self.ui = UI(actions=['refresh_password', 'done'])
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE', 'SECRET-ALICE', 'SECRET-ALICE', 'ROTATED-SECRET'])
        self.assertEqual(self.instances[0].password_queries, 2)

    def test_returning_from_otp_to_password_uses_cached_password_without_reprompt(self):
        self.ui = UI(actions=['otp'])
        self.manager.login(login_request())
        self.ui = UI()
        identity = account_list(PASSWORDS, 'password', 'example.com')[0].identity
        self.manager.select(select_request(identity))
        self.assertEqual(self.copies, ['SECRET-ALICE', '000001', 'SECRET-ALICE'])
        self.assertEqual(self.instances[0].password_queries, 1)
        self.assertEqual(self.instances[0].otp_queries, 1)

    def test_stale_alias_never_falls_back_to_another_account(self):
        self.manager.login(login_request(save_alias='personal'))
        self.factory.passwords = [dict(PASSWORDS[0], customTitle='Renamed')]
        with self.assertRaises(CredentialLookupError):
            self.manager.login(login_request(domain='', alias='personal'))
        self.assertEqual(self.copies, [])

    def test_identical_metadata_duplicates_cannot_be_copied_or_aliased(self):
        self.factory.passwords = [PASSWORDS[0], dict(PASSWORDS[0], PWD='DIFFERENT-SECRET')]
        with self.assertRaises(CredentialLookupError): self.manager.login(login_request())
        self.assertEqual(self.copies, [])

    def test_save_alias_from_password_window(self):
        self.ui = UI(actions=['alias', 'done'], texts=['my-github'])
        result = self.manager.login(login_request())
        self.assertEqual(result['alias_target']['identity']['kind'], 'password')
        self.assertNotIn('SECRET-', json.dumps(result))
        self.assertEqual(self.ui.texts, ['my-github'])  # the broken native text dialog is never called
        self.assertEqual(self.store.all(), [])
        self.assertEqual(self.copies, ['SECRET-ALICE'])

    def test_password_popup_can_be_disabled_without_affecting_copy(self):
        self.manager.login(login_request(display=False))
        self.assertEqual(self.copies, ['SECRET-ALICE'])
        self.assertEqual(self.ui.panels, [])

    def test_password_to_otp_closes_without_a_code_popup(self):
        self.ui = UI(actions=['otp'])
        self.manager.login(login_request())
        self.assertEqual([panel[0] for panel in self.ui.panels], ['password'])
        self.assertEqual(self.copies, ['SECRET-ALICE', '000001'])

    def test_otp_shortcut_does_not_read_or_show_password(self):
        identity = account_list(PASSWORDS, 'password', 'example.com')[0].identity
        result = self.manager.select(select_request(identity, op='select_otp'))
        self.assertTrue(result['ok'])
        self.assertEqual(self.instances[0].password_queries, 0)
        self.assertEqual(self.copies, ['000001'])
        self.assertEqual(self.ui.panels, [])

    def test_alias_collision_requires_confirmation(self):
        self.manager.login(login_request(save_alias='same'))
        self.ui = UI(choices=[1], confirm=False)
        self.manager.login(login_request(save_alias='same'))
        self.assertEqual(self.store.get('same')['identity']['username'], 'alice')

    def test_picker_cancellation_copies_nothing(self):
        self.ui = UI(choices=[None])
        result = self.manager.login(login_request())
        self.assertTrue(result['ok'])
        self.assertEqual(self.copies, [])
        self.assertEqual(self.instances[0].password_queries, 0)
        self.assertEqual(self.instances[0].otp_queries, 0)

    def test_otp_alias_reads_code_once_without_password_scan(self):
        self.factory.passwords = []
        self.manager.login(login_request(save_alias='code'))
        self.assertEqual(self.instances[0].otp_queries, 0)
        self.ui = UI()
        self.manager.login(login_request(domain='', alias='code'))
        self.assertEqual(self.copies, ['000001'])
        self.assertEqual(self.instances[0].otp_queries, 1)

    def test_metadata_can_omit_optional_source_without_losing_binding(self):
        self.factory.passwords = []
        self.factory.codes = [{'username': 'alice', 'domain': 'example.com', 'source': 'Personal', 'code': 'unused'}]
        original = self.factory.entries
        def entries(instance, kind):
            result = original(instance, kind)
            if kind == 'otp_list':
                return [{key: value for key, value in row.items() if key != 'source'} for row in result]
            return result
        self.factory.entries = entries
        self.manager.login(login_request(save_alias='code'))
        self.manager.login(login_request(domain='', alias='code'))
        self.assertEqual(self.copies, ['000001'])

    def test_metadata_never_retains_or_copies_a_code_value(self):
        rows = account_list([{'username': 'alice', 'domain': 'example.com', 'code': 'DO-NOT-RETAIN'}],
                            'otp', 'example.com', metadata_only=True)
        self.assertEqual(rows[0].value, '')
        from passwords_bridge.login_flow import LoginFlow
        flow = LoginFlow(self.manager, self.store, login_request(), self.ui)
        with self.assertRaises(CredentialLookupError): flow.copy(rows[0])
        self.assertEqual(self.copies, [])

    def test_missing_source_does_not_allow_ambiguous_factor_selection(self):
        codes = account_list([{'username': 'alice', 'domain': 'example.com', 'source': 'A', 'code': '111111'},
                              {'username': 'alice', 'domain': 'example.com', 'source': 'B', 'code': '222222'}],
                             'otp', 'example.com')
        identity = {'kind': 'otp', 'username': 'alice', 'sites': ['example.com'], 'title': ''}
        with self.assertRaises(CredentialLookupError): resolve_otp_metadata(codes, identity)

    def test_unsupported_metadata_does_not_eagerly_read_otp(self):
        original = self.factory.entries
        def entries(instance, kind):
            if kind == 'otp_list': raise BridgeError('metadata unavailable')
            return original(instance, kind)
        self.factory.entries = entries
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE'])
        self.assertEqual(self.instances[0].otp_queries, 0)

    def test_unsupported_metadata_falls_back_only_after_otp_click(self):
        original = self.factory.entries
        def entries(instance, kind):
            if kind == 'otp_list': raise BridgeError('metadata unavailable')
            return original(instance, kind)
        self.factory.entries = entries
        self.ui = UI(actions=['otp', 'done'])
        self.manager.login(login_request())
        self.assertEqual(self.copies, ['SECRET-ALICE', '000001'])
        self.assertEqual(self.instances[0].otp_queries, 1)


class AliasAndMenuTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = AliasStore(self.tmp.name)
        self.binding = {'domain': 'example.com', 'identity': account_list(PASSWORDS, 'password', 'example.com')[0].identity}
    def tearDown(self): self.tmp.cleanup()

    def test_alias_crud_and_permissions(self):
        self.store.put('work', self.binding)
        self.store.rename('work', '工作')
        self.assertEqual(self.store.get('工作')['domain'], 'example.com')
        self.assertEqual(stat.S_IMODE((Path(self.tmp.name) / 'aliases.json').stat().st_mode), 0o600)
        self.assertTrue(self.store.remove('工作'))
        self.assertEqual(self.store.all(), [])

    def test_alias_cannot_store_secret_fields(self):
        for binding in (dict(self.binding, password='SECRET'),
                        {'domain': 'example.com', 'identity': dict(self.binding['identity'], secret='SECRET')}):
            with self.assertRaises(BridgeError): self.store.put('bad', binding)
        self.assertFalse((Path(self.tmp.name) / 'aliases.json').exists())

    def test_corrupt_alias_file_is_not_overwritten(self):
        path = Path(self.tmp.name) / 'aliases.json'
        path.write_text('broken')
        with self.assertRaises(BridgeError): self.store.put('new', self.binding)
        self.assertEqual(path.read_text(), 'broken')

    def test_menu_is_metadata_only_and_arguments_are_validated(self):
        self.store.put('gh-work', self.binding)
        source = Path(__file__).resolve().parents[1] / 'src'
        for query in ('', 'gh', 'example.com', 'alias', 'alias add demo example.com', 'alias rename gh-work new', 'lock'):
            result = menu(query, self.store)
            self.assertNotIn('SECRET-', json.dumps(result))
            for item in result['items']:
                if 'arg' in item: validate_action(json.loads(item['arg']))
                self.assertTrue((source / item['icon']['path']).is_file())
        exact = menu('@gh-work', self.store)['items'][0]
        self.assertEqual(json.loads(exact['arg']), {'action': 'login', 'alias': 'gh-work'})
        self.assertEqual(exact['icon']['path'], 'icons/alias.png')

    def test_invalid_action_does_not_become_code(self):
        for action in ({'action': 'eval', 'script': 'bad'}, {'action': 'login', 'query': 'a', 'password': 'SECRET'}):
            with self.assertRaises(BridgeError): validate_action(action)

    def test_menu_no_longer_offers_separate_domain_or_original_host_paths(self):
        items = menu('g', self.store)['items']
        self.assertFalse(any('arg' in item for item in items))
        self.assertEqual(items[0]['title'], '继续输入')
        self.assertIn('网站简称、域名或 HTTP/HTTPS URL', items[0]['subtitle'])

    def test_alias_matches_keep_priority_over_keyword_search(self):
        self.store.put('work', self.binding)
        self.assertEqual(json.loads(menu('work', self.store)['items'][0]['arg']), {'action': 'login', 'alias': 'work'})
        self.assertEqual(json.loads(menu('@work', self.store)['items'][0]['arg']), {'action': 'login', 'alias': 'work'})

    def test_empty_menu_explains_unified_keyword_input(self):
        result = menu('', self.store)
        self.assertEqual(result['items'][0]['title'], '搜索网站或别名')
        self.assertIn('⌘↩ 验证码', result['items'][0]['subtitle'])
        self.assertNotIn('元数据', json.dumps(result, ensure_ascii=False))

    def test_catalog_menu_filters_in_alfred_and_carries_metadata_only(self):
        accounts = [{'identity': account_list(PASSWORDS, 'password', 'example.com',
                                               metadata_only=True)[0].identity,
                     'duplicate': False}]
        result = catalog_menu('example.com', accounts, 'ali', 'password')
        action = validate_action(json.loads(result['items'][0]['arg']))
        self.assertEqual(action['action'], 'select')
        self.assertEqual(action['identity']['username'], 'alice')
        self.assertNotIn('SECRET-', json.dumps(result))
        self.assertEqual(validate_action(json.loads(result['items'][0]['mods']['cmd']['arg']))['action'], 'select_otp')
        self.assertEqual(validate_action(json.loads(result['items'][0]['mods']['alt']['arg']))['action'], 'begin_alias')
        self.assertIn('复制密码', result['items'][0]['title'])
        self.assertEqual(result['items'][0]['subtitle'], 'alice · example.com')
        self.assertNotIn('⌘↩', result['items'][0]['subtitle'])
        self.assertEqual(result['items'][0]['icon']['path'], 'icon.png')
        self.assertEqual(result['items'][-1]['title'], '查找此网站的验证码')
        self.assertEqual(result['items'][-1]['icon']['path'], 'icons/otp.png')
        self.assertNotIn('元数据', json.dumps(result, ensure_ascii=False))
        self.assertEqual(json.loads(result['items'][-1]['arg']),
                         {'action': 'search', 'query': 'codes example.com ali'})
        fallback = catalog_menu('example.com', accounts, mode='otp', fallback=True)
        self.assertEqual(len(fallback['items']), 1)
        no_otp_accounts = [{'identity': accounts[0]['identity'], 'duplicate': False, 'has_otp': False}]
        no_otp = catalog_menu('example.com', no_otp_accounts, '', 'password', has_otp=False)
        self.assertEqual(len(no_otp['items']), 1)  # hides '查找此网站的验证码'
        self.assertFalse(no_otp['items'][0]['mods']['cmd']['valid'])
        self.assertEqual(validate_action(json.loads(no_otp['items'][0]['mods']['ctrl']['arg'])),
                         {'action': 'select', 'domain': 'example.com',
                          'identity': accounts[0]['identity'], 'display': True})

    def test_performance_log_accepts_only_allowlisted_shape_and_summarizes(self):
        self.assertEqual(format_log_event('perf|catalog_total|123'), 'perf catalog_total 123')
        self.assertEqual(format_log_event('prewarmed'), 'prewarmed')
        self.assertIsNone(format_log_event('perf|catalog_total|123 SECRET'))
        self.assertIsNone(format_log_event('example.com'))
        path = Path(self.tmp.name) / 'session.log'
        path.with_name('session.log.1').write_text('0 perf catalog_total 50\n')
        path.write_text('1 perf catalog_total 100\n2 perf catalog_total 200\n'
                        '3 copied_password\n4 perf unknown_phase 999\n')
        rendered = stats_menu(path)
        self.assertIn('平均 117 ms', rendered['items'][0]['title'])
        self.assertEqual(rendered['items'][0]['icon']['path'], 'icons/stats.png')
        self.assertNotIn('example.com', json.dumps(rendered))


@unittest.skipUnless(sys.platform == 'darwin', 'AppKit and Darwin peer credentials required')
class InteractiveNativeTests(unittest.TestCase):
    def test_native_picker_and_display_components(self):
        script = Path(__file__).resolve().parents[1] / 'src/passwords_bridge/local_ui.js'
        result = subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', str(script), '--selftest'],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('selftest passed', result.stdout)

    def test_interactive_rpc_never_returns_displayed_secret(self):
        with tempfile.TemporaryDirectory(prefix='pw-ui-ipc-', dir='/tmp') as root:
            ready = threading.Event()
            copies, panels = [], []
            ui = UI(actions=['otp', 'done'])
            thread = threading.Thread(target=broker.serve, kwargs={
                'root': root, 'monitor_factory': Monitor, 'session_factory': CatalogSession,
                'copier': lambda value, delay: copies.append(value), 'ready': ready,
                'ui_factory': lambda manager, flow: ui})
            thread.start()
            try:
                self.assertTrue(ready.wait(5))
                reply = client.rpc(login_request(), Path(root))
                self.assertTrue(reply['ok'])
                self.assertEqual(copies, ['SECRET-ALICE', '000001'])
                self.assertNotIn('SECRET-', json.dumps(reply))
                self.assertNotIn('000001', json.dumps(reply))
                self.assertNotIn('SECRET-', (Path(root) / 'session.log').read_text())
            finally:
                try: client.rpc({'op': 'stop'}, Path(root))
                except client.Unavailable: pass
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())

    def test_catalog_rpc_returns_only_metadata_then_selects_without_picker(self):
        with tempfile.TemporaryDirectory(prefix='pw-catalog-ipc-', dir='/tmp') as root:
            ready = threading.Event()
            copies, ui = [], UI(actions=['done'])
            thread = threading.Thread(target=broker.serve, kwargs={
                'root': root, 'monitor_factory': Monitor, 'session_factory': CatalogSession,
                'copier': lambda value, delay: copies.append(value), 'ready': ready,
                'ui_factory': lambda manager, flow: ui})
            thread.start()
            try:
                self.assertTrue(ready.wait(5))
                catalog = client.rpc(catalog_request(), Path(root))
                self.assertTrue(catalog['ok'])
                self.assertNotIn('SECRET-', json.dumps(catalog))
                chosen = catalog['accounts'][1]['identity']
                selected = client.rpc(select_request(chosen), Path(root))
                self.assertTrue(selected['ok'])
                self.assertEqual(copies, ['SECRET-BOB'])
                self.assertEqual(ui.pickers, [])
                self.assertNotIn('SECRET-', json.dumps(selected))
                log = (Path(root) / 'session.log').read_text()
                self.assertIn(' perf catalog_total ', log)
                self.assertIn(' perf catalog_reply ', log)
                self.assertIn(' perf password_value ', log)
                self.assertNotIn('example.com', log)
                self.assertNotIn('alice', log)
                self.assertNotIn('bob', log)
            finally:
                try: client.rpc({'op': 'stop'}, Path(root))
                except client.Unavailable: pass
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())


class LocalUITransportTests(unittest.TestCase):
    def test_password_dialog_uses_compact_native_copy_card(self):
        account = account_list(PASSWORDS, 'password', 'example.com')[0]
        ui = LocalUI()
        with patch.object(ui, 'run', return_value={'action': 'done'}) as dialog:
            ui.copied(account, account.value, True, True, 45)
        payload = dialog.call_args.args[0]
        self.assertEqual(payload['title'], '密码已复制')
        self.assertEqual(payload['message'].splitlines(),
                         [account.label + ' · ' + account.username, ' · '.join(account.sites)])
        self.assertEqual(payload['buttons'][-1]['label'], '设置别名…')

    def test_hidden_display_does_not_send_secret_to_window(self):
        account = account_list(PASSWORDS, 'password', 'example.com')[0]
        ui = LocalUI()
        with patch.object(ui, 'run', return_value={'action': 'done'}) as dialog:
            ui.copied(account, account.value, True, False, 45)
        dialog.assert_not_called()

    def test_otp_never_opens_a_value_window(self):
        account = account_list([{'username': 'alice', 'domain': 'example.com', 'code': '123456'}], 'otp', 'example.com')[0]
        ui = LocalUI()
        with patch.object(ui, 'run') as dialog:
            self.assertEqual(ui.copied(account, account.value, False, True, 45), 'done')
        dialog.assert_not_called()

    def test_plaintext_uses_stdin_not_process_arguments(self):
        original = subprocess.Popen
        captured = []
        def child(args, **kwargs):
            captured.append(args)
            code = 'import json,sys; d=json.load(sys.stdin); assert d["value"]=="SYNTHETIC-SECRET"; print(json.dumps({"action":"done"}))'
            return original([sys.executable, '-c', code], **kwargs)
        with patch('passwords_bridge.local_ui.subprocess.Popen', side_effect=child):
            result = LocalUI().run({'kind': 'secret', 'value': 'SYNTHETIC-SECRET'})
        self.assertEqual(result, {'action': 'done'})
        self.assertNotIn('SYNTHETIC-SECRET', repr(captured))

    def test_lock_guard_terminates_the_owned_window(self):
        original, children = subprocess.Popen, []
        def child(args, **kwargs):
            process = original([sys.executable, '-c', 'import time; time.sleep(20)'], **kwargs)
            children.append(process)
            return process
        def locked(): raise SessionExpired('locked')
        with patch('passwords_bridge.local_ui.subprocess.Popen', side_effect=child), self.assertRaises(SessionExpired):
            LocalUI(guard=locked).run({'kind': 'secret', 'value': 'SYNTHETIC'})
        self.assertIsNotNone(children[0].poll())

    def test_display_timeout_closes_the_window(self):
        original, children = subprocess.Popen, []
        def child(args, **kwargs):
            process = original([sys.executable, '-c', 'import sys,time;sys.stdin.read();time.sleep(20)'], **kwargs)
            children.append(process)
            return process
        with patch('passwords_bridge.local_ui.subprocess.Popen', side_effect=child):
            result = LocalUI(timeout=.2).run({'kind': 'secret', 'value': 'SYNTHETIC'})
        self.assertTrue(result['timed_out'])
        self.assertIsNotNone(children[0].poll())


if __name__ == '__main__': unittest.main()
