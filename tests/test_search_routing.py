"""Search refinements must stay local and keep the selected account context."""

import json
import tempfile
import unittest
from unittest.mock import patch

from test_apple_passwords import app
from passwords_bridge.aliases import AliasStore
from passwords_bridge.menu import catalog_menu


BINDING = {'domain': 'github.com', 'identity': {'kind': 'password',
           'username': 'alice', 'title': 'Work', 'sites': ['github.com']}}
EMPTY = {'ok': True, 'mode': 'password', 'accounts': [], 'fallback': False}


class SearchRoutingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = AliasStore(self.temp.name)
        self.store.put('gh-work', BINDING)
    def tearDown(self): self.temp.cleanup()

    def test_alias_prefix_is_local_with_an_explicit_website_option(self):
        with patch.object(app, 'request_catalog', return_value=EMPTY) as request:
            response = app.direct_menu('gh', self.store)
        request.assert_not_called()
        actions = [json.loads(row['arg']) for row in response['items'] if 'arg' in row]
        self.assertEqual(actions[0], {'action': 'login', 'alias': 'gh-work'})
        self.assertIn({'action': 'search', 'query': 'gh.com'}, actions)

    def test_explicit_website_still_queries_even_with_matching_alias_prefix(self):
        self.store.put('github-work', BINDING)
        with patch.object(app, 'request_catalog', return_value=EMPTY) as request:
            app.direct_menu('github.com', self.store)
        self.assertEqual(request.call_args.args[:2], ('github.com', 'password'))

    def test_command_prefixes_stay_local_with_explicit_site_choice(self):
        with patch.object(app, 'request_catalog') as request:
            for prefix, command in [('lo', 'lock'), ('loc', 'lock'), ('sta', 'stats'),
                                    ('se', 'setup'), ('al', 'alias'), ('sho', 'show '),
                                    ('he', 'help'), ('cod', 'codes ')]:
                with self.subTest(prefix=prefix):
                    result = app.direct_menu(prefix, self.store)
                    actions = [json.loads(row['arg']) for row in result['items']]
                    self.assertEqual(actions[0], {'action': 'search', 'query': command})
                    self.assertEqual(actions[-1], {'action': 'search', 'query': prefix + '.com'})
            self.assertIn('验证码', app.direct_menu('codes', self.store)['items'][0]['title'])
        request.assert_not_called()

    def test_alias_prefix_beats_username_and_reads_store_once(self):
        other = dict(BINDING, identity=dict(BINDING['identity'], username='gh-personal'))
        self.store.put('aaa', other)
        with patch.object(app, 'request_catalog') as request:
            for command in (app.direct_menu, app.show_menu):
                with patch.object(self.store, 'all', wraps=self.store.all) as read:
                    result = command('gh', self.store)
                    self.assertEqual(json.loads(result['items'][0]['arg'])['alias'], 'gh-work')
                    read.assert_called_once_with()
        request.assert_not_called()

    def test_otp_alias_never_turns_into_a_pshow_site_search(self):
        self.store.put('auth', dict(BINDING, identity=dict(BINDING['identity'], kind='otp')))
        self.store.put('auth-work', BINDING)
        with patch.object(app, 'request_catalog') as request:
            for query in ('auth', '@AUTH'):
                row = app.show_menu(query, self.store)['items'][0]
                self.assertFalse(row['valid'])
                self.assertIn('验证码', row['title'])
            self.assertIn('验证码', app.direct_menu('auth', self.store)['items'][0]['title'])
        request.assert_not_called()

    def test_explicit_site_and_filter_skip_alias_file(self):
        with patch.object(self.store, 'all', side_effect=AssertionError('unexpected alias read')), \
             patch.object(app, 'request_catalog', return_value=EMPTY) as request:
            for command in (app.direct_menu, app.show_menu):
                for query in ('https://example.com/login', 'example.com', 'example alice'):
                    command(query, self.store)
            self.assertEqual(request.call_count, 6)

    def test_malformed_hosts_stay_local(self):
        with patch.object(app, 'request_catalog') as request:
            for query in ('https://@example.com', 'https://example.com:bad', 'example.com:65536',
                          'example.com:', 'example.com..', 'example.com:0',
                          '.'.join(['a' * 63] * 4)):
                with self.subTest(query=query):
                    self.assertIsNone(app.catalog_query(query))
                    app.direct_menu(query, self.store)
                    app.show_menu(query, self.store)
        request.assert_not_called()

    def test_busy_search_reruns_only_metadata_in_both_modes(self):
        with patch.object(app, 'request_catalog', return_value={
                'ok': False, 'catalog_busy': True, 'message': '正在更新账号列表…'}), \
             patch.object(app, 'open_alfred_search') as reopen:
            for command in (app.direct_menu, app.show_menu):
                result = command('example.com', self.store)
                self.assertEqual(result['rerun'], .2)
                self.assertFalse(result['items'][0]['valid'])
                self.assertNotIn('arg', result['items'][0])
        reopen.assert_not_called()

    def test_pairing_resume_keeps_mode_and_filter_without_url_parameters(self):
        query = 'https://example.com/private?ref=fixture#part alice 工作'
        with patch.object(app, 'request_catalog', return_value=dict(EMPTY, paired_now=True)), \
             patch.object(app, 'open_alfred_search') as reopen:
            app.show_menu(query, self.store, standalone=True)
            reopen.assert_called_once_with('example.com alice 工作',
                                           keyword_var='showkeyword', default_keyword='pshow')
            app.direct_menu('show ' + query, self.store)
            reopen.assert_called_with('show example.com alice 工作')
            app.direct_menu('codes ' + query, self.store)
            reopen.assert_called_with('codes example.com alice 工作')

    def test_ranking_preserves_exact_identity_and_disables_duplicates(self):
        users = ['a-alice', 'alice-two', 'ALICE', 'alice', 'bob']
        for mode in ('password', 'otp'):
            records = [{'identity': dict(BINDING['identity'], kind=mode, username=user,
                                         title='Alice' if user == 'bob' else ''),
                        'duplicate': False} for user in users]
            result = catalog_menu('github.com', records, 'alice', mode, has_otp=False)
            ordered = [json.loads(row['arg'])['identity']['username']
                       for row in result['items'] if json.loads(row['arg'])['action'] == 'select']
            self.assertEqual(ordered, ['alice', 'ALICE', 'bob', 'alice-two', 'a-alice'])
            records[3]['duplicate'] = True
            first = catalog_menu('github.com', records, 'alice', mode)['items'][0]
            self.assertFalse(first['valid'])
            self.assertNotIn('arg', first)

    def test_explicit_alias_search_never_looks_up_a_website(self):
        with patch.object(app, 'request_catalog', return_value=EMPTY) as request:
            found = app.direct_menu('@gh', self.store)
            missing = app.direct_menu('@missing', self.store)
        request.assert_not_called()
        self.assertEqual(json.loads(found['items'][0]['arg'])['alias'], 'gh-work')
        self.assertIn('别名', missing['items'][0]['title'])
        self.assertFalse(missing['items'][0]['valid'])

    def test_exact_and_chinese_aliases_remain_available(self):
        self.store.put('工作', BINDING)
        with patch.object(app, 'request_catalog', return_value=EMPTY) as request:
            for query, expected in [('gh-work', 'gh-work'), ('工作', '工作'), ('@工作', '工作')]:
                response = app.direct_menu(query, self.store)
                self.assertEqual(json.loads(response['items'][0]['arg'])['alias'], expected)
        request.assert_not_called()

    def test_switching_between_passwords_and_codes_preserves_filter(self):
        response = catalog_menu('github.com', [], 'alice 工作', mode='password')
        action = json.loads(response['items'][-1]['arg'])
        self.assertEqual(action, {'action': 'search', 'query': 'codes github.com alice 工作'})
        response = catalog_menu('github.com', [], 'alice 工作', mode='otp')
        self.assertEqual(json.loads(response['items'][-1]['arg']),
                         {'action': 'search', 'query': 'github.com alice 工作'})

    def test_switching_lists_never_routes_intranet_to_dot_com(self):
        for mode, expected in [('password', 'otp'), ('otp', 'password')]:
            response = catalog_menu('intranet', [], 'alice 工作', mode=mode)
            query = json.loads(response['items'][-1]['arg'])['query']
            self.assertEqual(app.catalog_query(query), ('intranet', 'alice 工作', expected))


if __name__ == '__main__': unittest.main()
