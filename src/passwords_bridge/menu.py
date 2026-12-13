"""Alfred's single entry point. Menu generation never opens the password vault."""

import json

from .accounts import Account, display_text, validate_identity
from .aliases import AliasStore, alias_name
from .browser import BridgeError
from .alias_editor import AliasEditor


def with_icon(item, name):
    item['icon'] = {'path': 'icon.png' if name == 'password' else f'icons/{name}.png'}
    return item


def action_item(title, subtitle, action, icon=None, **values):
    item = {'title': title, 'subtitle': subtitle,
            'arg': json.dumps(dict(action=action, **values), ensure_ascii=False)}
    return with_icon(item, icon) if icon else item


def matching_aliases(records, needle):
    """Rank a name the user typed ahead of incidental metadata matches."""
    query = needle.casefold()
    exact, prefixes, other = [], [], []
    for record in records:
        name = record['name'].casefold()
        if name == query:
            exact.append(record)
        elif name.startswith(query):
            prefixes.append(record)
        else:
            identity = record['identity']
            if query in ' '.join((name, record['domain'], identity['username'], identity['title'])).casefold():
                other.append(record)
    return exact + prefixes + other


def alias_item(record, management=False, display=False):
    identity = record['identity']
    subtitle = display_text(' · '.join(filter(None, (record['domain'], identity['username'], identity['title']))))
    if display:
        item = action_item('显示并复制密码 · ' + record['name'], subtitle,
                           'login', icon='show', alias=record['name'], display=True)
        item['mods'] = {
            'alt': {'arg': json.dumps({'action': 'rename', 'name': record['name']}),
                    'subtitle': '在 Alfred 中重命名别名'},
        }
        if identity['kind'] == 'password':
            item['mods']['cmd'] = {'arg': json.dumps({'action': 'select_otp', 'domain': record['domain'], 'identity': identity}),
                                   'subtitle': '直接复制这个账号的验证码'}
        return item
    title = ('复制验证码 · ' if identity['kind'] == 'otp' else '') + record['name']
    item = action_item(title, subtitle, 'login', icon='alias', alias=record['name'])
    if management:
        item['mods'] = {
            'cmd': {'arg': json.dumps({'action': 'rename', 'name': record['name']}), 'subtitle': '重命名别名'},
            'alt': {'arg': json.dumps({'action': 'remove', 'name': record['name']}), 'subtitle': '删除别名（不删除密码）'},
        }
    else:
        item['mods'] = {
            'alt': {'arg': json.dumps({'action': 'rename', 'name': record['name']}), 'subtitle': '在 Alfred 中重命名别名'},
        }
        if identity['kind'] == 'password':
            item['mods']['cmd'] = {'arg': json.dumps({'action': 'select_otp', 'domain': record['domain'], 'identity': identity}),
                                   'subtitle': '直接复制这个账号的验证码'}
            item['mods']['ctrl'] = {'arg': json.dumps({'action': 'login', 'alias': record['name'], 'display': True}),
                                    'subtitle': '复制并显示密码浮窗，方便手打'}
    return item


def site_query(domain):
    """Preserve single-label intranet hosts across Alfred search actions."""
    return domain if '.' in domain else 'https://' + domain


def _account_rank(identity, needle):
    username, title = identity['username'], identity['title']
    if username == needle:
        return 0
    query = needle.casefold()
    if username.casefold() == query:
        return 1
    if title.casefold() == query:
        return 2
    if username.casefold().startswith(query) or title.casefold().startswith(query):
        return 3
    return 4


def catalog_menu(domain, records, needle='', mode='password', fallback=False, has_otp=None, display=False):
    """Render secret-free account metadata directly in Alfred."""
    if mode not in ('password', 'otp'):
        raise BridgeError('账号列表类型无效。')
    terms = needle.casefold().split()
    ranked = []
    for record in records:
        if (not isinstance(record, dict) or
                not {'identity', 'duplicate'} <= set(record) <= {'identity', 'duplicate', 'has_otp'} or
                type(record['duplicate']) is not bool or
                type(record.get('has_otp', True)) is not bool):
            continue
        try:
            identity = validate_identity(record['identity'])
        except BridgeError:
            continue
        account = Account(identity, '', record['duplicate'], record.get('has_otp', True))
        searchable = ' '.join([account.label, account.username, *account.sites,
                               '密码' if account.kind == 'password' else '验证码']).casefold()
        if not all(term in searchable for term in terms):
            continue
        row = account.row(len(ranked))
        if display and account.kind == 'password':
            title, icon_name = '显示并复制密码 · ' + account.label, 'show'
        else:
            title = ('复制密码 · ' if account.kind == 'password' else '复制验证码 · ') + account.label
            icon_name = account.kind
        item = {
            'title': title,
            # Keep the ordinary row calm: Alfred replaces this text with each
            # modifier's action while the user holds that key.
            'subtitle': row['username'] + ' · ' + row['sites'],
            'match': searchable,
            'valid': not account.duplicate,
        }
        with_icon(item, icon_name)
        if not account.duplicate:
            select_payload = {'action': 'select', 'domain': domain, 'identity': identity}
            if display and account.kind == 'password':
                select_payload['display'] = True
            item['arg'] = json.dumps(select_payload, ensure_ascii=False)
            item['mods'] = {'alt': {
                'arg': json.dumps({'action': 'begin_alias', 'domain': domain, 'identity': identity}, ensure_ascii=False),
                'subtitle': '在 Alfred 输入别名，不读取密码',
            }}
            if account.kind == 'password':
                if not display:
                    item['mods']['ctrl'] = {
                        'arg': json.dumps({'action': 'select', 'domain': domain,
                                           'identity': identity, 'display': True}, ensure_ascii=False),
                        'subtitle': '复制并显示密码浮窗，方便手打',
                    }
                if account.has_otp:
                    item['mods']['cmd'] = {
                        'arg': json.dumps({'action': 'select_otp', 'domain': domain, 'identity': identity}, ensure_ascii=False),
                        'subtitle': '直接复制这个账号的验证码',
                    }
                else:
                    item['mods']['cmd'] = {
                        'valid': False,
                        'subtitle': '此账号没有验证码',
                    }
        else:
            item['subtitle'] = '记录标识重复，请先在系统「密码」中区分。'
        ranked.append((_account_rank(identity, needle) if terms else 0, item))
    if terms:
        ranked.sort(key=lambda pair: pair[0])
    items = [item for _, item in ranked]
    if not items:
        items.append(with_icon({
            'title': '没有匹配的密码账号' if mode == 'password' else '没有匹配的验证码账号',
            'subtitle': '可继续修改 Alfred 输入框中的搜索词。',
            'valid': False,
        }, 'search'))
    if has_otp is None:
        site_has_otp = any(
            isinstance(record, dict) and record.get('has_otp', True) is True
            for record in records
        ) if records else True
    else:
        site_has_otp = bool(has_otp)
    if mode == 'password':
        if site_has_otp and not display:
            switch = ('codes ' + site_query(domain) + (' ' + needle if needle else ''), '查找此网站的验证码',
                      '回车选择验证码账号；有验证码的密码条目也可按 ⌘↩ 直接复制')
            items.append(action_item(switch[1], switch[2], 'search', icon='otp', query=switch[0]))
    elif not fallback:
        items.append(action_item('返回密码列表', '回车选择要复制的密码',
                                 'search', icon='password', query=site_query(domain) + (' ' + needle if needle else '')))
    return {'items': items}


def alias_editor_menu(query, store, editor):
    draft = editor.current()
    if draft is None:
        return {'items': [with_icon({'title': '请先选择要设置别名的账号',
                                     'subtitle': '在账号条目按 ⌥↩，或在密码窗口点击「设置别名」',
                                     'valid': False}, 'alias')]}
    name = query[len('alias save'):].strip()
    binding = draft['binding']
    target = display_text(binding['domain'] + ' · ' + binding['identity']['username'] + ' · ' + binding['identity']['title'])
    if not name:
        return {'items': [with_icon({'title': '输入别名，例如 gh-work',
                                     'subtitle': '绑定账号：' + target,
                                     'valid': False}, 'alias')]}
    name = alias_name(name)
    existing = next((item for item in store.all() if item['name'].casefold() == name.casefold()), None)
    replace = bool(existing and any(existing[key] != binding[key] for key in ('domain', 'identity')))
    verb = '更新已有别名' if replace else '保存别名'
    return {'items': [action_item(verb + ' “' + name + '”',
                                  '回车确认 · ' + target, 'save_alias_draft',
                                  icon='alias', draft=draft['id'], name=name, replace=replace)]}


def menu(query, store=None, editor=None, records=None):
    store = store or AliasStore()
    query = query.strip()
    if query == 'alias save' or query.startswith('alias save '):
        return alias_editor_menu(query, store, editor or AliasEditor(store.root))
    if query == 'setup':
        return {'items': [action_item('准备密码扩展', '首次使用时准备并校验扩展',
                                      'setup', icon='setup')]}
    if query == 'lock':
        return {'items': [action_item('锁定当前会话', '下次使用时重新配对',
                                      'lock', icon='lock')]}
    if query == 'codes':
        return {'items': [with_icon({'title': '输入网站以查找验证码',
                                     'subtitle': '例如 pass codes github · 选中账号后回车复制',
                                     'valid': False}, 'otp')]}
    if query == 'help':
        return {'items': [
            with_icon({'title': '搜索网站或别名',
                       'subtitle': '例如 github · ↩ 复制密码 · ⌘↩ 验证码 · ⌃↩ 显示密码 · ⌥↩ 别名',
                       'valid': False}, 'search'),
            action_item('显示密码（方便手打）', '输入 pass show 关键词，或直接使用 pshow 关键词',
                        'search', icon='show', query='show '),
            action_item('管理别名', '查看、重命名或删除已保存的别名',
                        'search', icon='alias', query='alias'),
            action_item('首次使用：初始化', '准备密码扩展', 'setup', icon='setup'),
            action_item('性能统计', '查看各步骤耗时', 'search', icon='stats', query='stats'),
            action_item('锁定会话', '清除当前授权与内存缓存', 'lock', icon='lock'),
        ]}
    if query.startswith('alias add '):
        parts = query.split(maxsplit=3)
        if len(parts) != 4:
            return {'items': [{'title': '用法：pass alias add 别名 网站域名 [用户名]', 'valid': False}]}
        name = alias_name(parts[2])
        return {'items': [action_item('添加别名 ' + name, '查询账号并选择要绑定的条目',
                                      'bind', icon='alias', name=name, query=parts[3])]}
    if query.startswith('alias remove '):
        name = alias_name(query.split(maxsplit=2)[2])
        return {'items': [action_item('删除别名 ' + name, '仅删除本地别名，不删除密码',
                                      'remove', icon='alias', name=name)]}
    if query.startswith('alias rename '):
        parts = query.split()
        if len(parts) not in (3, 4):
            return {'items': [{'title': '用法：pass alias rename 旧别名 [新别名]', 'valid': False}]}
        values = {'name': alias_name(parts[2])}
        if len(parts) == 4: values['new'] = alias_name(parts[3])
        return {'items': [action_item('重命名别名 ' + values['name'], '保留原账号绑定',
                                      'rename', icon='alias', **values)]}

    if records is None:
        records = store.all()
    alias_mode = query == 'alias' or query.startswith('alias ')
    needle = query[5:].strip() if alias_mode else query.lstrip('@')
    matches = matching_aliases(records, needle)
    items = [alias_item(record, management=alias_mode) for record in matches]
    if not query:
        items += [with_icon({'title': '搜索网站或别名',
                             'subtitle': '输入 github · ↩ 复制密码 · ⌘↩ 验证码 · ⌃↩ 显示密码 · ⌥↩ 别名',
                             'valid': False}, 'search'),
                  action_item('显示密码', '需要对照手打时使用，也可直接输入 pshow 关键词',
                              'search', icon='show', query='show '),
                  action_item('管理别名', '查看、重命名或删除别名',
                              'search', icon='alias', query='alias'),
                  action_item('锁定会话', '清除当前授权与内存缓存',
                              'lock', icon='lock'),
                  action_item('帮助与设置', '使用说明、初始化、性能统计',
                              'search', icon='help', query='help')]
    elif not items and (alias_mode or query.startswith('@')):
        items = [with_icon({'title': '没有匹配的别名',
                            'subtitle': '输入 pass alias 查看已有别名',
                            'valid': False}, 'alias')]
    elif not items:
        items = [with_icon({'title': '继续输入',
                            'subtitle': '请输入英文网站简称、域名或 HTTP/HTTPS URL',
                            'valid': False}, 'search')]
    if alias_mode:
        items.append(with_icon({'title': '回车使用 · ⌘↩ 重命名 · ⌥↩ 删除',
                                'subtitle': '新别名可从账号条目或密码窗口开始设置',
                                'valid': False}, 'alias'))
    return {'items': items}


def validate_action(action):
    if not isinstance(action, dict) or not isinstance(action.get('action'), str):
        raise BridgeError('操作格式无效。')
    if action['action'] in ('select', 'select_otp', 'begin_alias'):
        allowed_keys = ({'action', 'domain', 'identity'}, {'action', 'domain', 'identity', 'display'}) if action['action'] == 'select' else ({'action', 'domain', 'identity'},)
        if (set(action) not in allowed_keys or not isinstance(action['domain'], str) or
                ('display' in action and type(action['display']) is not bool)):
            raise BridgeError('账号选择操作格式无效。')
        action = dict(action)
        action['identity'] = validate_identity(action['identity'])
        return action
    if action['action'] == 'save_alias_draft':
        if (set(action) != {'action', 'draft', 'name', 'replace'} or
                not isinstance(action['draft'], str) or len(action['draft']) != 32 or
                type(action['replace']) is not bool):
            raise BridgeError('别名保存操作无效。')
        return dict(action, name=alias_name(action['name']))
    if action['action'] == 'login' and 'display' in action:
        if type(action['display']) is not bool:
            raise BridgeError('操作格式无效。')
        base = {key: value for key, value in action.items() if key != 'display'}
        if set(base) not in ({'action', 'query'}, {'action', 'alias'}) or any(not isinstance(value, str) for value in base.values()):
            raise BridgeError('操作格式无效。')
        return dict(action)
    allowed = {
        'login': ({'action', 'query'}, {'action', 'alias'}),
        'bind': ({'action', 'name', 'query'},),
        'search': ({'action', 'query'},),
        'search_show': ({'action', 'query'},),
        'rename': ({'action', 'name'}, {'action', 'name', 'new'}),
        'remove': ({'action', 'name'},),
        'prompt': ({'action'},), 'setup': ({'action'},), 'lock': ({'action'},), 'help': ({'action'},),
    }
    if set(action) not in allowed.get(action['action'], ()) or any(not isinstance(value, str) for value in action.values()):
        raise BridgeError('操作格式无效。')
    return action
