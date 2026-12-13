"""Account metadata used for selection and aliases. Secret values stay in memory."""

from urllib.parse import urlsplit

from .browser import BridgeError
from .session import CredentialLookupError


def display_text(value, limit=300):
    return ''.join(c if ord(c) >= 32 else ' ' for c in str(value))[:limit]


def host(value):
    try:
        parsed = urlsplit(value if '://' in value else 'https://' + value)
        return (parsed.hostname or '').encode('idna').decode('ascii').lower().rstrip('.')
    except (ValueError, UnicodeError):
        return ''


def identity_key(identity):
    return (identity['kind'], identity['username'], identity['title'], tuple(identity['sites']))


def validate_identity(identity):
    """Validate metadata that may have made a round trip through Alfred."""
    if not isinstance(identity, dict) or set(identity) != {'kind', 'username', 'title', 'sites'}:
        raise BridgeError('账号标识格式无效。')
    if identity['kind'] not in ('password', 'otp'):
        raise BridgeError('账号类型无效。')
    for key, limit in (('username', 1024), ('title', 300)):
        value = identity[key]
        if not isinstance(value, str) or len(value) > limit or any(ord(char) < 32 for char in value):
            raise BridgeError('账号标识格式无效。')
    sites = identity['sites']
    if (not isinstance(sites, list) or not 1 <= len(sites) <= 64 or
            any(not isinstance(site, str) or not site or len(site) > 2048 or
                any(ord(char) < 32 for char in site) for site in sites) or
            sum(len(site) for site in sites) > 8192 or
            sites != sorted(set(sites))):
        raise BridgeError('账号网站标识无效。')
    return {'kind': identity['kind'], 'username': identity['username'],
            'title': identity['title'], 'sites': list(sites)}


class Account:
    # Keep rows lightweight on the Script Filter path. The default object repr
    # includes neither account metadata nor the in-memory value.
    __slots__ = ('identity', 'value', 'duplicate', 'has_otp')

    def __init__(self, identity, value, duplicate=False, has_otp=True):
        self.identity, self.value = identity, value
        self.duplicate, self.has_otp = duplicate, has_otp

    @property
    def username(self):
        return self.identity['username']

    @property
    def kind(self):
        return self.identity['kind']

    @property
    def label(self):
        title = self.identity['title'] or self.username or '未命名账号'
        return display_text(title)

    @property
    def sites(self):
        return self.identity['sites']

    def row(self, index):
        suffix = ' · 标识重复，请先在「密码」中区分' if self.duplicate else ''
        return {'index': index, 'title': ('密码 · ' if self.kind == 'password' else '验证码 · ') + self.label + suffix,
                'username': display_text(self.username or '（无用户名）'),
                'sites': display_text(' · '.join(self.sites), 600),
                'kind': self.kind}


def account_list(entries, kind, domain, username='', metadata_only=False):
    result = []
    seen = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        user = entry.get('USR' if kind == 'password' else 'username', '')
        value = '' if metadata_only else entry.get('PWD' if kind == 'password' else 'code')
        if not isinstance(user, str) or (username and user != username):
            continue
        if kind == 'password' and user == 'Passwords\xa0not\xa0saved':
            continue
        if metadata_only and kind == 'password' and entry.get('PWD') not in ('Not Included', None) and not isinstance(entry.get('PWD'), str):
            continue
        if not metadata_only and (not isinstance(value, str) or not value or value == 'Not Included'):
            continue
        if kind == 'password':
            sites = entry.get('sites') or [domain]
            title = entry.get('customTitle') or ''
        else:
            sites = [entry.get('domain') or domain]
            title = entry.get('source') or ''
        if not isinstance(sites, list) or not all(isinstance(site, str) for site in sites):
            continue
        identity = {'kind': kind, 'username': user, 'title': title if isinstance(title, str) else '',
                    'sites': sorted(set(sites))}
        item = Account(identity, value)
        first = seen.setdefault(identity_key(identity), item)
        if first is not item:
            first.duplicate = item.duplicate = True
        result.append(item)
    return sorted(result, key=lambda item: (item.username.casefold(), item.label.casefold(), item.sites))


def resolve_identity(accounts, identity):
    matches = [item for item in accounts if item.identity == identity]
    if len(matches) != 1 or matches[0].duplicate:
        raise CredentialLookupError('绑定的账号已变化或存在同名重复项，请按网站重新选择并更新别名。')
    return matches[0]


def resolve_otp_metadata(accounts, identity):
    # Apple's metadata response can omit `source`, which supplies our title.
    # Ignore only that absent optional field; never ignore username/site or pick
    # among multiple matching factors. Stored full aliases still use exact identity.
    matches = [item for item in accounts if item.kind == 'otp' and
               item.username == identity['username'] and item.sites == identity['sites'] and
               (not identity['title'] or item.identity['title'] == identity['title'])]
    if len(matches) != 1 or matches[0].duplicate:
        raise CredentialLookupError('验证码账号已变化或存在多条匹配，请重新选择并核对。')
    return matches[0]


def same_site(password, code):
    sites = {host(site) for site in password.sites} - {''}
    return any(host(site) in sites for site in code.sites)


def otp_matches(password, codes):
    # No cross-account fallback. A different domain needs an explicit selection.
    same_user = [item for item in codes if item.username == password.username]
    exact = [item for item in same_user if same_site(password, item)]
    return exact if exact else same_user
