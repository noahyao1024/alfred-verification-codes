"""Shared, side-effect-free IPC checks used by both the Alfred client and broker."""

from .aliases import alias_name
from .browser import BridgeError


PROTOCOL = 1
MAX_PACKET = 16384
FEATURES = (
    'interactive', 'lazy_otp', 'lazy_passwords', 'credential_cache',
    'alfred_catalog', 'performance_v1', 'native_ready_v1', 'prewarm_v1',
    'quick_actions_v1', 'pair_rerun_v1', 'cache_validation_v1',
    'otp_presence_v1', 'metadata_resilience_v1', 'catalog_wakeup_v1', 'extension_341_v1',
)


def validate_copy(request):
    if set(request) != {'op', 'mode', 'domain', 'username', 'clear_after', 'idle_seconds'}:
        raise BridgeError('复制请求格式无效。')
    if request['op'] != 'copy' or request['mode'] not in ('password', 'otp'):
        raise BridgeError('不支持的复制类型。')
    domain, username = request['domain'], request['username']
    if not isinstance(domain, str) or not domain.isascii() or not 1 <= len(domain) <= 253:
        raise BridgeError('网站域名无效。')
    for label in domain.split('.'):
        if (not label or len(label) > 63 or not label[0].isalnum() or not label[-1].isalnum() or
                any(not (char.isalnum() or char == '-') for char in label)):
            raise BridgeError('网站域名无效。')
    if not isinstance(username, str) or len(username) > 1024 or any(ord(c) < 32 for c in username):
        raise BridgeError('用户名无效。')
    for key, low, high in (('clear_after', 0, 86400), ('idle_seconds', 30, 1800)):
        if type(request[key]) is not int or not low <= request[key] <= high:
            raise BridgeError('会话或剪贴板时长超出允许范围。')
    return request


def validate_login(request):
    keys = {'op', 'domain', 'username', 'alias', 'save_alias', 'clear_after', 'idle_seconds', 'display', 'display_seconds'}
    if set(request) != keys or request['op'] != 'login':
        raise BridgeError('账号查询请求格式无效。')
    if not isinstance(request['alias'], str) or not isinstance(request['save_alias'], str):
        raise BridgeError('别名参数无效。')
    if request['alias']:
        alias_name(request['alias'])
        if request['domain'] or request['username'] or request['save_alias']:
            raise BridgeError('别名查询不能同时指定其他账号。')
    else:
        validate_copy({key: request[key] for key in ('domain', 'username', 'clear_after', 'idle_seconds')} |
                      {'op': 'copy', 'mode': 'password'})
    if request['save_alias']:
        alias_name(request['save_alias'])
    if (type(request['display']) is not bool or type(request['display_seconds']) is not int or
            not 10 <= request['display_seconds'] <= 180):
        raise BridgeError('显示设置无效。')
    # Alias requests still need the same numeric limits as ordinary copies.
    for key, low, high in (('clear_after', 0, 86400), ('idle_seconds', 30, 1800)):
        if type(request[key]) is not int or not low <= request[key] <= high:
            raise BridgeError('会话或剪贴板时长无效。')
    return request


def validate_catalog(request):
    if set(request) != {'op', 'mode', 'domain', 'idle_seconds'} or request['op'] != 'catalog':
        raise BridgeError('账号列表请求格式无效。')
    if request['mode'] not in ('password', 'otp'):
        raise BridgeError('账号列表类型无效。')
    validate_copy({'op': 'copy', 'mode': 'password', 'domain': request['domain'],
                   'username': '', 'clear_after': 0, 'idle_seconds': request['idle_seconds']})
    return request


def validate_warm(request):
    if (set(request) != {'op', 'idle_seconds'} or request['op'] != 'warm' or
            type(request['idle_seconds']) is not int or not 30 <= request['idle_seconds'] <= 1800):
        raise BridgeError('预热请求格式无效。')
    return request


def validate_select(request):
    keys = {'op', 'domain', 'identity', 'clear_after', 'idle_seconds', 'display', 'display_seconds'}
    if set(request) != keys or request['op'] not in ('select', 'select_otp'):
        raise BridgeError('账号选择请求格式无效。')
    validate_copy({'op': 'copy', 'mode': 'password', 'domain': request['domain'],
                   'username': '', 'clear_after': request['clear_after'],
                   'idle_seconds': request['idle_seconds']})
    from .accounts import validate_identity
    request = dict(request)
    request['identity'] = validate_identity(request['identity'])
    if (type(request['display']) is not bool or type(request['display_seconds']) is not int or
            not 10 <= request['display_seconds'] <= 180):
        raise BridgeError('显示设置无效。')
    return request
