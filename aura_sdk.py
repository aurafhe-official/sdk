"""AURA HTTPS client for pre-encrypted operands. Python 3.10+, standard library."""
from dataclasses import dataclass, field
import json
import re
import ssl
import urllib.request
from urllib.error import HTTPError

_ENGINE = 'https://api.afhe.io:8443'
_LIMIT = 2 ** 21
_OPS = {'add':'Add', 'sub':'Substract', 'mul':'Multiply', 'div':'Divide'}
_DOMAINS = {'int':'Int', 'float':'Float'}


class AuraError(Exception):
    """Sanitized failure without response bodies or credentials."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _request(url, body=None, token=None):
    headers = {'Accept': 'application/json'}
    if token is not None:
        headers['Authorization'] = 'Bearer ' + token
    data = None
    if body is not None:
        headers['Content-Type'] = 'application/json'
        data = json.dumps(body, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data, headers)
    client = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with client.open(req, timeout=15) as response:
            if response.status != 200 or response.headers.get_content_type() != 'application/json':
                raise AuraError('INVALID_RESPONSE')
            raw = response.read(2 * _LIMIT + 1)
            if len(raw) > 2 * _LIMIT:
                raise AuraError('RESPONSE_LIMIT')
            result = json.loads(raw.decode())
            if not isinstance(result, dict):
                raise AuraError('INVALID_RESPONSE')
            return result
    except HTTPError as err:
        err.close()
        raise AuraError(f'HTTP_{err.code}') from None
    except AuraError:
        raise
    except Exception:
        raise AuraError('CONNECTION_OR_PROTOCOL_FAILED') from None


def status():
    data = _request('https://compute.afhe.io/api/status')
    service = data.get('service')
    if not (isinstance(service, dict) and isinstance(service.get('tls'), str)
            and isinstance(data.get('sandbox'), str) and isinstance(data.get('nativeJobs'), bool)):
        raise AuraError('INVALID_RESPONSE')
    return dict(sandbox=data['sandbox'], nativeJobs=data['nativeJobs'], tls=service['tls'])


def _key(s):
    return isinstance(s, str) and re.fullmatch(r'[\w.:-]{1,128}', s, re.ASCII)


def _opaque(s):
    return (type(s) is str and 16 <= len(s) <= _LIMIT and s.isascii()
            and s.isprintable() and ' ' not in s and not re.fullmatch(r'[+0-9.eE-]+', s))


@dataclass(frozen=True)
class Ciphertext:
    domain: str
    key_id: str
    ciphertext: str = field(repr=False)


@dataclass(frozen=True)
class Client:
    token: str | None = field(default=None, repr=False)

    def __post_init__(self):
        if self.token is not None and not (type(self.token) is str and
                                          re.fullmatch(r'[!-~]{16,4096}', self.token)):
            raise AuraError('INVALID_TOKEN')

    def health(self):
        h = _request(_ENGINE + '/health', token=self.token)
        if (h.get('status') != 'ok' or h.get('role') != 'compute'
                or h.get('secretKeyLoaded') is not False or not _key(h.get('keyId'))):
            raise AuraError('COMPUTE_ONLY_REQUIRED')
        return h['keyId']

    def evaluate(self, operation: str, left: Ciphertext, right: Ciphertext) -> Ciphertext:
        if not (type(left) is Ciphertext and type(right) is Ciphertext and _key(left.key_id)
                and left.key_id == right.key_id and left.domain == right.domain
                and _opaque(left.ciphertext) and _opaque(right.ciphertext)):
            raise AuraError('INVALID_OPERANDS')
        if operation not in _OPS or left.domain not in _DOMAINS:
            raise AuraError('INVALID_OPERATION')
        fn = _OPS[operation] + 'Cipher' + _DOMAINS[left.domain]
        available = _request(_ENGINE + '/functions', token=self.token).get('arity2')
        if not isinstance(available, list) or fn not in available:
            raise AuraError('UNSUPPORTED_OPERATION')
        if self.health() != left.key_id:
            raise AuraError('KEY_MISMATCH')
        body = {'fn':fn, 'args':[left.ciphertext, right.ciphertext]}
        data = _request(_ENGINE + '/call', body, self.token)
        if set(data) != {'result'} or not _opaque(data['result']):
            raise AuraError('INVALID_RESPONSE')
        return Ciphertext(left.domain, left.key_id, data['result'])
