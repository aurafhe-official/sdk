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

    def check_provider(self, provider) -> dict:
        """Check the provisioned provider against a known addition. No keys are returned."""
        key_id = self.health()
        a, b = provider.encrypt_int(25), provider.encrypt_int(17)
        if not all(type(x) is Ciphertext and x.domain == 'int' and x.key_id == key_id for x in (a, b)):
            raise AuraError('PROVIDER_MISMATCH')
        result = self.evaluate('add', a, b)
        actual = provider.decrypt_int(result)
        if type(actual) is not int or actual != 42:
            raise AuraError('WRONG_RESULT')
        return dict(operation='add', verified=True)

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


_PINS = {
  "order-pass": "09b1664c0a3d335e5e4aa18daa351a238f016cd368634fd6d49148e940330c9a",
  "order-balance": "961b358c2cf6ca70f194fa282dbf91190ac87364333667291b03fd3c8e4ad7a1",
  "order-limit": "71134783c59eaaf58c47ebe957675d989ca6eeb8d0dbc9ec2866269860bba339",
  "order-zero": "9c23afcfb2f9058ed16850297b313e7409921d47cb6111e170e53543ce465855",
  "borrow-equal": "541beecd7fe2c890e1b3f767b257c726d4b8c8dac937ee4eddcbdc6efba53233",
  "borrow-excess": "bb7a41074f591f22a7fd73b96979b016166c802500d9b511a2e54df1261124f9",
  "borrow-max": "73fead6074f41280aaeb9d9440cc557bc4a825905515262e566930ea35547199"
}
CASES = tuple(_PINS)


def sample(case_id: str = 'order-pass') -> dict:
    """Request one fixed synthetic case. Requires the samples extra."""
    if type(case_id) is not str or case_id not in CASES:
        raise AuraError('INVALID_CASE')
    from base64 import urlsafe_b64encode, b64decode
    from hashlib import sha256
    import secrets
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        raise AuraError('INSTALL_SAMPLES_EXTRA') from None

    def encode(b):
        return urlsafe_b64encode(b).rstrip(b'=').decode('ascii')

    def decode(s):
        return b64decode(s + '=' * (-len(s) % 4), altchars=b'-_', validate=True)

    def canonical(obj):
        return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

    key = Ed25519PrivateKey.generate()
    nonce = secrets.token_urlsafe(32)
    data = _request('https://compute.afhe.io/v1/sandbox/jobs', {
        'caseId': case_id, 'nonce': nonce, 'key': encode(key.public_key().public_bytes_raw()),
        'signature': encode(key.sign(canonical(['aura.sandbox.v1', case_id, nonce])))
    })
    try:
        receipt = data['receipt']
        record = receipt['record']
        body = canonical(record)
        digest = sha256(body).hexdigest()
        if not (data['mode'] == 'recorded-synthetic' and data['requestSignatureChecked'] is True
                and digest == _PINS[case_id] == receipt['id'] and record['caseId'] == case_id
                and record['settled'] is False and record['source'] == data['mode']):
            raise AuraError('INVALID_RECEIPT')
        verifier = Ed25519PublicKey.from_public_bytes(decode('B2V4R7CUqmemhVQqYFHq515Dpa-woZt4K5wfea8ZCi0'))
        verifier.verify(decode(receipt['signature']), body)
    except (KeyError, TypeError, ValueError, InvalidSignature):
        raise AuraError('INVALID_RECEIPT') from None
    return dict(mode=data['mode'], caseId=case_id, decision=record['decision'],
                settled=False, receiptId=digest)
