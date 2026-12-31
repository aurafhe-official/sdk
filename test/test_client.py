import unittest
from unittest.mock import patch
from aura_sdk import AuraError, Ciphertext, Client, _NoRedirect

A = Ciphertext('int', 'owner', 'fixture-encrypted-A')
B = Ciphertext('int', 'owner', 'fixture-encrypted-B')
H = dict(status='ok', role='compute', secretKeyLoaded=False, keyId='owner')
F = dict(arity2=['AddCipherInt'])


class Protocol(unittest.TestCase):
    @patch('aura_sdk._request')
    def test_wire(self, req):
        req.side_effect = [F, H, {'result': B.ciphertext}]
        self.assertEqual(Client().evaluate('add', A, B), B)
        req.assert_called_with('https://api.afhe.io:8443/call',
                               {'fn':'AddCipherInt', 'args':[A.ciphertext, B.ciphertext]}, None)

    @patch('aura_sdk._request')
    def test_refusal(self, req):
        for change in [dict(keyId='other'), dict(role='owner'), dict(secretKeyLoaded=True)]:
            req.reset_mock()
            req.side_effect = [F, {**H, **change}]
            with self.assertRaises(AuraError):
                Client().evaluate('add', A, B)
            self.assertEqual(req.call_count, 2)

    @patch('aura_sdk._request')
    def test_bad_inputs(self, req):
        for op, arg in [('decrypt', B), ('add', '25'), ('add', Ciphertext('int','owner','25'))]:
            with self.assertRaises(AuraError):
                Client().evaluate(op, A, arg)
        req.assert_not_called()

    def test_no_redirect(self):
        self.assertIsNone(_NoRedirect().redirect_request(None))

    def test_redaction(self):
        self.assertNotIn(A.ciphertext, repr(A))
        self.assertNotIn('fixture', repr(Client('fixture-service-token')))
