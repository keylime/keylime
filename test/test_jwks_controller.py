import base64
import inspect
import json
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock

from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS

from keylime.authorization.provider import Action
from keylime.authorization.providers.simple import SimpleAuthProvider
from keylime.jwt import JwtSigner, generate_signing_key
from keylime.web.verifier.jwks_controller import JwksController
from keylime.web.verifier_server import VerifierServer


def _decode_segment(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


class TestJwksController(unittest.TestCase):
    """Tests for the JWKS endpoint.

    Covers the served JWK shape, kid match, ES256 shape, domain-root
    registration and public access (asserted against the compiled route
    registration), and the no-private-params assertion. The HTTP wire
    contract (status, headers, media type, served key identity) is pinned
    by TestJwksControllerHttpContract below, which executes the real
    JwksController.get().
    """

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)

    def _signer(self, algorithm: str = "ES256") -> JwtSigner:
        return JwtSigner(generate_signing_key(algorithm), algorithm, issuer="https://verifier.example.com")

    def _jwks_response(self, signer: JwtSigner) -> dict:
        """Simulate the controller's get() and return the parsed JWKS."""
        jwk = signer.public_jwk()
        return {"keys": [jwk]}

    def test_jwks_returns_valid_key_set(self):
        """keys array, each key has kty, kid, alg, use, public params only."""
        signer = self._signer()
        jwks = self._jwks_response(signer)
        self.assertIn("keys", jwks)
        self.assertEqual(len(jwks["keys"]), 1)
        key = jwks["keys"][0]
        for field in ("kty", "kid", "alg", "use"):
            self.assertIn(field, key, f"missing {field}")
        self.assertEqual(key["use"], "sig")
        # the no-`d` assertion catches the export-hazard regression
        self.assertNotIn("d", key, "private key material in JWKS")
        self.assertNotIn("p", key)
        self.assertNotIn("q", key)

    def test_jwks_token_verifies_against_served_key(self):
        """A JWT signed by the verifier verifies using only the JWKS key."""
        signer = self._signer()
        token = signer.sign({"sub": "jwks-test"})
        jwks = self._jwks_response(signer)
        key_dict = jwks["keys"][0]

        # verify the token using the JWKS-served key (the relying-party flow)
        jwk = JWK.from_json(json.dumps(key_dict))
        verifier = JWS()
        verifier.allowed_algs = [signer.algorithm]
        verifier.deserialize(token)
        verifier.verify(jwk)
        claims = json.loads(verifier.payload.decode())
        self.assertEqual(claims["sub"], "jwks-test")
        self.assertEqual(claims["iss"], "https://verifier.example.com")

    def test_jwks_serves_generated_key(self):
        """A generated signing key is served in the JWKS.

        The no-key-configured auto-generation path itself is pinned by
        TestVerifierServerInitJwtSigner in test_verifier_server.py; this
        test only exercises the generated-key-to-JWKS shape.
        """
        signer = self._signer()
        jwks = self._jwks_response(signer)
        self.assertEqual(len(jwks["keys"]), 1)
        self.assertIn("kid", jwks["keys"][0])

    def test_jwks_kid_matches_token_header(self):
        """The JWKS kid equals the kid the signer stamps in JWT headers."""
        signer = self._signer()
        token = signer.sign({})
        header = _decode_segment(token.split(".", maxsplit=1)[0])
        jwks = self._jwks_response(signer)
        self.assertEqual(jwks["keys"][0]["kid"], header["kid"])
        self.assertEqual(jwks["keys"][0]["kid"], signer.kid)

    def test_jwks_es256_shape(self):
        """For the default algorithm: kty EC, crv P-256, x, y."""
        signer = self._signer("ES256")
        jwks = self._jwks_response(signer)
        key = jwks["keys"][0]
        self.assertEqual(key["kty"], "EC")
        self.assertEqual(key["crv"], "P-256")
        self.assertIn("x", key)
        self.assertIn("y", key)
        self.assertEqual(key["alg"], "ES256")

    def test_jwks_route_registered_at_domain_root(self):
        """The route lives in _top_level_routes(), not in version-scoped routes."""
        source = inspect.getsource(VerifierServer._top_level_routes)  # pylint: disable=protected-access
        self.assertIn("/.well-known/jwks.json", source)
        v2_source = inspect.getsource(VerifierServer._v2_routes)  # pylint: disable=protected-access
        v3_source = inspect.getsource(VerifierServer._v3_routes)  # pylint: disable=protected-access
        self.assertNotIn("jwks", v2_source)
        self.assertNotIn("jwks", v3_source)

    def test_jwks_route_is_public(self):
        """The route registration leaves requires_auth at its public default.

        Behavioral check: execute _top_level_routes() with _get mocked and
        inspect the actual registration call, so the assertion cannot be
        satisfied by a comment or a string that happens to contain "jwks".
        auth_action is pinned together with its PUBLIC_ACTIONS membership,
        which is what actually keeps the route reachable without
        credentials.
        """
        server = VerifierServer.__new__(VerifierServer)
        server._get = MagicMock()  # pylint: disable=protected-access
        server._top_level_routes()  # pylint: disable=protected-access

        get_mock = server._get  # pylint: disable=protected-access
        jwks_calls = [c for c in get_mock.call_args_list if c.args and c.args[0] == "/.well-known/jwks.json"]
        self.assertEqual(len(jwks_calls), 1, "JWKS route must be registered exactly once at the domain root")
        args, kwargs = jwks_calls[0]
        self.assertEqual(args[0], "/.well-known/jwks.json")
        self.assertIs(args[1], JwksController)
        self.assertEqual(args[2], "get")
        self.assertNotIn("requires_auth", kwargs, "JWKS route must not override the public default")
        self.assertEqual(kwargs["auth_action"], Action.READ_SERVER_INFO)
        self.assertIn(Action.READ_SERVER_INFO, SimpleAuthProvider.PUBLIC_ACTIONS)

    def test_public_jwk_export_is_public_only(self):
        """The export-policy oracle: public_jwk() must never contain private params.

        This test fails if the chain loses the .public() reduction (dropping
        it while exporting with export() leaks private parameters). export()
        on the already-public key would carry no private parameters either:
        export_public() on top of .public() is defense-in-depth.
        """
        signer = self._signer()
        jwk = signer.public_jwk()
        for private_param in ("d", "p", "q", "dp", "dq", "qi"):
            self.assertNotIn(private_param, jwk, f"private param {private_param} leaked")

    def test_public_jwk_covers_non_default_algorithm(self):
        """The JWKS entry works for non-default algorithms (EdDSA, RS256)."""
        for algorithm in ("EdDSA", "RS256"):
            with self.subTest(algorithm=algorithm):
                signer = self._signer(algorithm)
                jwk = signer.public_jwk()
                self.assertEqual(jwk["alg"], algorithm)
                self.assertEqual(jwk["use"], "sig")
                self.assertIn("kid", jwk)
                # no private params for any key type
                for private_param in ("d", "p", "q"):
                    self.assertNotIn(private_param, jwk)


class TestJwksControllerHttpContract(unittest.TestCase):
    """Executes the real JwksController.get() against a MagicMock action_handler.

    The test_session_controller.py pattern, but keeping the real
    Controller.send_response so the status code, response headers, media
    type and pre-serialized body are observed exactly as the controller
    hands them to Tornado.
    """

    def setUp(self):
        self.signer = JwtSigner(generate_signing_key("ES256"), "ES256", issuer="https://verifier.example.com")
        self.action_handler = MagicMock()
        self.action_handler.server.jwt_signer = self.signer
        self.controller = JwksController(self.action_handler)

        # Execute the real action; only the tornado side is mocked
        self.controller.get()

    def _header(self, name):
        for call in self.action_handler.set_header.call_args_list:
            if call.args[0] == name:
                return call.args[1]
        return None

    def _response_body(self) -> dict:
        self.action_handler.write.assert_called_once()
        body = self.action_handler.write.call_args.args[0]
        if isinstance(body, bytes):
            body = body.decode("utf-8")
        return json.loads(body)

    def test_status_is_200(self):
        """A plain GET returns HTTP 200 and finishes the request."""
        self.action_handler.set_status.assert_called_once_with(200, "OK")
        self.action_handler.finish.assert_called_once()

    def test_media_type_is_jwk_set_json(self):
        """The Content-Type is the RFC 7517 JWK Set media type."""
        self.assertEqual(self._header("Content-Type"), "application/jwk-set+json")

    def test_cache_control_header(self):
        """The served key set is cacheable for 5 minutes."""
        self.assertEqual(self._header("Cache-Control"), "max-age=300, public")

    def test_cors_header(self):
        """The endpoint is fetchable from any origin."""
        self.assertEqual(self._header("Access-Control-Allow-Origin"), "*")

    def test_body_is_the_signers_public_jwk(self):
        """The body is a JWK Set whose sole key IS the signer's key."""
        self.assertEqual(self._response_body(), {"keys": [self.signer.public_jwk()]})

    def test_body_contains_no_private_parameters(self):
        """No private key material reaches the wire."""
        key = self._response_body()["keys"][0]
        for private_param in ("d", "p", "q", "dp", "dq", "qi", "oth", "k"):
            self.assertNotIn(private_param, key)

    def test_served_kid_matches_token_header_kid(self):
        """A token signed by the signer resolves to the served key by kid."""
        token = self.signer.sign({"sub": "jwks-contract"})
        header = _decode_segment(token.split(".", maxsplit=1)[0])
        key = self._response_body()["keys"][0]
        self.assertEqual(key["kid"], header["kid"])
        self.assertEqual(key["kid"], self.signer.kid)
        # relying-party round trip: verify the token against the served key
        jwk = JWK.from_json(json.dumps(key))
        verifier = JWS()
        verifier.allowed_algs = [self.signer.algorithm]
        verifier.deserialize(token)
        verifier.verify(jwk)
        self.assertEqual(json.loads(verifier.payload.decode())["sub"], "jwks-contract")


if __name__ == "__main__":
    unittest.main()
