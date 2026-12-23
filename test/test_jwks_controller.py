import base64
import json
import unittest
from unittest.mock import MagicMock

from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS

from keylime.authorization.provider import Action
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

    def _signer(self, algorithm: str = "ES256") -> JwtSigner:
        return JwtSigner(generate_signing_key(algorithm), algorithm, issuer="https://verifier.example.com")

    def _jwks_response(self, signer: JwtSigner) -> dict:
        """Build the JWK Set the accessor produces. Accessor-level only:
        the wire contract (headers, order, serialization) is pinned by
        TestJwksControllerHttpContract, which executes the real get()."""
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

    def test_jwks_route_only_at_domain_root(self):
        """The JWKS route exists exactly once, at the domain root, in both
        operating modes, and is public because registration leaves
        requires_auth at its default -- the authorization layer
        short-circuits on that flag and never consults the auth manager,
        so the omitted flag (not the auth_action) is what keeps the route
        reachable without credentials. Enumerating the real route table
        also runs the Route constructor on the pattern and covers any
        helper the version-scoped tables call, which a source-text scan
        cannot."""
        for mode in ("pull", "push"):
            with self.subTest(mode=mode):
                server = VerifierServer.__new__(VerifierServer)
                # The name-mangled private slots are set via setattr: the
                # __new__ shortcut skips __init__, and a typed attribute
                # assignment through the mangled name is not valid to the
                # type checker.
                setattr(server, "_Server__routes", [])
                setattr(server, "_Server__operating_mode", mode)
                server._routes()  # pylint: disable=protected-access

                jwks = [r for r in server.routes if "jwks" in r.pattern]
                self.assertEqual(
                    [(r.method, r.pattern) for r in jwks],
                    [("get", "/.well-known/jwks.json"), ("head", "/.well-known/jwks.json")],
                    "GET and HEAD, each registered exactly once, at the domain root",
                )
                for route in jwks:
                    self.assertFalse(route.requires_auth, "the route must keep the public default")
                    self.assertFalse(route.allow_insecure, "the route must require TLS")
                    self.assertEqual(route.auth_action, Action.READ_SERVER_INFO)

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

    def test_public_jwk_drops_key_ops(self):
        """A key configured with key_ops must not be served with both
        key_ops and use: RFC 7517 says they SHOULD NOT appear together,
        and strict importers reject such JWKs. use is the pinned member
        ("sig"), so key_ops is the one that goes."""
        key = generate_signing_key("ES256")
        key["key_ops"] = ["sign", "verify"]
        signer = JwtSigner(key, "ES256", issuer="https://verifier.example.com")
        jwk = signer.public_jwk()
        self.assertNotIn("key_ops", jwk)
        self.assertEqual(jwk["use"], "sig")
        # The served key still round-trips.
        jwk_obj = JWK.from_json(json.dumps(jwk))
        verifier = JWS()
        verifier.allowed_algs = ["ES256"]
        verifier.deserialize(signer.sign({"sub": "key-ops"}))
        verifier.verify(jwk_obj)
        self.assertEqual(json.loads(verifier.payload.decode())["sub"], "key-ops")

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

    def _call_indexes(self, name, first_arg=None):
        """Indexes into the action handler's calls, in execution order."""
        out = []
        for i, call in enumerate(self.action_handler.method_calls):
            if call[0] != name:
                continue
            if first_arg is None or (call[1] and call[1][0] == first_arg):
                out.append(i)
        return out

    def test_status_is_200(self):
        """A plain GET returns HTTP 200 and finishes the request."""
        self.action_handler.set_status.assert_called_once_with(200, "OK")
        self.action_handler.finish.assert_called_once()

    def test_headers_set_before_the_response_is_flushed(self):
        """Tornado's set_header has no effect once finish() has flushed the
        response, so a reorder that puts the cache/CORS headers after
        send_response would silently drop them from the wire while every
        value assertion here stayed green. The order assertion pins all
        three headers (and the media type) to before finish()."""
        finish = self._call_indexes("finish")
        self.assertEqual(len(finish), 1)
        for header in ("Cache-Control", "Access-Control-Allow-Origin", "Content-Type"):
            found = self._call_indexes("set_header", header)
            self.assertEqual(len(found), 1, f"{header} must be set exactly once")
            self.assertLess(found[0], finish[0], f"{header} set after finish() would not reach the wire")

    def test_body_is_pre_serialized_before_send_response(self):
        """The controller hands send_response a pre-serialized JSON string,
        not a dict: send_response honors the explicit content_type either
        way, so the media-type header alone cannot catch the regression --
        a dict would be re-serialized with send_response's own formatting.
        The write() argument is the wire body; pin its type and content."""
        body = self.action_handler.write.call_args.args[0]
        self.assertIsInstance(body, str, "the JWKS body must reach Tornado as a pre-serialized string")
        self.assertEqual(body, json.dumps({"keys": [self.signer.public_jwk()]}))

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
