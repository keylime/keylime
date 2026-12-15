import json

from keylime.web.base import Controller


class JwksController(Controller):
    """Serves the verifier's public signing key(s) as a JWKS.

    This is a PUBLIC action — no authentication required. The endpoint
    serves public key material only; the TLS layer (CERT_OPTIONAL)
    allows clients without a client certificate to connect over TLS.

    The JWKS response format (RFC 7517) uses a ``keys`` array so that
    multiple keys can be served simultaneously when key rotation support
    lands; this controller currently serves the one key the signer holds.
    """

    # GET /.well-known/jwks.json
    def get(self, **_params):
        """Serve the verifier's public signing key(s) as a JWK Set.

        This is a PUBLIC action - no authentication required.
        """
        signer = self.action_handler.server.jwt_signer  # type: ignore[attr-defined]  # set in VerifierServer.__init__
        jwks = {"keys": [signer.public_jwk()]}

        # The body is pre-serialized as a JSON string: Tornado's write()
        # resets Content-Type to application/json when given a dict, which
        # would lose the JWKS media type.
        self.set_header("Cache-Control", "max-age=300, public")
        self.set_header("Access-Control-Allow-Origin", "*")
        self.send_response(200, body=json.dumps(jwks), content_type="application/jwk-set+json")
