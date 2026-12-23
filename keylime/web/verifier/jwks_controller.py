import json
from typing import TYPE_CHECKING, cast

from keylime.web.base import Controller

if TYPE_CHECKING:
    # Type-only: importing the verifier at runtime would be circular
    # (the verifier registers this controller's route).
    from keylime.web.verifier_server import VerifierServer

# Hardcoded by design (not configurable): the freshness lifetime of
# the served key set -- a connected cache refetches within this many
# seconds. Not a removal deadline: RFC 9111 lets a disconnected cache
# serve a stale response beyond it, so a removed key can outlive this
# window; removal deadlines are consumer policy.
CACHE_CONTROL = "max-age=300, public"


class JwksController(Controller):
    """Serves the verifier's public signing key(s) as a JWKS.

    This is a PUBLIC action -- no authentication required. The endpoint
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
        # The route is registered by VerifierServer, so the server behind
        # the action handler is always a VerifierServer. The base
        # ActionHandler types it as the generic Server, which carries no
        # jwt_signer; the cast states that invariant for the type checkers.
        server = cast("VerifierServer", self.action_handler.server)
        signer = server.jwt_signer
        jwks = {"keys": [signer.public_jwk()]}

        # The body is pre-serialized as a JSON string: Tornado's write()
        # resets Content-Type to application/json when given a dict, which
        # would lose the JWKS media type.
        self.set_header("Cache-Control", CACHE_CONTROL)
        self.set_header("Access-Control-Allow-Origin", "*")
        self.send_response(200, body=json.dumps(jwks), content_type="application/jwk-set+json")
