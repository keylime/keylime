import asyncio
import os
import time
from typing import List, Optional

from cryptography import x509
from sqlalchemy.exc import SQLAlchemyError

from keylime import (
    agent_util,
    cloud_verifier_common,
    cloud_verifier_tornado,
    config,
    keylime_logging,
    push_agent_monitor,
    revocation_notifier,
    web_util,
)
from keylime.authorization.provider import Action
from keylime.common import states
from keylime.db.keylime_db import SessionManager, make_engine
from keylime.db.verifier_db import VerfierMain
from keylime.failure import set_severity_config
from keylime.models.verifier.auth_session import AuthSession
from keylime.web.base.server import Server
from keylime.web.verifier.agent_controller import AgentController
from keylime.web.verifier.attestation_controller import AttestationController
from keylime.web.verifier.evidence_controller import EvidenceController
from keylime.web.verifier.identity_controller import IdentityController
from keylime.web.verifier.ima_policy_controller import IMAPolicyController
from keylime.web.verifier.mb_ref_state_controller import MBRefStateController
from keylime.web.verifier.server_info_controller import ServerInfoController
from keylime.web.verifier.session_controller import SessionController

logger = keylime_logging.init_logging("verifier")


class VerifierServer(Server):
    def __init__(self) -> None:
        super().__init__()
        self._init_jwt_signer()
        self._init_severity_config()
        self._prepare_agents_on_startup()
        self._clear_stale_sessions_on_startup()
        self._all_agents: List[VerfierMain] = []
        self._worker_agents: Optional[List[VerfierMain]] = None
        self._activate_task: Optional[asyncio.Task[None]] = None

    @staticmethod
    def _verifier_option(option: str, default: str = "") -> str:
        """Read a [verifier] option honoring the KEYLIME_VERIFIER_* env var.

        A set-but-BLANK env var must be treated as absent, not as an empty
        override: config.get returns the blank value and skips the INI file
        entirely (keylime/config.py _get_env returns "" rather than None),
        which silently masks a configured jwt_signing_key or jwt_issuer --
        the same masking bug already fixed for the password below. Only a
        non-blank env var overrides the file. Values are normalized like
        config.get normalizes them (surrounding spaces and quotes stripped);
        secrets that must survive verbatim (the password) do NOT go through
        here.
        """
        env_value = os.environ.get(f"KEYLIME_VERIFIER_{option.upper()}")
        if env_value is not None and env_value.strip():
            logger.info(
                "option %s in section [verifier] was overridden by environment variable KEYLIME_VERIFIER_%s",
                option,
                option.upper(),
            )
            return env_value.strip('" ')
        return config.get_config("verifier").get("verifier", option, fallback=default).strip('" ') or default

    def _init_jwt_signer(self) -> None:
        """Resolve the JWT issuer and signing key, then instantiate the signer.

        This must run in the parent process before workers are forked: the
        signer is held as an instance attribute and inherited by the workers,
        so all of them sign with the same key (and the same kid) that the
        JWKS endpoint will serve. Resolving the key per worker instead would
        give each one a different key on first boot.

        The issuer is resolved and validated BEFORE the signing key:
        configuration validation runs before anything that touches signing
        state, so an invalid configured issuer aborts startup without
        leaving a freshly generated key behind (a persisted key plus a later
        algorithm change would wedge the next boot on an incompatible key
        file). The JwtSigner constructor re-validates as defense in depth.

        A certificate that yields no usable issuer does NOT abort startup
        while nothing consumes signed results: a legacy CN-only certificate
        must not break the v2 endpoints on upgrade. The verifier starts with
        a warning instead, and sign() refuses to mint a token until an
        issuer exists. When the endpoint that returns signed results ships,
        a verifier with explicit signing configuration (jwt_signing_key
        set) and no usable issuer must fail startup again.
        """
        # pylint: disable=import-outside-toplevel  # jwcrypto is only needed by the
        # verifier: importing it at module scope would make it a startup dependency
        # of every component that imports keylime.web (the registrar does), which
        # never signs anything.
        from keylime import jwt

        # A present-but-blank option behaves exactly like an absent one:
        # re-rendered configuration files (and config-management tools)
        # can carry empty jwt_* lines, and those must fall back to the
        # defaults rather than fail startup. Blank environment variables
        # are likewise treated as absent: _verifier_option reads the INI
        # file directly when the env var is blank, so a systemd drop-in
        # exporting every documented variable cannot mask a configured
        # value.
        algorithm = self._verifier_option("jwt_signing_algorithm", "ES256")
        key_path = self._verifier_option("jwt_signing_key") or None
        # The password is the one option that must survive keylime's INI
        # values unharmed: config.get strips surrounding
        # spaces and double quotes, which corrupts passwords whose edge
        # characters are significant. The documented environment variable
        # is therefore read verbatim first. When it is unset or blank, the
        # INI file is read DIRECTLY: config.get consults the environment
        # again internally, so routing through it would let a blank
        # environment variable mask the INI value.
        password: Optional[str]
        env_password = os.environ.get("KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD")
        if env_password:
            password = env_password
        else:
            password = (
                config.get_config("verifier").get("verifier", "jwt_signing_key_password", fallback="").strip('" ')
                or None
            )
        issuer = self._verifier_option("jwt_issuer") or None
        source: Optional[str] = None
        if issuer is not None:
            # Fatal, and before any signing state is touched: an invalid
            # configured issuer is an operator error with a named fix in
            # the same file, unlike an ambient certificate problem.
            try:
                jwt.validate_iss(issuer)
            except jwt.JwtSigningError as e:
                raise jwt.JwtSigningError(f"jwt_issuer in the [verifier] section is invalid: {e}") from e
            source = "config"
        else:
            try:
                issuer = self._derive_jwt_issuer()
                source = "certificate SAN"
            except jwt.JwtIssuerUnresolvableError as e:
                # Warn-and-start: the certificate simply states no usable
                # identity. Nothing consumes signed results yet, and a
                # legacy CN-only certificate must not break the verifier
                # (including the v2 endpoints) on upgrade. sign() refusing
                # without an issuer is the enforcement point; when the
                # endpoint that returns signed results lands, explicit
                # signing configuration (jwt_signing_key set) without a
                # usable issuer must fail startup again.
                logger.warning(
                    "JWT signing unavailable: %s -- the verifier continues without an issuer; "
                    "signing is refused until jwt_issuer is set",
                    e,
                )
                issuer = None
        raw_expiration = self._verifier_option("jwt_expiration_seconds", "")
        if raw_expiration and raw_expiration.strip():
            try:
                expiration = int(raw_expiration)
            except ValueError as e:
                raise jwt.JwtSigningError(
                    f"jwt_expiration_seconds in the [verifier] section must be an integer number of seconds: {e}"
                ) from e
        else:
            expiration = jwt.DEFAULT_EXPIRATION_SECONDS

        # Bounds are enforced here, before key resolution: configuration
        # validation runs before anything that touches signing state, so
        # an invalid value fails startup with the option named, early.
        if not 1 <= expiration <= jwt.MAXIMUM_EXPIRATION_SECONDS:
            raise jwt.JwtSigningError(
                f"jwt_expiration_seconds in the [verifier] section must be between 1 and "
                f"{jwt.MAXIMUM_EXPIRATION_SECONDS} seconds, got {expiration}"
            )

        autogen_path = os.path.join(config.WORK_DIR, jwt.AUTOGEN_KEY_DIRNAME, jwt.AUTOGEN_KEY_FILENAME)
        signing_key = jwt.resolve_signing_key(key_path or None, password or None, algorithm, autogen_path)
        self.jwt_signer: jwt.JwtSigner = jwt.JwtSigner(
            signing_key, algorithm, issuer=issuer or None, expiration_seconds=expiration
        )
        if self.jwt_signer.issuer:
            logger.info("JWT signing ready, algorithm=%s kid=%s", algorithm, self.jwt_signer.kid)
            logger.info("JWT issuer resolved: %s (source: %s)", self.jwt_signer.issuer, source)
            if source == "certificate SAN" and self.jwt_signer.issuer.startswith("https://"):
                # A single-label hostname (the zero-config shape: no
                # FQDN, so the DNS tier had nothing longer to prefer)
                # is a usable but weak identity -- the man page tells
                # operators to set jwt_issuer for production. The log
                # record carries that signal at the same visibility
                # level as the ready lines, instead of implying full
                # readiness. Configured issuers and URI SANs are
                # deliberate choices and are not second-guessed here.
                host = self.jwt_signer.issuer[len("https://") :].partition("/")[0].partition(":")[0]
                if host and not host.startswith("[") and "." not in host:
                    logger.warning(
                        "JWT issuer %s uses a single-label hostname: relying parties off-host may not resolve it; "
                        "set jwt_issuer in the [verifier] section for production deployments",
                        self.jwt_signer.issuer,
                    )
        else:
            logger.info(
                "JWT signing unavailable (no issuer): the verifier runs unsigned; algorithm=%s kid=%s",
                algorithm,
                self.jwt_signer.kid,
            )

    def _derive_jwt_issuer(self) -> str:
        """Derive the JWT issuer from the verifier's own TLS certificate.

        Runs only when jwt_issuer is unset. The certificate FILE is the
        one the HTTPS server loads in ``_setup()`` (which runs inside
        ``Server.__init__`` before this), so it exists on disk by the
        time this runs; the path is resolved with
        ``web_util.get_tls_options`` only -- never ``init_tls_dir``,
        which mutates CA state, prompts interactively, and would
        regenerate a fresh certificate (rotating the issuer) when
        files are missing. The certificate is parsed again from the
        file here rather than taken from the TLS context: the context
        retains no parsed certificate object. The two reads can
        diverge if the file is replaced between the TLS load and this
        one (certbot renewal, a rotated Kubernetes secret) -- the
        issuer would then not match the certificate the server
        presents; sharing one parsed snapshot between both consumers
        is deliberately left to a later change, as it touches the
        registrar-shared TLS setup. The file is read as public material: it
        is root-owned in tls_dir, and certbot/Kubernetes publish
        certificates as 0644 (possibly symlinked) files, so no permission
        or symlink checks apply here. Only the first PEM block is read,
        which is the leaf certificate by convention (fullchain.pem,
        Kubernetes tls.crt).

        A certificate that cannot be resolved, read or parsed raises
        JwtSigningError and aborts startup: an attestation authority that
        cannot even read its own certificate should not run. A
        certificate that parses but yields no usable Subject Alternative
        Name raises JwtIssuerUnresolvableError instead, which
        ``_init_jwt_signer`` turns into a warning -- the verifier starts
        unsigned.
        """
        # Same lazy-import rule as _init_jwt_signer: jwcrypto (pulled in
        # by keylime.jwt) is a verifier-only dependency.
        # pylint: disable=import-outside-toplevel
        from keylime import jwt

        try:
            cert_path = web_util.get_tls_options("verifier")[0][0]
        except Exception as e:  # get_tls_options touches config and the filesystem
            raise jwt.JwtSigningError(
                f"cannot derive the JWT issuer: could not resolve the verifier TLS certificate path: {e}; "
                "set jwt_issuer in the [verifier] section"
            ) from e
        if not cert_path:
            raise jwt.JwtSigningError(
                "cannot derive the JWT issuer: no verifier TLS certificate is configured; "
                "set jwt_issuer in the [verifier] section"
            )

        try:
            with open(cert_path, "rb") as f:
                certificate = x509.load_pem_x509_certificate(f.read())
        except (OSError, ValueError) as e:
            raise jwt.JwtSigningError(
                f"cannot derive the JWT issuer: the verifier TLS certificate {cert_path} cannot be read "
                f"or parsed: {e}; set jwt_issuer in the [verifier] section"
            ) from e

        port = self.https_port
        if port is None:
            raise jwt.JwtSigningError(
                "cannot derive the JWT issuer: the verifier HTTPS port is not set; "
                "set jwt_issuer in the [verifier] section"
            )
        try:
            return jwt.derive_issuer(certificate, port)
        except jwt.JwtSigningError:
            # Both the warn class (JwtIssuerUnresolvableError: no usable
            # SAN) and the fatal class (malformed SAN extension) pass
            # through untouched; _init_jwt_signer decides which is which.
            raise
        except Exception as e:
            # SAN-content parsing can raise beyond the exception types the
            # derivation enumerates (duplicate extensions, exotic general
            # names, malformed ASN.1): every one of them becomes the same
            # actionable startup error instead of a raw traceback.
            raise jwt.JwtSigningError(
                f"cannot derive the JWT issuer: the verifier TLS certificate {cert_path} "
                f"could not be processed: {e}; set jwt_issuer in the [verifier] section"
            ) from e

    def _init_severity_config(self) -> None:
        """Load the configured severity rules before workers are forked.

        This must run in the parent process before forking: forked workers
        inherit the configured rules. Push-mode workers never run
        cloud_verifier_tornado's lazy verifier initialization (which also
        calls set_severity_config), so without this they would tag every
        failure event with the default maximum severity instead of the
        configured severity_policy, and the resulting
        failure.highest_severity.severity persisted on the agent would not
        reflect the configured policy.
        """
        set_severity_config(
            config.getlist("verifier", "severity_labels"), config.getlist("verifier", "severity_policy")
        )

    def _pre_fork(self) -> None:
        """Query agents from database before forking (only needed for PULL mode)."""
        logger.info("start_multi() called with operating_mode: %s", self.operating_mode)
        self._all_agents = []
        if self.operating_mode == "pull":
            verifier_id = config.get("verifier", "uuid", fallback=cloud_verifier_common.DEFAULT_VERIFIER_ID)
            logger.info("Querying agents for verifier_id: %s", verifier_id)
            self._all_agents = cloud_verifier_tornado.get_agents_by_verifier_id(verifier_id)
            logger.info("Found %d agents in database before forking", len(self._all_agents))

    def _post_fork(self, task_id: int) -> None:
        """Reset inherited DB state and distribute agents to this worker."""
        # CRITICAL: Reset any database state inherited from parent process.
        # The parent initializes globals when querying agents in _pre_fork(),
        # so children inherit initialized state. We must reset to trigger
        # lazy re-initialization.
        cloud_verifier_tornado.reset_verifier_config()

        # Distribute agents to this worker using round-robin (task_id is the worker index)
        if self.operating_mode == "pull" and self._all_agents:
            self._worker_agents = [
                self._all_agents[i] for i in range(task_id, len(self._all_agents), self.worker_count)
            ]
            logger.info("Worker %d assigned %d agent(s)", task_id, len(self._worker_agents))

    async def _on_server_started(self) -> None:
        """Activate agents for PULL mode after servers are listening."""
        # In start_single() mode (single-process), _pre_fork/_post_fork
        # are never called so _worker_agents is None and _all_agents is
        # empty.  Query agents directly in that case.
        agents = self._worker_agents if self._worker_agents is not None else self._all_agents
        if self.operating_mode == "pull" and not agents and self._worker_agents is None:
            verifier_id = config.get("verifier", "uuid", fallback=cloud_verifier_common.DEFAULT_VERIFIER_ID)
            agents = cloud_verifier_tornado.get_agents_by_verifier_id(verifier_id)
        if self.operating_mode == "pull" and agents:
            verifier_host = config.get("verifier", "ip")
            verifier_port = config.get("verifier", "port")
            logger.info("Activating %d agent(s) for PULL mode", len(agents))
            self._activate_task = asyncio.ensure_future(
                cloud_verifier_tornado.activate_agents(agents, verifier_host, int(verifier_port))
            )

    async def _graceful_shutdown(self) -> None:
        """Cancel attestation-specific pending work and drain in-flight operations before stopping servers."""
        # Cancel all pending attestation timeouts (retries, polls)
        cloud_verifier_tornado.cancel_all_pending_events()
        push_agent_monitor.cancel_all_timeouts()

        # Wait for in-flight attestation operations to complete before
        # tearing down webhook workers — in-flight process_agent() calls
        # may still need to send revocation notifications.
        drain_timeout = config.getfloat("verifier", "shutdown_drain_timeout", fallback=10.0)
        drained = await cloud_verifier_tornado.wait_for_drain(drain_timeout)
        if not drained:
            logger.warning(
                "Shutting down with %d attestation operation(s) still active after %.1fs",
                cloud_verifier_tornado.get_active_operations(),
                drain_timeout,
            )

        # Shutdown webhook workers after draining so revocation
        # notifications from in-flight attestations are delivered.
        if "webhook" in revocation_notifier.get_notifiers():
            revocation_notifier.shutdown_webhook_workers()

        await super()._graceful_shutdown()

    def _prepare_agents_on_startup(self) -> None:
        """Prepare agents in database for verifier startup.

        This method resets agents in reactivate states to START so activate_agents()
        can restart their polling loops. This matches the old architecture behavior.

        IMPORTANT: This runs in the parent process before forking. We create a
        temporary engine and dispose it immediately to avoid leaking connections
        to child worker processes.
        """
        # Create a temporary engine/session for this one-time initialization
        # This matches the old cloud_verifier_tornado.py pattern (lines 2371-2386)
        engine = make_engine("cloud_verifier")
        session_manager = SessionManager()

        try:
            with session_manager.session_context(engine) as session:
                try:
                    # Reset agents in APPROVED_REACTIVATE_STATES to START state
                    # This matches the old architecture (cloud_verifier_tornado.py:2332-2338)
                    query_all = session.query(VerfierMain).all()
                    now = int(time.time())
                    quote_interval = config.getfloat("verifier", "quote_interval", fallback=2.0)
                    timeout_threshold = push_agent_monitor.get_maximum_attestation_interval(quote_interval)

                    for row in query_all:
                        if row.operational_state in states.APPROVED_REACTIVATE_STATES:
                            row.operational_state = states.START  # type: ignore

                        if (
                            agent_util.is_push_mode_agent(row)
                            and row.last_received_quote is not None
                            and row.last_received_quote > 0  # pyright: ignore[reportGeneralTypeIssues]
                        ):
                            elapsed = now - int(row.last_received_quote)  # pyright: ignore[reportArgumentType]
                            if elapsed > timeout_threshold:
                                logger.info(
                                    "PUSH agent %s last attested %ds ago (threshold: %ds), marking as timed out",
                                    row.agent_id,
                                    elapsed,
                                    int(timeout_threshold),
                                )
                                row.accept_attestations = False  # type: ignore

                    # Log remaining agents
                    num = session.query(VerfierMain).count()
                    if num > 0:
                        agent_ids = [row[0] for row in session.query(VerfierMain.agent_id).all()]
                        logger.info("Agent ids in db loaded from file: %s", agent_ids)

                except SQLAlchemyError as e:
                    logger.error("Error preparing agents on startup: %s", e)
                    raise
        finally:
            # Dispose the engine to close all connections before forking
            # This prevents child processes from inheriting invalid connections
            # Matches cloud_verifier_tornado.py:2411 (engine.dispose() after fork)
            engine.dispose()

    def _clear_stale_sessions_on_startup(self) -> None:
        """Clear expired authentication sessions from database on verifier startup.

        This cleans up expired sessions that accumulated while the verifier was down.
        Valid sessions are preserved in the database and will be restored to shared
        memory when agents use them, allowing agents to continue using valid tokens
        after a verifier restart without re-authentication.
        """
        try:
            AuthSession.clear_expired_sessions_on_startup()
        except Exception as e:
            logger.error("Error clearing expired sessions on startup: %s", e)
            # Don't fail startup, but log the error

    def _setup(self) -> None:
        self._set_component("verifier")
        self._use_config("verifier")
        self._set_operating_mode(from_config="mode", fallback="pull")
        self._set_bind_interface(from_config="ip")
        self._set_http_port(value=None)  # verifier does not accept insecure connections
        self._set_https_port(from_config="port")
        self._set_max_upload_size(from_config="max_upload_size")
        self._set_max_workers(from_config="max_workers")
        self._set_default_ssl_ctx()

    def _routes(self) -> None:
        self._top_level_routes()
        self._v2_routes()
        self._v3_routes()

    def _top_level_routes(self) -> None:
        # Public routes - no authentication required
        self._get("/", ServerInfoController, "show_root", auth_action=Action.READ_SERVER_INFO)
        self._get("/versions", ServerInfoController, "show_versions", auth_action=Action.READ_VERSION)
        self._get("/version", ServerInfoController, "show_versions", auth_action=Action.READ_VERSION)

    @Server.version_scope(2)
    def _v2_routes(self) -> None:
        # Public: version info
        self._get("/", ServerInfoController, "show_version_root", auth_action=Action.READ_SERVER_INFO)

        # Routes for managing agent resources (admin + agent-read-own)
        self._agent_routes()
        # Agent management routes which are replaced in API v3 (admin only)
        self._v2_agent_routes()
        # Routes for managing measured boot verification in API v2 (admin only)
        self._v2_mb_routes()
        # Routes for managing IMA verification in API v2 (admin only)
        self._v2_ima_routes()
        # Routes for on-demand identity verification in API v2 (public)
        self._v2_identity_routes()
        # Routes for on-demand evidence verification in API v2 (public)
        self._v2_evidence_routes()

        # Note: push-specific endpoints are only available from API v3 onwards

    @Server.version_scope(3)
    def _v3_routes(self) -> None:
        # Public: version info
        self._get("/", ServerInfoController, "show_version_root", auth_action=Action.READ_SERVER_INFO)

        # Routes for managing agent resources (admin + agent-read-own)
        self._agent_routes()
        # Agent management routes available from API v3 (admin only)
        self._v3_agent_routes()
        # Routes for managing push attestation resources (API v3+ only, agent + admin)
        self._attestation_routes()
        # Routes for managing measured boot verification in API v3+ (admin only)
        self._v3_mb_routes()
        # Routes for managing IMA verification in API v3+ (admin only)
        self._v3_ima_routes()
        # Routes for on-demand verification of evidence in API v3+ (public)
        self._v3_evidence_routes()
        # Routes for agent authentication (public - creates sessions)
        self._v3_authentication_routes()

    def _agent_routes(self) -> None:
        # Routes used to manage agents enrolled for verification
        # Admin: list all agents
        self._get("/agents", AgentController, "index", requires_auth=True, auth_action=Action.LIST_AGENTS)
        # Agent/Admin: read agent status (agent can read own, admin can read any)
        self._get("/agents/:agent_id", AgentController, "show", requires_auth=True, auth_action=Action.READ_AGENT)
        # Admin: delete agent
        self._delete(
            "/agents/:agent_id", AgentController, "delete", requires_auth=True, auth_action=Action.DELETE_AGENT
        )

    def _v2_agent_routes(self) -> None:
        # Routes used to manage agents enrolled for verification (admin only)
        self._post("/agents/:agent_id", AgentController, "create", requires_auth=True, auth_action=Action.CREATE_AGENT)

        # Routes used in pull mode to control polling for attestations from agents (admin only)
        self._put(
            "/agents/:agent_id/reactivate",
            AgentController,
            "reactivate",
            requires_auth=True,
            auth_action=Action.REACTIVATE_AGENT,
        )
        self._put("/agents/:agent_id/stop", AgentController, "stop", requires_auth=True, auth_action=Action.STOP_AGENT)
        # Note: in v3+, these actions are performed by mutating agent resources directly

    def _v3_agent_routes(self) -> None:
        # Routes used to manage agents enrolled for verification (admin only, RFC 9110 semantics)
        self._post("/agents", AgentController, "create", requires_auth=True, auth_action=Action.CREATE_AGENT)
        self._patch("/agents/:agent_id", AgentController, "update", requires_auth=True, auth_action=Action.UPDATE_AGENT)
        # Note: in pull mode, the update action includes turning polling on/off

    @Server.push_only
    def _attestation_routes(self) -> None:
        # Routes for managing push attestation resources
        # Note: These routes must use HTTPS to protect sensitive TPM quotes and attestation evidence in transit.
        # Admin: list/read attestations
        self._get(
            "/agents/:agent_id/attestations",
            AttestationController,
            "index",
            requires_auth=True,
            auth_action=Action.LIST_ATTESTATIONS,
        )
        self._get(
            "/agents/:agent_id/attestations/latest",
            AttestationController,
            "show_latest",
            requires_auth=True,
            auth_action=Action.READ_ATTESTATION,
        )
        self._get(
            "/agents/:agent_id/attestations/:index",
            AttestationController,
            "show",
            requires_auth=True,
            auth_action=Action.READ_ATTESTATION,
        )
        # Agent: submit attestations (agent can only submit for own agent_id)
        self._post(
            "/agents/:agent_id/attestations",
            AttestationController,
            "create",
            requires_auth=True,
            auth_action=Action.SUBMIT_ATTESTATION,
        )
        self._patch(
            "/agents/:agent_id/attestations/latest",
            AttestationController,
            "update_latest",
            requires_auth=True,
            auth_action=Action.SUBMIT_ATTESTATION,
        )
        self._patch(
            "/agents/:agent_id/attestations/:index",
            AttestationController,
            "update",
            requires_auth=True,
            auth_action=Action.SUBMIT_ATTESTATION,
        )

    def _v2_mb_routes(self) -> None:
        # Routes used to manage reference states for MB/UEFI verification (admin only)
        self._get("/mbpolicies", MBRefStateController, "index", requires_auth=True, auth_action=Action.LIST_MB_POLICIES)
        self._post(
            "/mbpolicies/:name", MBRefStateController, "create", requires_auth=True, auth_action=Action.CREATE_MB_POLICY
        )
        self._get(
            "/mbpolicies/:name", MBRefStateController, "show", requires_auth=True, auth_action=Action.READ_MB_POLICY
        )
        self._put(
            "/mbpolicies/:name",
            MBRefStateController,
            "overwrite",
            requires_auth=True,
            auth_action=Action.UPDATE_MB_POLICY,
        )
        self._delete(
            "/mbpolicies/:name", MBRefStateController, "delete", requires_auth=True, auth_action=Action.DELETE_MB_POLICY
        )

    def _v3_mb_routes(self) -> None:
        # Routes used to manage reference states for MB/UEFI verification (admin only, RFC 9110 semantics)
        self._get(
            "/refstates/uefi", MBRefStateController, "index", requires_auth=True, auth_action=Action.LIST_MB_POLICIES
        )
        self._post(
            "/refstates/uefi", MBRefStateController, "create", requires_auth=True, auth_action=Action.CREATE_MB_POLICY
        )
        self._get(
            "/refstates/uefi/:name", MBRefStateController, "show", requires_auth=True, auth_action=Action.READ_MB_POLICY
        )
        self._patch(
            "/refstates/uefi/:name",
            MBRefStateController,
            "update",
            requires_auth=True,
            auth_action=Action.UPDATE_MB_POLICY,
        )
        self._delete(
            "/refstates/uefi/:name",
            MBRefStateController,
            "delete",
            requires_auth=True,
            auth_action=Action.DELETE_MB_POLICY,
        )

    def _v2_ima_routes(self) -> None:
        # Routes used to manage policies for IMA verification (admin only)
        self._get(
            "/allowlists", IMAPolicyController, "index", requires_auth=True, auth_action=Action.LIST_RUNTIME_POLICIES
        )
        self._get(
            "/allowlists/:name", IMAPolicyController, "show", requires_auth=True, auth_action=Action.READ_RUNTIME_POLICY
        )
        self._post(
            "/allowlists/:name",
            IMAPolicyController,
            "create",
            requires_auth=True,
            auth_action=Action.CREATE_RUNTIME_POLICY,
        )
        self._put(
            "/allowlists/:name",
            IMAPolicyController,
            "overwrite",
            requires_auth=True,
            auth_action=Action.UPDATE_RUNTIME_POLICY,
        )
        self._delete(
            "/allowlists/:name",
            IMAPolicyController,
            "delete",
            requires_auth=True,
            auth_action=Action.DELETE_RUNTIME_POLICY,
        )

    def _v3_ima_routes(self) -> None:
        # Routes used to manage policies for IMA verification (admin only, RFC 9110 semantics)
        self._get(
            "/policies/ima", IMAPolicyController, "index", requires_auth=True, auth_action=Action.LIST_RUNTIME_POLICIES
        )
        self._get(
            "/policies/ima/:name",
            IMAPolicyController,
            "show",
            requires_auth=True,
            auth_action=Action.READ_RUNTIME_POLICY,
        )
        self._post(
            "/policies/ima", IMAPolicyController, "create", requires_auth=True, auth_action=Action.CREATE_RUNTIME_POLICY
        )
        self._patch(
            "/policies/ima/:name",
            IMAPolicyController,
            "update",
            requires_auth=True,
            auth_action=Action.UPDATE_RUNTIME_POLICY,
        )
        self._delete(
            "/policies/ima/:name",
            IMAPolicyController,
            "delete",
            requires_auth=True,
            auth_action=Action.DELETE_RUNTIME_POLICY,
        )

    def _v2_identity_routes(self) -> None:
        # Routes for on-demand identity verification (public - allows third-party verification)
        self._get("/verify/identity", IdentityController, "verify", auth_action=Action.VERIFY_IDENTITY)

    def _v2_evidence_routes(self) -> None:
        # Routes for on-demand evidence verification in v2 (public - allows third-party verification)
        self._post("/verify/evidence", EvidenceController, "process", auth_action=Action.VERIFY_EVIDENCE)

    def _v3_evidence_routes(self) -> None:
        # Routes for on-demand verification of evidence in v3+ (public - allows third-party verification)
        self._post("/verify/evidence", EvidenceController, "process", auth_action=Action.VERIFY_EVIDENCE)

    def _v3_authentication_routes(self) -> None:
        # Routes for agent authentication
        # Note: These routes must use HTTPS to protect challenges and authentication tokens in transit.
        # While the authentication protocol uses TPM proof of possession instead of mTLS certificates,
        # TLS encryption is still required to prevent interception and replay attacks.

        # Public: session creation (agent initiates authentication with TPM PoP)
        self._post("/sessions", SessionController, "create_session", auth_action=Action.CREATE_SESSION)
        # Public: session update handles both initial PoP completion (anonymous) and token extension
        # The session controller validates the PoP response or existing token internally
        self._patch("/sessions/:session_id", SessionController, "update_session", auth_action=Action.EXTEND_SESSION)

        # Legacy session routes (kept for backwards compatibility)
        # These routes pass the token in the URL path; the session controller validates it internally
        self._get("/agents/:agent_id/session/:token", SessionController, "show", auth_action=Action.EXTEND_SESSION)
        self._post("/agents/:agent_id/session", SessionController, "create", auth_action=Action.CREATE_SESSION)
        self._patch("/agents/:agent_id/session/:token", SessionController, "update", auth_action=Action.EXTEND_SESSION)
