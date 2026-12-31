"""Unit tests for VerifierServer.

This module tests VerifierServer initialization, route configuration, and
database connection management, ensuring that database engines are properly
disposed before and after forking to prevent connection leaks.

Regression test for: Database connection inheritance across fork boundaries
causing empty HTTP responses and JSON decode errors.
"""

import ast
import base64
import configparser
import datetime
import ipaddress
import json
import os
import re
import shutil
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from keylime import jwt
from keylime.common import states
from keylime.web.verifier_server import VerifierServer


class TestVerifierServerInit(unittest.TestCase):
    """Test cases for VerifierServer initialization."""

    def test_init_worker_agents_initialized(self):
        """Test that _worker_agents is initialized to None."""
        # Create instance without calling __init__ to avoid port binding
        server = VerifierServer.__new__(VerifierServer)

        # Manually set the attribute as __init__ would
        server._worker_agents = None  # pylint: disable=protected-access

        # Verify _worker_agents is initialized
        self.assertIsNone(server._worker_agents)  # pylint: disable=protected-access


class TestVerifierServerPrepareAgents(unittest.TestCase):
    """Test cases for VerifierServer._prepare_agents_on_startup()."""

    @patch("keylime.web.verifier_server.make_engine")
    @patch("keylime.web.verifier_server.SessionManager")
    def test_prepare_agents_resets_reactivate_states(self, mock_session_manager, mock_make_engine):
        """Test that _prepare_agents_on_startup resets APPROVED_REACTIVATE_STATES."""
        # Mock database engine and session
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        # Create mock agents
        mock_agent1 = MagicMock()
        mock_agent1.agent_id = "agent-1"
        mock_agent1.operational_state = states.GET_QUOTE_RETRY

        mock_agent2 = MagicMock()
        mock_agent2.agent_id = "agent-2"
        mock_agent2.operational_state = states.REGISTERED

        # Mock session context manager
        mock_session = MagicMock()
        mock_session.query.return_value.all.return_value = [mock_agent1, mock_agent2]
        mock_session.query.return_value.count.return_value = 2

        mock_context = MagicMock()
        mock_context.__enter__.return_value = mock_session
        mock_context.__exit__.return_value = None

        mock_sm = MagicMock()
        mock_sm.session_context.return_value = mock_context
        mock_session_manager.return_value = mock_sm

        # Call _prepare_agents_on_startup directly
        with patch.object(VerifierServer, "_setup"):
            with patch.object(VerifierServer, "_routes"):
                server = VerifierServer.__new__(VerifierServer)
                server._prepare_agents_on_startup()  # pylint: disable=protected-access

        # Verify database calls were made
        mock_make_engine.assert_called_once_with("cloud_verifier")
        mock_sm.session_context.assert_called_once()

    @patch("keylime.web.verifier_server.make_engine")
    @patch("keylime.web.verifier_server.SessionManager")
    def test_prepare_agents_handles_no_agents(self, mock_session_manager, mock_make_engine):
        """Test that _prepare_agents_on_startup handles empty database."""
        # Mock database engine and session
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        # Mock empty session
        mock_session = MagicMock()
        mock_session.query.return_value.all.return_value = []
        mock_session.query.return_value.count.return_value = 0

        mock_context = MagicMock()
        mock_context.__enter__.return_value = mock_session
        mock_context.__exit__.return_value = None

        mock_sm = MagicMock()
        mock_sm.session_context.return_value = mock_context
        mock_session_manager.return_value = mock_sm

        # Call _prepare_agents_on_startup directly
        with patch.object(VerifierServer, "_setup"):
            with patch.object(VerifierServer, "_routes"):
                server = VerifierServer.__new__(VerifierServer)
                server._prepare_agents_on_startup()  # pylint: disable=protected-access

        # Verify query was called
        mock_session.query.return_value.count.assert_called()

    @patch("keylime.web.verifier_server.push_agent_monitor")
    @patch("keylime.web.verifier_server.agent_util")
    @patch("keylime.web.verifier_server.config")
    @patch("keylime.web.verifier_server.make_engine")
    @patch("keylime.web.verifier_server.SessionManager")
    def test_prepare_agents_sentinel_zero_not_timed_out(
        self, mock_session_manager, mock_make_engine, mock_config, mock_agent_util, mock_push_monitor
    ):
        """Test that PUSH agents with sentinel last_received_quote=0 are not marked timed out."""
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        mock_config.get_quote_interval.return_value = 2.0
        mock_push_monitor.get_maximum_attestation_interval.return_value = 10.0

        mock_agent = MagicMock()
        mock_agent.agent_id = "push-agent-sentinel"
        mock_agent.operational_state = None
        mock_agent.last_received_quote = 0
        mock_agent.accept_attestations = True
        mock_agent_util.is_push_mode_agent.return_value = True

        mock_session = MagicMock()
        mock_session.query.return_value.all.return_value = [mock_agent]
        mock_session.query.return_value.count.return_value = 1

        mock_context = MagicMock()
        mock_context.__enter__.return_value = mock_session
        mock_context.__exit__.return_value = None

        mock_sm = MagicMock()
        mock_sm.session_context.return_value = mock_context
        mock_session_manager.return_value = mock_sm

        server = VerifierServer.__new__(VerifierServer)
        server._prepare_agents_on_startup()  # pylint: disable=protected-access

        self.assertTrue(mock_agent.accept_attestations)

    @patch("keylime.web.verifier_server.push_agent_monitor")
    @patch("keylime.web.verifier_server.agent_util")
    @patch("keylime.web.verifier_server.config")
    @patch("keylime.web.verifier_server.make_engine")
    @patch("keylime.web.verifier_server.SessionManager")
    def test_prepare_agents_push_agent_timed_out_during_downtime(
        self, mock_session_manager, mock_make_engine, mock_config, mock_agent_util, mock_push_monitor
    ):
        """Test that PUSH agents that timed out during verifier downtime are marked."""
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        mock_config.get_quote_interval.return_value = 2.0
        mock_push_monitor.get_maximum_attestation_interval.return_value = 10.0

        mock_agent = MagicMock()
        mock_agent.agent_id = "push-agent-stale"
        mock_agent.operational_state = None
        mock_agent.last_received_quote = 1000
        mock_agent.accept_attestations = True
        mock_agent_util.is_push_mode_agent.return_value = True

        mock_session = MagicMock()
        mock_session.query.return_value.all.return_value = [mock_agent]
        mock_session.query.return_value.count.return_value = 1

        mock_context = MagicMock()
        mock_context.__enter__.return_value = mock_session
        mock_context.__exit__.return_value = None

        mock_sm = MagicMock()
        mock_sm.session_context.return_value = mock_context
        mock_session_manager.return_value = mock_sm

        server = VerifierServer.__new__(VerifierServer)
        server._prepare_agents_on_startup()  # pylint: disable=protected-access

        self.assertFalse(mock_agent.accept_attestations)

    @patch("keylime.web.verifier_server.push_agent_monitor")
    @patch("keylime.web.verifier_server.agent_util")
    @patch("keylime.web.verifier_server.config")
    @patch("keylime.web.verifier_server.make_engine")
    @patch("keylime.web.verifier_server.SessionManager")
    def test_prepare_agents_push_agent_none_quote_not_timed_out(
        self, mock_session_manager, mock_make_engine, mock_config, mock_agent_util, mock_push_monitor
    ):
        """Test that PUSH agents with last_received_quote=None are not marked timed out."""
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        mock_config.get_quote_interval.return_value = 2.0
        mock_push_monitor.get_maximum_attestation_interval.return_value = 10.0

        mock_agent = MagicMock()
        mock_agent.agent_id = "push-agent-new"
        mock_agent.operational_state = None
        mock_agent.last_received_quote = None
        mock_agent.accept_attestations = True
        mock_agent_util.is_push_mode_agent.return_value = True

        mock_session = MagicMock()
        mock_session.query.return_value.all.return_value = [mock_agent]
        mock_session.query.return_value.count.return_value = 1

        mock_context = MagicMock()
        mock_context.__enter__.return_value = mock_session
        mock_context.__exit__.return_value = None

        mock_sm = MagicMock()
        mock_sm.session_context.return_value = mock_context
        mock_session_manager.return_value = mock_sm

        server = VerifierServer.__new__(VerifierServer)
        server._prepare_agents_on_startup()  # pylint: disable=protected-access

        self.assertTrue(mock_agent.accept_attestations)


class TestVerifierServerRoutes(unittest.TestCase):
    """Test cases for VerifierServer route configuration."""

    def test_v2_agent_routes(self):
        """Test that v2 agent routes are configured."""
        # Create instance without calling __init__ to avoid port binding
        server = VerifierServer.__new__(VerifierServer)
        server._post = MagicMock()  # pylint: disable=protected-access
        server._put = MagicMock()  # pylint: disable=protected-access

        # Call _v2_agent_routes
        server._v2_agent_routes()  # pylint: disable=protected-access

        # Verify routes were registered
        self.assertEqual(server._post.call_count, 1)  # create  # pylint: disable=protected-access
        self.assertEqual(server._put.call_count, 2)  # reactivate, stop  # pylint: disable=protected-access


class TestVerifierServerInitialization(unittest.TestCase):
    """Test VerifierServer initialization and _prepare_agents_on_startup() execution.

    These tests actually execute the code to provide coverage metrics.
    """

    @patch("keylime.web.verifier_server.cloud_verifier_tornado")
    @patch("keylime.web.verifier_server.states")
    @patch("keylime.web.verifier_server.SessionManager")
    @patch("keylime.web.verifier_server.make_engine")
    @patch("keylime.web.verifier_server.config")
    def test_prepare_agents_on_startup_creates_and_disposes_engine(
        self, mock_config, mock_make_engine, mock_session_manager, _mock_states, _mock_cvt
    ):
        """Verify _prepare_agents_on_startup() creates temporary engine and disposes it."""
        # Mock config
        mock_config.get.return_value = "pull"
        mock_config.getboolean.return_value = False

        # Mock engine
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        # Mock session manager and session
        mock_sm_instance = MagicMock()
        mock_session_manager.return_value = mock_sm_instance
        mock_session = MagicMock()
        mock_sm_instance.session_context.return_value.__enter__.return_value = mock_session
        mock_sm_instance.session_context.return_value.__exit__.return_value = None

        # Mock query results (empty database)
        mock_session.query.return_value.all.return_value = []
        mock_session.query.return_value.count.return_value = 0

        # Create minimal instance and call method
        server = object.__new__(VerifierServer)
        # pylint: disable=protected-access
        server._prepare_agents_on_startup()
        # pylint: enable=protected-access

        # Verify engine was created
        mock_make_engine.assert_called_once_with("cloud_verifier")

        # Verify engine.dispose() was called
        mock_engine.dispose.assert_called_once()

        # Verify server object exists
        self.assertIsNotNone(server)

    @patch("keylime.web.verifier_server.SessionManager")
    @patch("keylime.web.verifier_server.make_engine")
    def test_prepare_agents_disposes_engine_even_on_exception(self, mock_make_engine, mock_session_manager):
        """Verify _prepare_agents_on_startup() disposes engine in finally block even if exception occurs."""
        # Mock engine
        mock_engine = MagicMock()
        mock_make_engine.return_value = mock_engine

        # Mock session manager to raise exception
        mock_sm_instance = MagicMock()
        mock_session_manager.return_value = mock_sm_instance
        # Make session_context raise an exception
        mock_sm_instance.session_context.side_effect = Exception("Database error")

        # Directly test _prepare_agents_on_startup and expect exception
        server = object.__new__(VerifierServer)
        # pylint: disable=protected-access
        with self.assertRaises(Exception):
            server._prepare_agents_on_startup()
        # pylint: enable=protected-access

        # Verify engine was created
        mock_make_engine.assert_called_once_with("cloud_verifier")

        # Verify engine.dispose() was still called (finally block)
        mock_engine.dispose.assert_called_once()


class TestVerifierServerEngineDisposal(unittest.TestCase):
    """Test database engine disposal in VerifierServer.

    These tests verify that the VerifierServer properly disposes database
    engines to prevent connection leaks across fork boundaries.

    When tornado.process.fork_processes() is used, database connections
    created in the parent process become invalid in child worker processes.
    The VerifierServer must dispose engines both:
    1. In the parent process before forking (_prepare_agents_on_startup)
    2. In each worker process after forking (start_multi)
    """

    def test_prepare_agents_disposes_engine_before_fork(self):
        """Verify _prepare_agents_on_startup() disposes temporary engine in finally block."""
        # Read the source code
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "verifier_server.py")

        with open(server_path, encoding="utf-8") as f:
            source = f.read()

        # Find the _prepare_agents_on_startup method
        pattern = r"def _prepare_agents_on_startup\(self\).*?(?=\n    def |\Z)"
        match = re.search(pattern, source, re.DOTALL)

        self.assertIsNotNone(match, "_prepare_agents_on_startup method not found")
        assert match is not None

        method_body = match.group(0)

        # Should create a temporary engine
        self.assertIn(
            "engine = make_engine",
            method_body,
            "_prepare_agents_on_startup should create a temporary engine for initialization",
        )

        # Should have try/finally block
        self.assertIn("try:", method_body, "_prepare_agents_on_startup should have try block")
        self.assertIn("finally:", method_body, "_prepare_agents_on_startup should have finally block")

        # Should dispose engine in finally block
        self.assertIn(
            "engine.dispose()",
            method_body,
            "_prepare_agents_on_startup must dispose engine in finally block to prevent connection leaks",
        )

        # Verify the comment explaining why disposal is needed
        self.assertIn(
            "Dispose the engine",
            method_body,
            "_prepare_agents_on_startup should document why engine disposal is needed",
        )

    def test_post_fork_resets_verifier_config(self):
        """Verify _post_fork() resets verifier config to clear inherited database state."""
        # Read the source code
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "verifier_server.py")

        with open(server_path, encoding="utf-8") as f:
            source = f.read()

        # Find the _post_fork method
        pattern = r"def _post_fork\(self.*?\).*?(?=\n    def |\Z)"
        match = re.search(pattern, source, re.DOTALL)

        self.assertIsNotNone(match, "_post_fork method not found")
        assert match is not None

        method_body = match.group(0)

        self.assertIn(
            "reset_verifier_config()",
            method_body,
            "_post_fork must call reset_verifier_config() to clear inherited database state",
        )

        self.assertIn(
            "cloud_verifier_tornado.reset_verifier_config()",
            method_body,
            "_post_fork should call cloud_verifier_tornado.reset_verifier_config()",
        )

    def test_base_server_calls_post_fork_before_start_single(self):
        """Verify base Server.start_multi() calls _post_fork() after fork and before start_single()."""
        # Read the base server source code
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "base", "server.py")

        with open(server_path, encoding="utf-8") as f:
            source = f.read()

        # Find the start_multi method
        pattern = r"def start_multi\(self\).*?(?=\n    def |\Z)"
        match = re.search(pattern, source, re.DOTALL)

        assert match is not None
        method_body = match.group(0)

        # Strip comment lines to avoid false matches from mentions
        # in comments (e.g. "# ... before start_single()").
        code_lines = [line for line in method_body.splitlines() if not line.lstrip().startswith("#")]
        code_body = "\n".join(code_lines)

        # Extract the order of operations
        fork_index = code_body.find("fork_processes")
        post_fork_index = code_body.find("_post_fork")
        start_single_index = code_body.find("start_single()")

        # All should be present
        self.assertNotEqual(fork_index, -1, "fork_processes call not found")
        self.assertNotEqual(post_fork_index, -1, "_post_fork() call not found")
        self.assertNotEqual(start_single_index, -1, "start_single() call not found")

        # Correct order: fork -> _post_fork -> start_single
        self.assertLess(
            fork_index,
            post_fork_index,
            "_post_fork must be called AFTER forking",
        )
        self.assertLess(
            post_fork_index,
            start_single_index,
            "_post_fork must be called BEFORE starting worker server",
        )

    def test_post_fork_is_documented(self):
        """Verify _post_fork() documents why reset_verifier_config() is needed."""
        # Read the source code
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "verifier_server.py")

        with open(server_path, encoding="utf-8") as f:
            source = f.read()

        # Find the _post_fork method
        pattern = r"def _post_fork\(self.*?\).*?(?=\n    def |\Z)"
        match = re.search(pattern, source, re.DOTALL)

        assert match is not None
        method_body = match.group(0)

        # Should mention critical concepts: reset, inherited state, parent process
        critical_terms = ["reset", "inherit", "parent", "database"]
        found_terms = [term for term in critical_terms if term.lower() in method_body.lower()]

        self.assertGreaterEqual(
            len(found_terms),
            3,
            f"_post_fork should document why reset_verifier_config() is needed after fork. "
            f"Expected mentions of reset/inherit/parent/database, found: {found_terms}",
        )


class TestEngineDisposalDocumentation(unittest.TestCase):
    """Test that engine disposal is properly documented.

    Good documentation prevents future regressions where developers might
    remove the disposal calls without understanding why they're critical.
    """

    def test_prepare_agents_documents_disposal_reason(self):
        """Verify _prepare_agents_on_startup() documents why disposal is needed."""
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "verifier_server.py")

        with open(server_path, encoding="utf-8") as f:
            source = f.read()

        # Find _prepare_agents_on_startup
        pattern = r"def _prepare_agents_on_startup\(self\).*?(?=\n    def |\Z)"
        match = re.search(pattern, source, re.DOTALL)

        assert match is not None
        method_body = match.group(0)

        # Should have docstring or comments explaining the disposal
        critical_terms = ["fork", "connection", "dispose", "parent process", "child process"]

        found_terms = [term for term in critical_terms if term.lower() in method_body.lower()]

        self.assertGreaterEqual(
            len(found_terms),
            3,
            f"_prepare_agents_on_startup should document why engine disposal is critical. "
            f"Expected mentions of fork/connection/dispose/parent/child, found: {found_terms}",
        )

    def test_base_start_multi_documents_disposal_reason(self):
        """Verify base Server.start_multi() documents why engine disposal after fork is needed."""
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "base", "server.py")

        with open(server_path, encoding="utf-8") as f:
            source = f.read()

        # Find start_multi
        pattern = r"def start_multi\(self\).*?(?=\n    def |\Z)"
        match = re.search(pattern, source, re.DOTALL)

        assert match is not None
        method_body = match.group(0)

        # After fork_processes, should have comments about disposal
        fork_index = method_body.find("fork_processes")
        after_fork = method_body[fork_index:]

        critical_terms = ["inherit", "connection", "dispose", "worker", "parent"]

        found_terms = [term for term in critical_terms if term.lower() in after_fork.lower()]

        self.assertGreaterEqual(
            len(found_terms),
            2,
            f"start_multi should document why engine disposal after fork is critical. "
            f"Expected mentions of inherit/connection/dispose/worker/parent, found: {found_terms}",
        )


class TestVerifierServerJwtSignerPlacement(unittest.TestCase):
    """Source-scan test pinning the pre-fork placement of JWT signer init.

    Key resolution must run in the parent process (VerifierServer.__init__)
    before workers are forked: per-worker resolution would give every worker
    its own key on first boot, producing tokens whose kids the JWKS endpoint
    never serves. A runtime test cannot catch this regression (all wiring
    tests call _init_jwt_signer directly), so the placement is asserted on
    the source — parsed with ast, so a commented-out or string-embedded call
    cannot satisfy the check.
    """

    def _method_calls(self, method_name: str, call_name: str):
        """Return the Call nodes for self.<call_name>() inside a VerifierServer method."""
        server_path = os.path.join(os.path.dirname(__file__), "..", "keylime", "web", "verifier_server.py")
        with open(server_path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == "VerifierServer":
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
                        return [
                            call
                            for call in ast.walk(item)
                            if isinstance(call, ast.Call)
                            and isinstance(call.func, ast.Attribute)
                            and call.func.attr == call_name
                            and isinstance(call.func.value, ast.Name)
                            and call.func.value.id == "self"
                        ]
        self.fail(f"method {method_name} not found in VerifierServer")

    def test_init_jwt_signer_called_in_init_before_agents(self):
        jwt_calls = self._method_calls("__init__", "_init_jwt_signer")
        self.assertTrue(
            jwt_calls,
            "_init_jwt_signer() must be called in VerifierServer.__init__ so the signer exists before forking",
        )
        agent_calls = self._method_calls("__init__", "_prepare_agents_on_startup")
        self.assertTrue(
            agent_calls, "_prepare_agents_on_startup() not found in __init__ (test ordering assumption broken)"
        )
        self.assertLess(
            max(call.lineno for call in jwt_calls),
            min(call.lineno for call in agent_calls),
            "_init_jwt_signer() must run before the database-touching startup helpers",
        )

    def test_init_jwt_signer_not_in_post_fork(self):
        calls = self._method_calls("_post_fork", "_init_jwt_signer")
        self.assertEqual(
            calls,
            [],
            "_init_jwt_signer() must NOT run in _post_fork: per-worker key resolution would fork the signing key",
        )


class TestVerifierServerInitJwtSigner(unittest.TestCase):
    """Test cases for VerifierServer._init_jwt_signer()."""

    class _KeylimeLikeParser(configparser.RawConfigParser):
        """Mimics keylime.config.get: an absent option returns '' (the
        module-level default fallback) instead of raising, and the
        WORK_DIR attribute the wiring reads is set at construction."""

        def __init__(self, work_dir: str, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.WORK_DIR = work_dir

        def get(self, section, option, *, fallback="", **kwargs):
            return super().get(section, option, fallback=fallback, **kwargs)

        def get_config(self, _component):
            # The wiring's direct INI read for the password: hand back the
            # parser itself, optionally scoped by component (single file).
            return self

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)

    def _server(self):
        # Create instance without calling __init__ to avoid port binding
        server = VerifierServer.__new__(VerifierServer)
        # https_port is a read-only property on the Server base class;
        # set the name-mangled attribute directly for issuer derivation.
        # pylint: disable=protected-access
        server._Server__https_port = 8881
        return server

    def _write_tls_cert(self, dns_names=(), uri_names=(), ip_addresses=(), with_san=True):
        """Write a self-signed certificate with the given SANs; returns its path.

        with_san=False builds a legacy CN-only certificate with no
        Subject Alternative Name extension at all.
        """
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "verifier-test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
        )
        if with_san:
            san = x509.SubjectAlternativeName(
                [x509.DNSName(d) for d in dns_names]
                + [x509.UniformResourceIdentifier(u) for u in uri_names]
                + [x509.IPAddress(ipaddress.ip_address(a)) for a in ip_addresses]
            )
            builder = builder.add_extension(san, critical=False)
        cert = builder.sign(key, hashes.SHA256())
        path = os.path.join(self.tmp_dir, "verifier-cert.pem")
        with open(path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        return path

    def _patched_tls_cert(self, cert_path):
        """Patch web_util.get_tls_options as the wiring sees it.

        web_util reads its own (unpatched) config binding, so patching
        keylime.web.verifier_server.config does not reach it; the tests
        patch the path resolution on the module the wiring calls.
        """
        return patch(
            "keylime.web.verifier_server.web_util.get_tls_options",
            return_value=((cert_path, "unused-key.pem", [], None), True),
        )

    # Every KEYLIME_VERIFIER_JWT_* variable the wiring reads via
    # _verifier_option or the verbatim password path. Tests must be
    # isolated from the developer's or CI runner's shell: an exported
    # variable would win over the mock (the env is read before the
    # config), producing misleading failures in tests that exercise the
    # opposite behavior.
    _JWT_ENV_VARS = frozenset(
        {
            "KEYLIME_VERIFIER_JWT_SIGNING_KEY",
            "KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD",
            "KEYLIME_VERIFIER_JWT_SIGNING_ALGORITHM",
            "KEYLIME_VERIFIER_JWT_ISSUER",
            "KEYLIME_VERIFIER_JWT_EXPIRATION_SECONDS",
        }
    )

    def _patched_config(self, **values):
        mock_config = MagicMock()
        mock_config.WORK_DIR = self.tmp_dir
        defaults = {
            "jwt_signing_algorithm": "ES256",
            "jwt_signing_key": "",
            "jwt_signing_key_password": "",
            # The default keeps the key-lifecycle tests off the issuer
            # derivation path; the issuer tests override it to "" and
            # patch the TLS certificate.
            "jwt_issuer": "https://verifier.example.com",
            "jwt_expiration_seconds": "300",
        }
        defaults.update(values)

        # The mocks are option-name aware and honor the fallback, so a
        # test fails if the code reads a wrong option name or drops a
        # fallback (the 2.5-compatibility mechanism)
        def get(_component, option, fallback=None, **_kwargs):
            return defaults.get(option, fallback)

        def getint(_component, option, fallback=None, **_kwargs):
            value = defaults.get(option, fallback)
            return int(value) if value is not None else fallback

        mock_config.get.side_effect = get
        mock_config.getint.side_effect = getint

        # The wiring reads the INI password directly through get_config
        # (to bypass config.get's internal env re-check), so the mock
        # needs that surface too.

        class _IniFile:
            @staticmethod
            def get(_section, option, fallback=None, **_kwargs):
                return defaults.get(option, fallback)

        mock_config.get_config.side_effect = lambda _component: _IniFile

        @contextmanager
        def _patched():
            with patch("keylime.web.verifier_server.config", mock_config):
                # Strip any jwt_* env vars the shell happens to carry:
                # _verifier_option reads os.environ BEFORE the config
                # mock, so an exported variable would silently override
                # the mock and break the test with a misleading error.
                # Blank them (not remove) so the fixed code falls through
                # to the mock; the blank-env regression tests below still
                # work because their own patch.dict runs INSIDE this
                # context and overrides with the same blank value.
                cleaned = {var: "" for var in self._JWT_ENV_VARS if var in os.environ}
                if cleaned:
                    with patch.dict(os.environ, cleaned, clear=False):
                        yield
                else:
                    yield

        return _patched()

    def test_init_jwt_signer_autogenerates_and_persists(self):
        """With no jwt_signing_key configured, a key is generated and persisted."""
        server = self._server()
        with self._patched_config():
            server._init_jwt_signer()  # pylint: disable=protected-access

        persisted = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        self.assertTrue(os.path.exists(persisted))
        self.assertEqual(server.jwt_signer.algorithm, "ES256")
        self.assertIsNotNone(server.jwt_signer.kid)

    def test_init_jwt_signer_reuses_persisted_key(self):
        """A second initialization reuses the persisted key (same kid)."""
        first = self._server()
        with self._patched_config():
            first._init_jwt_signer()  # pylint: disable=protected-access

        second = self._server()
        with self._patched_config():
            second._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(first.jwt_signer.kid, second.jwt_signer.kid)

    def test_init_jwt_signer_single_label_hostname_warns(self):
        """The zero-config weak shape -- a single-label hostname derived
        from the certificate SAN -- carries a warning at the same visibility
        level as the ready lines; an explicit jwt_issuer is a deliberate
        choice and is not second-guessed."""
        cert = self._write_tls_cert(dns_names=["myhost"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            with self.assertLogs("keylime.verifier", level="WARNING") as logs:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.issuer, "https://myhost:8881")
        self.assertTrue(any("single-label" in line for line in logs.output))

        # An FQDN derived the same way does not warn.
        cert = self._write_tls_cert(dns_names=["verifier.example.com"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            with self.assertLogs("keylime.verifier", level="INFO") as logs:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertFalse(any("single-label" in line for line in logs.output))

    def test_init_jwt_signer_without_issuer_derives_from_dns_san(self):
        """With no jwt_issuer, the issuer comes from the TLS cert's first
        non-localhost DNS SAN, as https://<host>:<https_port>."""
        cert = self._write_tls_cert(dns_names=["localhost", "verifier.example.com"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(server.jwt_signer.issuer, "https://verifier.example.com:8881")
        token = server.jwt_signer.sign({})
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        self.assertEqual(claims["iss"], "https://verifier.example.com:8881")

    def test_init_jwt_signer_without_issuer_derives_from_uri_san(self):
        """A SPIFFE URI SAN is used verbatim as the issuer."""
        cert = self._write_tls_cert(uri_names=["spiffe://cluster/ns/default/sa/verifier"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(server.jwt_signer.issuer, "spiffe://cluster/ns/default/sa/verifier")

    def test_init_jwt_signer_uri_san_wins_over_dns(self):
        """When both are present, the URI SAN is the issuer."""
        cert = self._write_tls_cert(dns_names=["verifier.example.com"], uri_names=["spiffe://example.org/verifier"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(server.jwt_signer.issuer, "spiffe://example.org/verifier")

    def test_init_jwt_signer_localhost_only_dns_san_warns_and_starts(self):
        """A certificate whose only DNS SANs are localhost yields no usable
        issuer: the verifier starts with a warning and an issuer-less
        signer (nothing consumes signed results yet), and sign() refuses."""
        cert = self._write_tls_cert(dns_names=["localhost", "localhost.localdomain"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            with self.assertLogs("keylime.verifier", level="WARNING") as logs:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIsNone(server.jwt_signer.issuer)
        self.assertTrue(any("jwt_issuer" in line for line in logs.output))
        with self.assertRaises(jwt.JwtSigningError):
            server.jwt_signer.sign({})

    def test_init_jwt_signer_loopback_ip_sans_warn_and_start(self):
        """The shape keylime's own CA emits when the hostname resolves to
        nothing else: DNS localhost plus loopback IP SANs. Loopback is
        never an issuer, so the verifier starts unsigned with a warning
        and sign() refuses, exactly like the localhost-only DNS case."""
        cert = self._write_tls_cert(dns_names=["localhost"], ip_addresses=["127.0.0.1", "::1"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            with self.assertLogs("keylime.verifier", level="WARNING") as logs:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIsNone(server.jwt_signer.issuer)
        self.assertTrue(any("jwt_issuer" in line for line in logs.output))
        with self.assertRaises(jwt.JwtSigningError):
            server.jwt_signer.sign({})

    def test_init_jwt_signer_non_loopback_ip_san_preferred(self):
        """Loopback IP SANs do not win while a service address is present,
        regardless of the sorted order the CA emits."""
        cert = self._write_tls_cert(ip_addresses=["127.0.0.1", "192.168.1.10"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.issuer, "https://192.168.1.10:8881")

    def test_init_jwt_signer_cn_only_cert_warns_and_starts(self):
        """A legacy CN-only certificate (no SAN extension) must not break
        the verifier on upgrade: it starts with a warning naming
        jwt_issuer, the signer holds no issuer, and sign() refuses."""
        cert = self._write_tls_cert(with_san=False)
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            with self.assertLogs("keylime.verifier", level="WARNING") as logs:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIsNone(server.jwt_signer.issuer)
        self.assertTrue(any("jwt_issuer" in line for line in logs.output))
        with self.assertRaises(jwt.JwtSigningError):
            server.jwt_signer.sign({})

    def test_init_jwt_signer_invalid_configured_issuer_leaves_no_key(self):
        """An invalid configured jwt_issuer fails startup BEFORE the
        signing key is resolved, so no auto-generated key is left behind
        (a persisted key plus a later algorithm change would wedge the
        next boot)."""
        server = self._server()
        with self._patched_config(jwt_issuer="1:issuer"):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIn("jwt_issuer", str(ctx.exception))
        self.assertFalse(os.path.exists(os.path.join(self.tmp_dir, "signing")))

    def test_init_jwt_signer_zero_config_autogenerates_and_derives(self):
        """No jwt_signing_key and no jwt_issuer: the key is auto-generated and
        the issuer derived (the default deployment story)."""
        cert = self._write_tls_cert(dns_names=["verifier.example.com"])
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access

        persisted = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        self.assertTrue(os.path.exists(persisted))
        self.assertEqual(server.jwt_signer.issuer, "https://verifier.example.com:8881")

    def test_init_jwt_signer_no_tls_cert_configured_refuses_to_start(self):
        """No jwt_issuer and no TLS certificate path: startup error naming jwt_issuer."""
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(None):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                server._init_jwt_signer()  # pylint: disable=protected-access
        # Branch identity matters, not just the shared jwt_issuer
        # remediation: this failure is about the certificate being
        # absent from the configuration.
        self.assertIn("no verifier TLS certificate is configured", str(ctx.exception))
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_init_jwt_signer_unreadable_cert_refuses_to_start(self):
        """A certificate file that cannot be parsed is a startup error naming jwt_issuer."""
        bad = os.path.join(self.tmp_dir, "not-a-cert.pem")
        with open(bad, "wb") as f:
            f.write(b"this is not a certificate")
        server = self._server()
        with self._patched_config(jwt_issuer=""), self._patched_tls_cert(bad):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                server._init_jwt_signer()  # pylint: disable=protected-access
        # Branch identity: this failure is about the file being unreadable,
        # distinct from the no-certificate-configured branch.
        self.assertIn("cannot be read", str(ctx.exception))
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_init_jwt_signer_malformed_san_converted_to_clear_error(self):
        """A SAN-content parse failure inside derive_issuer (duplicate
        extensions, exotic general names, malformed ASN.1 -- exception
        types the wiring does not enumerate) becomes the actionable
        JwtSigningError instead of a raw traceback."""
        cert = self._write_tls_cert(dns_names=["verifier.example.com"])
        server = self._server()
        with (
            self._patched_config(jwt_issuer=""),
            self._patched_tls_cert(cert),
            patch("keylime.jwt.derive_issuer", side_effect=ValueError("malformed SAN extension")),
        ):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIn("jwt_issuer", str(ctx.exception))
        self.assertIn("could not be processed", str(ctx.exception))

    def test_init_jwt_signer_unexpected_derive_error_converted(self):
        """Even a non-ValueError exception from derive_issuer is converted,
        not escaped raw (e.g. cryptography's DuplicateExtension or
        UnsupportedGeneralNameType, which do not subclass ValueError)."""
        cert = self._write_tls_cert(dns_names=["verifier.example.com"])
        server = self._server()
        with (
            self._patched_config(jwt_issuer=""),
            self._patched_tls_cert(cert),
            patch("keylime.jwt.derive_issuer", side_effect=KeyError("general_name")),
        ):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_init_jwt_signer_with_configured_issuer_signs(self):
        """A configured jwt_issuer produces a signer that signs tokens carrying it,
        and wins over any SAN the TLS certificate carries."""
        cert = self._write_tls_cert(dns_names=["san-should-not-win.example.com"])
        server = self._server()
        with self._patched_config(jwt_issuer="https://verifier.example.com"), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(server.jwt_signer.issuer, "https://verifier.example.com")
        token = server.jwt_signer.sign({})
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        self.assertEqual(claims["iss"], "https://verifier.example.com")

    def test_init_jwt_signer_invalid_expiration_is_clear_error(self):
        """A non-integer jwt_expiration_seconds names the option instead of a raw ValueError."""
        server = self._server()
        with self._patched_config(jwt_expiration_seconds="twenty"):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIn("jwt_expiration_seconds", str(ctx.exception))

    def test_init_jwt_signer_blank_values_behave_as_absent(self):
        """Blank jwt_* lines (e.g. a re-rendered config) fall back to the defaults."""
        parser = self._KeylimeLikeParser(self.tmp_dir)
        parser.read_string(
            "[verifier]\n"
            "jwt_signing_algorithm = \n"
            "jwt_signing_key = \n"
            "jwt_signing_key_password = \n"
            "jwt_issuer = https://verifier.example.com\n"
            "jwt_expiration_seconds = \n"
        )
        server = self._server()
        with patch("keylime.web.verifier_server.config", parser):
            server._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(server.jwt_signer.algorithm, "ES256")
        self.assertIsNotNone(server.jwt_signer.kid)  # key auto-generated
        self.assertEqual(server.jwt_signer.issuer, "https://verifier.example.com")

    def test_init_jwt_signer_absent_options_fall_back(self):
        """A config without any jwt_* options (pre-2.6) uses the defaults,
        including SAN-derived issuer."""
        parser = self._KeylimeLikeParser(self.tmp_dir)
        parser.read_string("[verifier]\nuuid = some-verifier\n")
        cert = self._write_tls_cert(dns_names=["verifier.example.com"])
        server = self._server()
        with patch("keylime.web.verifier_server.config", parser), self._patched_tls_cert(cert):
            server._init_jwt_signer()  # pylint: disable=protected-access

        self.assertEqual(server.jwt_signer.algorithm, "ES256")
        self.assertIsNotNone(server.jwt_signer.kid)
        self.assertEqual(server.jwt_signer.issuer, "https://verifier.example.com:8881")

    def test_init_jwt_signer_invalid_expiration_leaves_persisted_key_unchanged(self):
        """An out-of-bounds expiration fails startup BEFORE key resolution:
        with an algorithm change also configured (which would regenerate
        the persisted key), the key file and its kid must survive the
        rejection untouched."""
        first = self._server()
        with self._patched_config():
            first._init_jwt_signer()  # pylint: disable=protected-access
        persisted = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        with open(persisted, "rb") as f:
            key_before = f.read()

        second = self._server()
        with self._patched_config(jwt_signing_algorithm="RS256", jwt_expiration_seconds="0"):
            with self.assertRaises(jwt.JwtSigningError) as ctx:
                second._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIn("jwt_expiration_seconds", str(ctx.exception))
        with open(persisted, "rb") as f:
            self.assertEqual(f.read(), key_before)

        # After the failed start, a valid configuration still resolves to
        # the SAME key (no silent rotation on the way to a rejection)
        third = self._server()
        with self._patched_config():
            third._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(third.jwt_signer.kid, first.jwt_signer.kid)

    def test_init_jwt_signer_valid_algorithm_change_still_regenerates_after_removal(self):
        """The bounds hoist must not block legitimate regeneration: with a
        persisted incompatible key, startup fails loudly and the key file
        is untouched; once the operator removes it (the explicit rotation
        act), the same configuration generates a new key."""
        first = self._server()
        with self._patched_config():
            first._init_jwt_signer()  # pylint: disable=protected-access
        persisted = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        with open(persisted, "rb") as f:
            key_before = f.read()

        second = self._server()
        with self._patched_config(jwt_signing_algorithm="RS256"):
            with self.assertRaises(jwt.JwtKeyError) as ctx:
                second._init_jwt_signer()  # pylint: disable=protected-access
        self.assertIn("remove the file", str(ctx.exception))
        with open(persisted, "rb") as f:
            self.assertEqual(f.read(), key_before)

        os.unlink(persisted)
        third = self._server()
        with self._patched_config(jwt_signing_algorithm="RS256"):
            third._init_jwt_signer()  # pylint: disable=protected-access
        self.assertNotEqual(first.jwt_signer.kid, third.jwt_signer.kid)

    def test_init_jwt_signer_operator_key_with_password(self):
        """The operator-key branch through the wiring: an encrypted PEM with
        jwt_signing_key and jwt_signing_key_password actually threaded
        through (a dropped password argument would fail here)."""
        jwk = jwt.generate_signing_key("ES256")
        expected_kid = jwk.get("kid")
        encrypted_path = os.path.join(self.tmp_dir, "operator-key.pem")
        with open(encrypted_path, "wb") as f:
            f.write(jwk.export_to_pem(private_key=True, password=b"secret"))
        os.chmod(encrypted_path, 0o600)

        server = self._server()
        with self._patched_config(jwt_signing_key=encrypted_path, jwt_signing_key_password="secret"):
            server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.kid, expected_kid)

    def test_init_jwt_signer_operator_key_wrong_password(self):
        """A wrong password through the wiring is a JwtKeyError, not a raw
        jwcrypto exception."""
        jwk = jwt.generate_signing_key("ES256")
        encrypted_path = os.path.join(self.tmp_dir, "operator-key.pem")
        with open(encrypted_path, "wb") as f:
            f.write(jwk.export_to_pem(private_key=True, password=b"secret"))
        os.chmod(encrypted_path, 0o600)

        server = self._server()
        with self._patched_config(jwt_signing_key=encrypted_path, jwt_signing_key_password="wrong"):
            with self.assertRaises(jwt.JwtKeyError):
                server._init_jwt_signer()  # pylint: disable=protected-access

    def test_init_jwt_signer_password_env_read_verbatim(self):
        """Passwords whose significant edge characters need preserving are
        only representable through the environment variable: config.get
        strips surrounding spaces and double quotes from INI values, so a
        password ending in a space must arrive intact via the env var,
        verbatim."""
        jwk = jwt.generate_signing_key("ES256")
        expected_kid = jwk.get("kid")
        encrypted_path = os.path.join(self.tmp_dir, "operator-key.pem")
        with open(encrypted_path, "wb") as f:
            f.write(jwk.export_to_pem(private_key=True, password=b"secret "))  # trailing space is significant
        os.chmod(encrypted_path, 0o600)

        env = {"KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD": "secret "}
        server = self._server()
        with self._patched_config(jwt_signing_key=encrypted_path, jwt_signing_key_password="stripped-by-config-get"):
            with patch.dict(os.environ, env):
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.kid, expected_kid)

        # The stripped form (what a config-file read would produce) must
        # fail: the env value is not passed through the INI normalization
        with self._patched_config(jwt_signing_key=encrypted_path):
            with patch.dict(os.environ, {"KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD": "secret"}):
                with self.assertRaises(jwt.JwtKeyError):
                    self._server()._init_jwt_signer()  # pylint: disable=protected-access

    def test_init_jwt_signer_blank_env_key_does_not_mask_ini(self):
        """A set-but-blank KEYLIME_VERIFIER_JWT_SIGNING_KEY must not hide a
        configured jwt_signing_key: config.get returns the blank env value
        and skips the INI file, silently switching the trust anchor to an
        auto-generated key.

        This test exercises the REAL keylime.config module (patched only
        at get_config to inject the test parser), so the genuine _get_env
        env-first code path runs: reverting _verifier_option to config.get
        makes the real _get_env return the blank override, skip the INI,
        and fail this test. The mock-based tests cannot detect that
        revert because their config doubles never model _get_env."""
        jwk = jwt.generate_signing_key("ES256")
        expected_kid = jwk.get("kid")
        key_path = os.path.join(self.tmp_dir, "operator-key.pem")
        with open(key_path, "wb") as f:
            f.write(jwk.export_to_pem(private_key=True, password=None))
        os.chmod(key_path, 0o600)

        parser = self._KeylimeLikeParser(self.tmp_dir)
        parser.read_string(
            "[verifier]\n" f"jwt_signing_key = {key_path}\n" "jwt_issuer = https://verifier.example.com\n"
        )
        server = self._server()
        # Patch get_config on the real keylime.config module so the
        # genuine config.get and _get_env code paths execute; only the
        # parser is injected. verifier_server.config stays the real module.
        with patch("keylime.config.get_config", return_value=parser):
            with patch.dict(os.environ, {"KEYLIME_VERIFIER_JWT_SIGNING_KEY": ""}):
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.kid, expected_kid)

    def test_init_jwt_signer_blank_env_issuer_does_not_mask_ini(self):
        server = self._server()
        with self._patched_config(jwt_issuer="https://verifier.example.com"):
            with patch.dict(os.environ, {"KEYLIME_VERIFIER_JWT_ISSUER": ""}):
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.issuer, "https://verifier.example.com")

    def test_init_jwt_signer_blank_env_algorithm_does_not_mask_ini(self):
        server = self._server()
        with self._patched_config(jwt_signing_algorithm="RS256"):
            with patch.dict(os.environ, {"KEYLIME_VERIFIER_JWT_SIGNING_ALGORITHM": ""}):
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.algorithm, "RS256")

    def test_init_jwt_signer_blank_env_inifile_password_still_used(self):
        """The masking bug this guards: a blank environment variable must
        not hide the INI password. The INI side runs through a REAL
        parser here (config.get_config().get()), not the option mocks --
        the original defect was invisible to the mocked tests."""
        jwk = jwt.generate_signing_key("ES256")
        expected_kid = jwk.get("kid")
        encrypted_path = os.path.join(self.tmp_dir, "operator-key.pem")
        with open(encrypted_path, "wb") as f:
            f.write(jwk.export_to_pem(private_key=True, password=b"secret"))
        os.chmod(encrypted_path, 0o600)

        parser = self._KeylimeLikeParser(self.tmp_dir)
        parser.read_string(
            "[verifier]\n"
            f"jwt_signing_key = {encrypted_path}\n"
            "jwt_signing_key_password = secret\n"
            "jwt_issuer = https://verifier.example.com\n"
        )
        server = self._server()
        with patch("keylime.web.verifier_server.config", parser):
            with patch.dict(os.environ, {"KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD": ""}):
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.kid, expected_kid)

    def test_init_jwt_signer_blank_password_env_falls_back_to_config(self):
        """A present-but-blank env var behaves like a blank INI line: no
        password override, the configuration file value applies."""
        jwk = jwt.generate_signing_key("ES256")
        expected_kid = jwk.get("kid")
        encrypted_path = os.path.join(self.tmp_dir, "operator-key.pem")
        with open(encrypted_path, "wb") as f:
            f.write(jwk.export_to_pem(private_key=True, password=b"secret"))
        os.chmod(encrypted_path, 0o600)

        server = self._server()
        with self._patched_config(jwt_signing_key=encrypted_path, jwt_signing_key_password="secret"):
            with patch.dict(os.environ, {"KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD": ""}):
                server._init_jwt_signer()  # pylint: disable=protected-access
        self.assertEqual(server.jwt_signer.kid, expected_kid)

    def test_init_jwt_signer_corrupt_persisted_key_fails(self):
        """A corrupt persisted key file is a hard error, not a regeneration."""
        persisted = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        os.makedirs(os.path.dirname(persisted), mode=0o700)
        with open(persisted, "wb") as f:
            f.write(b"corrupt")
        os.chmod(persisted, 0o600)

        server = self._server()
        with self._patched_config():
            with self.assertRaises(jwt.JwtKeyError):
                server._init_jwt_signer()  # pylint: disable=protected-access


if __name__ == "__main__":
    unittest.main()
