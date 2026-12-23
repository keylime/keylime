"""Unit tests for cloud_verifier_tornado deletion and pending-event management.

Tests cover:
1. _register_pending_event / _cancel_pending_event helpers
2. store_attestation_state / deletion guards bound to the enrollment generation
3. AgentsHandler.get() race condition: session.refresh() raises InvalidRequestError
   when the attestation loop deletes the agent between query and refresh
"""

# pylint: disable=protected-access

import asyncio
import base64
import copy
import json
import unittest
from contextlib import contextmanager
from typing import Any
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.exc import InvalidRequestError, SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from keylime import cloud_verifier_tornado
from keylime.agentstates import AgentAttestState, AgentAttestStates
from keylime.common import states
from keylime.db.keylime_db import SessionManager
from keylime.db.verifier_db import VerfierMain, VerifierAllowlist, VerifierMbpolicy
from keylime.ima import ima


class TestPendingEventRegistry(unittest.TestCase):
    """Test the _pending_events registry helpers."""

    def setUp(self):
        cloud_verifier_tornado._pending_events.clear()

    def tearDown(self):
        cloud_verifier_tornado._pending_events.clear()

    def test_register_pending_event(self):
        """_register_pending_event stores handle in agent dict and global registry."""
        agent = {"agent_id": "test-agent-1", "pending_event": None}
        handle = object()

        cloud_verifier_tornado._register_pending_event(agent, handle)

        self.assertIs(agent["pending_event"], handle)
        self.assertIs(cloud_verifier_tornado._pending_events["test-agent-1"], handle)

    def test_cancel_pending_event_removes_from_both(self):
        """_cancel_pending_event clears agent dict and global registry."""
        agent = {"agent_id": "test-agent-1", "pending_event": None}
        handle = object()
        cloud_verifier_tornado._register_pending_event(agent, handle)

        with patch("tornado.ioloop.IOLoop") as mock_ioloop_cls:
            mock_ioloop = MagicMock()
            mock_ioloop_cls.current.return_value = mock_ioloop

            cloud_verifier_tornado._cancel_pending_event(agent)

        self.assertIsNone(agent["pending_event"])
        self.assertNotIn("test-agent-1", cloud_verifier_tornado._pending_events)
        mock_ioloop.remove_timeout.assert_called_once_with(handle)

    def test_cancel_pending_event_noop_when_none(self):
        """_cancel_pending_event is a no-op when no pending event exists."""
        agent = {"agent_id": "test-agent-1", "pending_event": None}

        # Should not raise
        cloud_verifier_tornado._cancel_pending_event(agent)

        self.assertIsNone(agent["pending_event"])

    def test_cancel_pending_event_handles_remove_timeout_error(self):
        """_cancel_pending_event logs but doesn't raise on remove_timeout failure."""
        agent = {"agent_id": "test-agent-1", "pending_event": None}
        handle = object()
        cloud_verifier_tornado._register_pending_event(agent, handle)

        with patch("tornado.ioloop.IOLoop") as mock_ioloop_cls:
            mock_ioloop = MagicMock()
            mock_ioloop_cls.current.return_value = mock_ioloop
            mock_ioloop.remove_timeout.side_effect = RuntimeError("IOLoop stopped")

            # Should not raise
            cloud_verifier_tornado._cancel_pending_event(agent)

        self.assertIsNone(agent["pending_event"])
        self.assertNotIn("test-agent-1", cloud_verifier_tornado._pending_events)

    def test_register_replaces_previous_handle(self):
        """_register_pending_event replaces a previously registered handle."""
        agent = {"agent_id": "test-agent-1", "pending_event": None}
        handle1 = object()
        handle2 = object()

        cloud_verifier_tornado._register_pending_event(agent, handle1)
        cloud_verifier_tornado._register_pending_event(agent, handle2)

        self.assertIs(agent["pending_event"], handle2)
        self.assertIs(cloud_verifier_tornado._pending_events["test-agent-1"], handle2)


class TestCompleteDeletionIfTerminated(unittest.TestCase):
    """Test _complete_deletion_if_terminated helper."""

    @patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_deletes_when_agent_is_terminated(self, mock_session_ctx, mock_delete):
        """Completes deletion when agent exists and is TERMINATED."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        mock_agent.operational_state = 8  # states.TERMINATED
        mock_agent.enrollment_generation = 7
        mock_session.query.return_value.filter_by.return_value.first.return_value = mock_agent
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123", 7)

        mock_delete.assert_called_once_with(mock_session, "agent-123", expected_generation=7)

    @patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_noop_when_agent_already_deleted(self, mock_session_ctx, mock_delete):
        """Logs and returns when agent no longer exists in DB."""
        mock_session = MagicMock()
        mock_session.query.return_value.filter_by.return_value.first.return_value = None
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123", None)

        mock_delete.assert_not_called()

    @patch("keylime.cloud_verifier_tornado.logger")
    @patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_noop_when_agent_tenant_failed(self, mock_session_ctx, mock_delete, mock_logger):
        """Does not delete when agent is in TENANT_FAILED state."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        mock_agent.operational_state = 10  # states.TENANT_FAILED
        mock_session.query.return_value.filter_by.return_value.first.return_value = mock_agent
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123", None)

        mock_delete.assert_not_called()
        mock_logger.info.assert_called_once()
        self.assertIn("tenant quote check failed", mock_logger.info.call_args[0][0])

    @patch("keylime.cloud_verifier_tornado.logger")
    @patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_warns_when_agent_in_unexpected_state(self, mock_session_ctx, mock_delete, mock_logger):
        """Logs warning and does not delete when agent exists in an unexpected state."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        mock_agent.operational_state = 3  # states.GET_QUOTE
        mock_session.query.return_value.filter_by.return_value.first.return_value = mock_agent
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123", None)

        mock_delete.assert_not_called()
        mock_logger.warning.assert_called_once()

    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_handles_sqlalchemy_error(self, mock_session_ctx):
        """Logs and does not raise on SQLAlchemyError."""
        mock_session_ctx.return_value.__enter__ = MagicMock(side_effect=SQLAlchemyError("connection lost"))
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123", None)


class TestCheckPushAgentTimeoutOnStartup(unittest.TestCase):
    """Tests for check_push_agent_timeout_on_startup()."""

    def _make_agent(
        self,
        agent_id="agent-1",
        operational_state=None,
        ip=None,
        port=None,
        accept_attestations=True,
        last_received_quote=None,
    ):
        agent = MagicMock()
        agent.agent_id = agent_id
        agent.operational_state = operational_state
        agent.ip = ip
        agent.port = port
        agent.accept_attestations = accept_attestations
        agent.last_received_quote = last_received_quote
        return agent

    def test_pull_agent_ignored(self):
        """PULL mode agents are not checked for timeout."""
        agent = self._make_agent(ip="10.0.0.1", port=9002, operational_state=7)
        result = cloud_verifier_tornado.check_push_agent_timeout_on_startup(agent, 1000, 10.0)
        self.assertFalse(result)

    def test_push_agent_timed_out(self):
        """PUSH agent with old last_received_quote is marked timed out."""
        agent = self._make_agent(last_received_quote=900, accept_attestations=True)
        result = cloud_verifier_tornado.check_push_agent_timeout_on_startup(agent, 1000, 10.0)
        self.assertTrue(result)
        self.assertFalse(agent.accept_attestations)

    def test_push_agent_still_healthy(self):
        """PUSH agent with recent last_received_quote is not marked timed out."""
        agent = self._make_agent(last_received_quote=995, accept_attestations=True)
        result = cloud_verifier_tornado.check_push_agent_timeout_on_startup(agent, 1000, 10.0)
        self.assertFalse(result)
        self.assertTrue(agent.accept_attestations)

    def test_push_agent_no_quote_yet(self):
        """PUSH agent with no last_received_quote is not marked timed out."""
        agent = self._make_agent(last_received_quote=None, accept_attestations=True)
        result = cloud_verifier_tornado.check_push_agent_timeout_on_startup(agent, 1000, 10.0)
        self.assertFalse(result)

    def test_push_agent_sentinel_zero_not_timed_out(self):
        """PUSH agent with sentinel last_received_quote=0 is not marked timed out."""
        agent = self._make_agent(last_received_quote=0, accept_attestations=True)
        result = cloud_verifier_tornado.check_push_agent_timeout_on_startup(agent, 1000, 10.0)
        self.assertFalse(result)
        self.assertTrue(agent.accept_attestations)

    def test_push_agent_already_timed_out(self):
        """PUSH agent already marked as timed out (accept_attestations=False) is not changed."""
        agent = self._make_agent(last_received_quote=900, accept_attestations=False)
        result = cloud_verifier_tornado.check_push_agent_timeout_on_startup(agent, 1000, 10.0)
        self.assertFalse(result)
        self.assertFalse(agent.accept_attestations)


class TestActivateAgentsSkipsPushMode(unittest.IsolatedAsyncioTestCase):
    """Tests for activate_agents() PUSH mode skip behavior."""

    @patch("keylime.cloud_verifier_tornado.get_AgentAttestStates")
    @patch("keylime.cloud_verifier_tornado._from_db_obj")
    @patch("keylime.cloud_verifier_tornado.agent_util.is_push_mode_agent")
    async def test_push_agents_skipped_pull_agents_activated(self, mock_is_push, mock_from_db, _mock_get_aas):
        """PUSH mode agents should be skipped during PULL activation."""
        push_agent = MagicMock()
        push_agent.agent_id = "push-agent"

        pull_agent = MagicMock()
        pull_agent.agent_id = "pull-agent"
        pull_agent.operational_state = None
        pull_agent.boottime = None

        mock_is_push.side_effect = lambda a: a.agent_id == "push-agent"
        mock_from_db.return_value = {"mtls_cert": None, "agent_id": "pull-agent"}

        await cloud_verifier_tornado.activate_agents([push_agent, pull_agent], "127.0.0.1", 8881)

        mock_from_db.assert_called_once_with(pull_agent)

    @patch("keylime.cloud_verifier_tornado.get_AgentAttestStates")
    @patch("keylime.cloud_verifier_tornado._from_db_obj")
    @patch("keylime.cloud_verifier_tornado.agent_util.is_push_mode_agent")
    async def test_all_push_agents_skipped(self, mock_is_push, mock_from_db, _mock_get_aas):
        """When all agents are PUSH mode, none should be activated."""
        agent1 = MagicMock()
        agent1.agent_id = "push-1"
        agent2 = MagicMock()
        agent2.agent_id = "push-2"

        mock_is_push.return_value = True

        await cloud_verifier_tornado.activate_agents([agent1, agent2], "127.0.0.1", 8881)

        mock_from_db.assert_not_called()


def _make_agents_handler(agent_id: str):
    """Build a bare AgentsHandler instance without Tornado infrastructure.

    Bypasses tornado.web.RequestHandler.__init__ and sets only the attributes
    the GET handler path under test actually touches.
    """
    handler = object.__new__(cloud_verifier_tornado.AgentsHandler)
    req = MagicMock()
    req.uri = f"/v2.1/agents/{agent_id}"
    handler._req_handler_override = req
    handler.request = req
    return handler


class TestGetHandlerRaceCondition(unittest.TestCase):
    """Verify that AgentsHandler.get() handles the concurrent-deletion race.

    The race: the attestation loop deletes a TERMINATED agent between the
    initial query (one_or_none) and the subsequent session.refresh(). SQLAlchemy
    raises InvalidRequestError("Could not refresh instance '...'") in that case.
    The handler must return 404 instead of propagating a 500.
    """

    AGENT_ID = "d432fbb3-d2f1-4a97-9ef7-75bd81c00000"

    def _run_get(self, session_mock):
        """Wire up validate_input and session_context, invoke handler.get()."""
        handler = _make_agents_handler(self.AGENT_ID)

        # Provide REST params the same way __validate_input would
        validate_return = ({"agents": self.AGENT_ID, "api_version": "2.1"}, self.AGENT_ID)

        @contextmanager
        def fake_session_ctx():
            yield session_mock

        with (
            patch.object(
                cloud_verifier_tornado.AgentsHandler,
                "_AgentsHandler__validate_input",
                return_value=validate_return,
            ),
            patch("keylime.cloud_verifier_tornado.session_context", fake_session_ctx),
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
        ):
            handler.get()
            return mock_echo

    def test_returns_404_when_refresh_raises_invalid_request_error(self):
        """GET returns 404 (not 500) when session.refresh raises InvalidRequestError."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        # Query finds the agent — it still existed at query time
        mock_session.query.return_value.options.return_value.options.return_value.filter_by.return_value.one_or_none.return_value = (
            mock_agent
        )
        # Refresh raises — agent was deleted between query and refresh
        mock_session.refresh.side_effect = InvalidRequestError("Could not refresh instance")

        mock_echo = self._run_get(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 404)
        self.assertIn("not found", args[2])
        # Verify attribute_names is passed to avoid expiring eagerly-loaded relationships
        mock_session.refresh.assert_called_once_with(mock_agent, attribute_names=["consecutive_attestation_failures"])

    def test_returns_200_when_no_race(self):
        """GET returns 200 normally when session.refresh succeeds."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        mock_session.query.return_value.options.return_value.options.return_value.filter_by.return_value.one_or_none.return_value = (
            mock_agent
        )
        mock_session.refresh.return_value = None  # success

        with patch("keylime.cloud_verifier_tornado.cloud_verifier_common.process_get_status", return_value={}):
            mock_echo = self._run_get(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 200)

    def test_returns_404_when_agent_not_found(self):
        """GET returns 404 when agent is not in DB at query time."""
        mock_session = MagicMock()
        mock_session.query.return_value.options.return_value.options.return_value.filter_by.return_value.one_or_none.return_value = (
            None
        )

        mock_echo = self._run_get(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 404)
        # refresh must NOT have been called — agent was already None
        mock_session.refresh.assert_not_called()

    def test_returns_404_when_agent_is_terminated(self):
        """GET returns 404 for a TERMINATED agent (tombstone pattern)."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        mock_agent.operational_state = states.TERMINATED
        mock_session.query.return_value.options.return_value.options.return_value.filter_by.return_value.one_or_none.return_value = (
            mock_agent
        )
        mock_session.refresh.return_value = None  # success

        mock_echo = self._run_get(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 404)
        self.assertIn("not found", args[2])


class TestBulkGetHandlerRaceCondition(unittest.TestCase):
    """Verify bulk GET skips deleted agents rather than crashing."""

    AGENT_IDS = ["agent-aaa", "agent-bbb", "agent-ccc"]

    def _run_bulk_get(self, session_mock):
        handler = _make_agents_handler("")

        # No agent_id → bulk listing path; "bulk" key triggers the for-loop
        validate_return = ({"agents": "", "api_version": "2.1", "bulk": ""}, "")

        @contextmanager
        def fake_session_ctx():
            yield session_mock

        with (
            patch.object(
                cloud_verifier_tornado.AgentsHandler,
                "_AgentsHandler__validate_input",
                return_value=validate_return,
            ),
            patch("keylime.cloud_verifier_tornado.session_context", fake_session_ctx),
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
            patch(
                "keylime.cloud_verifier_tornado.cloud_verifier_common.process_get_status",
                side_effect=lambda a: {"agent_id": a.agent_id},
            ),
        ):
            handler.get()
            return mock_echo

    def test_bulk_get_skips_deleted_agent_includes_rest(self):
        """Bulk GET omits the concurrently-deleted agent but includes the others."""
        agents = []
        for aid in self.AGENT_IDS:
            a = MagicMock()
            a.agent_id = aid
            agents.append(a)

        mock_session = MagicMock()
        mock_session.query.return_value.options.return_value.options.return_value.all.return_value = agents

        # Middle agent is deleted between query and refresh
        def refresh_side_effect(agent, attribute_names=None):  # pylint: disable=unused-argument
            if agent.agent_id == "agent-bbb":
                raise InvalidRequestError("Could not refresh instance")

        mock_session.refresh.side_effect = refresh_side_effect

        mock_echo = self._run_bulk_get(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 200)
        result = args[3]
        self.assertIn("agent-aaa", result)
        self.assertNotIn("agent-bbb", result)  # deleted agent is skipped
        self.assertIn("agent-ccc", result)

    def test_bulk_get_skips_terminated_agent(self):
        """Bulk GET omits TERMINATED agents (tombstone pattern)."""
        agents = []
        for aid in self.AGENT_IDS:
            a = MagicMock()
            a.agent_id = aid
            a.operational_state = states.GET_QUOTE  # normal state
            agents.append(a)
        # Mark middle agent as TERMINATED
        agents[1].operational_state = states.TERMINATED

        mock_session = MagicMock()
        mock_session.query.return_value.options.return_value.options.return_value.all.return_value = agents
        mock_session.refresh.return_value = None

        mock_echo = self._run_bulk_get(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 200)
        result = args[3]
        self.assertIn("agent-aaa", result)
        self.assertNotIn("agent-bbb", result)  # TERMINATED agent is skipped
        self.assertIn("agent-ccc", result)


class TestPostHandlerTombstoneCleanup(unittest.TestCase):
    """Verify POST cleans up TERMINATED agents instead of returning 409.

    When an agent DELETE returns 202 (async), the row stays in DB with
    operational_state=TERMINATED until the attestation loop garbage-collects it.
    A subsequent POST to re-enroll the same agent_id must not return 409 —
    it should delete the TERMINATED row and proceed with enrollment.
    """

    AGENT_ID = "d432fbb3-d2f1-4a97-9ef7-75bd81c00000"
    FULL_JSON_BODY = {
        "cloudagent_ip": "127.0.0.1",
        "cloudagent_port": "9002",
        "supported_version": "2.1",
        "mtls_cert": "disabled",
        "runtime_policy_name": "",
        "runtime_policy": "",
        "runtime_policy_key": "",
        "mb_policy": "",
        "mb_policy_name": "",
        "v": "test-v",
        "tpm_policy": "{}",
        "metadata": "{}",
        "ima_sign_verification_keys": "",
        "revocation_key": "",
        "accept_tpm_hash_algs": ["sha256"],
        "accept_tpm_encryption_algs": ["rsa"],
        "accept_tpm_signing_algs": ["rsassa"],
        "ak_tpm": "test-ak",
    }

    def _make_session_mock(self, existing_agent=None):
        """Build a session mock that routes query() calls correctly.

        session.query(VerifierAllowlist) is used for IMA policy lookups.
        session.query(VerifierMbpolicy) is used for MB policy lookups.
        session.query(VerfierMain) is used for the agent duplicate check.
        """
        mock_session = MagicMock()

        allowlist_chain = MagicMock()
        allowlist_chain.filter_by.return_value.one_or_none.return_value = None

        mbpolicy_chain = MagicMock()
        mbpolicy_chain.filter_by.return_value.one_or_none.return_value = None

        agent_chain = MagicMock()
        # The POST duplicate check reads without a lock, but keep the chain
        # lock-agnostic so it also matches queries that do take one.
        agent_chain.filter_by.return_value.one_or_none.return_value = existing_agent
        agent_chain.filter_by.return_value.with_for_update.return_value.one_or_none.return_value = existing_agent

        def route_query(model):
            model_name = getattr(model, "__name__", str(model))
            if "Allowlist" in model_name or "VerifierAllowlist" in str(model):
                return allowlist_chain
            if "Mbpolicy" in model_name or "VerifierMbpolicy" in str(model):
                return mbpolicy_chain
            return agent_chain

        mock_session.query.side_effect = route_query
        return mock_session

    def _run_post(self, session_mock):
        """Wire up validate_input and session_context, invoke handler.post()."""
        handler = _make_agents_handler(self.AGENT_ID)

        validate_return = ({"agents": self.AGENT_ID, "api_version": "2.1"}, self.AGENT_ID)
        handler.request.body = cloud_verifier_tornado.json.dumps(self.FULL_JSON_BODY).encode()

        @contextmanager
        def fake_session_ctx():
            yield session_mock

        with (
            patch.object(
                cloud_verifier_tornado.AgentsHandler,
                "_AgentsHandler__validate_input",
                return_value=validate_return,
            ),
            patch("keylime.cloud_verifier_tornado.session_context", fake_session_ctx),
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
            patch("keylime.cloud_verifier_tornado.config.get", return_value="pull"),
            patch("keylime.cloud_verifier_tornado.config.getboolean", return_value=False),
            patch("keylime.cloud_verifier_tornado.ima.EMPTY_RUNTIME_POLICY", {}),
            patch("keylime.cloud_verifier_tornado.signing.get_runtime_policy_keys", return_value=None),
            patch("keylime.cloud_verifier_tornado.ima.verify_runtime_policy"),
            patch(
                "keylime.cloud_verifier_tornado.ima.runtime_policy_db_contents",
                return_value={
                    "name": self.AGENT_ID,
                    "checksum": "abc123",
                    "ima_policy": "{}",
                    "tpm_policy": "{}",
                },
            ),
            patch(
                "keylime.cloud_verifier_tornado.mba.mb_policy_db_contents",
                return_value={"name": self.AGENT_ID, "mb_policy": ""},
            ),
            patch("keylime.cloud_verifier_tornado.keylime_api_version.is_supported_version", return_value=True),
            patch("asyncio.ensure_future"),
            patch("keylime.cloud_verifier_tornado.VerifierAllowlist", MagicMock()),
            patch("keylime.cloud_verifier_tornado.VerifierMbpolicy", MagicMock()),
            patch("keylime.cloud_verifier_tornado.VerfierMain", MagicMock()),
            patch("keylime.cloud_verifier_tornado.cloud_verifier_common.DEFAULT_VERIFIER_ID", "test-verifier-id"),
        ):
            handler.post()
            return mock_echo

    def test_post_returns_409_for_active_agent(self):
        """POST returns 409 when agent exists and is NOT terminated."""
        mock_agent = MagicMock()
        mock_agent.operational_state = states.GET_QUOTE
        mock_session = self._make_session_mock(existing_agent=mock_agent)

        mock_echo = self._run_post(mock_session)

        mock_echo.assert_called_once()
        args = mock_echo.call_args[0]
        self.assertEqual(args[1], 409)


class TestVerifierDbDeleteAgentPreservesSharedPolicies(unittest.TestCase):
    """Verify verifier_db_delete_agent preserves policies referenced by other agents."""

    AGENT_ID = "agent-aaa"

    def _make_session(self, allowlist_id=None, mbpolicy_id=None, other_agent_refs_ima=False, other_agent_refs_mb=False):
        """Build a mock session that routes query() calls by model."""
        session = MagicMock()

        # Track delete calls per model
        delete_tracker = {}

        def route_query(model):
            if "Allowlist" in str(model):
                chain = MagicMock()
                filter_chain = MagicMock()
                chain.filter_by.return_value = filter_chain
                if allowlist_id is not None:
                    row_mock = MagicMock()
                    row_mock.id = allowlist_id
                    filter_chain.first.return_value = row_mock
                else:
                    filter_chain.first.return_value = None
                filter_chain.delete.return_value = 0
                delete_tracker["allowlist"] = filter_chain.delete
                return chain
            if "Mbpolicy" in str(model):
                chain = MagicMock()
                filter_chain = MagicMock()
                chain.filter_by.return_value = filter_chain
                if mbpolicy_id is not None:
                    row_mock = MagicMock()
                    row_mock.id = mbpolicy_id
                    filter_chain.first.return_value = row_mock
                else:
                    filter_chain.first.return_value = None
                filter_chain.delete.return_value = 0
                delete_tracker["mbpolicy"] = filter_chain.delete
                return chain
            if "agent_id" in str(model):
                chain = MagicMock()
                filter_chain = MagicMock()
                chain.filter_by.return_value = filter_chain
                if other_agent_refs_ima or other_agent_refs_mb:
                    filter_chain.first.return_value = MagicMock()
                else:
                    filter_chain.first.return_value = None
                return chain
            chain = MagicMock()
            chain.filter_by.return_value.delete.return_value = 0
            return chain

        session.query.side_effect = route_query
        return session, delete_tracker

    @patch("keylime.cloud_verifier_tornado.Attestation")
    @patch("keylime.cloud_verifier_tornado.EvidenceItem")
    @patch("keylime.cloud_verifier_tornado.get_AgentAttestStates")
    @patch("keylime.cloud_verifier_tornado.push_agent_monitor")
    def test_deletes_policy_when_no_other_agent_references_it(self, _mock_push, _mock_aas, _mock_ev, _mock_att):
        """Auto-named policy is deleted when no other agent references it."""
        session, tracker = self._make_session(allowlist_id=42, other_agent_refs_ima=False)

        cloud_verifier_tornado.verifier_db_delete_agent(session, self.AGENT_ID)

        self.assertIn("allowlist", tracker)
        tracker["allowlist"].assert_called_once()

    @patch("keylime.cloud_verifier_tornado.Attestation")
    @patch("keylime.cloud_verifier_tornado.EvidenceItem")
    @patch("keylime.cloud_verifier_tornado.get_AgentAttestStates")
    @patch("keylime.cloud_verifier_tornado.push_agent_monitor")
    def test_preserves_policy_when_another_agent_references_it(self, _mock_push, _mock_aas, _mock_ev, _mock_att):
        """Auto-named policy is NOT deleted when another agent references it."""
        session, tracker = self._make_session(allowlist_id=42, other_agent_refs_ima=True)

        cloud_verifier_tornado.verifier_db_delete_agent(session, self.AGENT_ID)

        tracker["allowlist"].assert_not_called()

    @patch("keylime.cloud_verifier_tornado.Attestation")
    @patch("keylime.cloud_verifier_tornado.EvidenceItem")
    @patch("keylime.cloud_verifier_tornado.get_AgentAttestStates")
    @patch("keylime.cloud_verifier_tornado.push_agent_monitor")
    def test_skips_policy_when_no_auto_named_policy_exists(self, _mock_push, _mock_aas, _mock_ev, _mock_att):
        """No error when the agent has no auto-named policy."""
        session, tracker = self._make_session(allowlist_id=None, mbpolicy_id=None)

        cloud_verifier_tornado.verifier_db_delete_agent(session, self.AGENT_ID)

        tracker["allowlist"].assert_not_called()
        tracker["mbpolicy"].assert_not_called()
        session.commit.assert_called_once()

    @patch("keylime.cloud_verifier_tornado.Attestation")
    @patch("keylime.cloud_verifier_tornado.EvidenceItem")
    @patch("keylime.cloud_verifier_tornado.get_AgentAttestStates")
    @patch("keylime.cloud_verifier_tornado.push_agent_monitor")
    def test_skips_cleanup_when_generation_mismatches(self, _mock_push, _mock_aas, _mock_ev, _mock_att):
        """verifier_db_delete_agent returns early when expected_generation doesn't match."""
        session = MagicMock()

        # Mock the .first() query for enrollment_generation — returns (10,) (mismatches expected 5)
        gen_chain = MagicMock()
        gen_chain.filter_by.return_value.with_for_update.return_value.first.return_value = (10,)

        def route_query(model):
            # VerfierMain.enrollment_generation is a column attribute
            if "enrollment_generation" in str(model) or "VerfierMain" in str(model):
                return gen_chain
            chain = MagicMock()
            chain.filter_by.return_value.first.return_value = None
            return chain

        session.query.side_effect = route_query

        # Call with expected_generation=5 (which doesn't match current gen=10)
        cloud_verifier_tornado.verifier_db_delete_agent(session, self.AGENT_ID, expected_generation=5)

        # Verify generation was checked
        gen_chain.filter_by.assert_called_once_with(agent_id=self.AGENT_ID)
        gen_chain.filter_by.return_value.with_for_update.return_value.first.assert_called_once()

        # Verify early return — no evidence/attestation deletion, no commit
        _mock_ev.delete_all.assert_not_called()
        _mock_att.delete_all.assert_not_called()
        session.commit.assert_not_called()
        # The replacement enrollment's push-mode timeout must not be cancelled
        _mock_push.cancel_agent_timeout.assert_not_called()


class TestProcessAgentGenerationGuard(unittest.TestCase):
    """Verify process_agent stops polling when generation filter matches 0 rows."""

    @patch("keylime.cloud_verifier_tornado._complete_deletion_if_terminated")
    @patch("keylime.cloud_verifier_tornado._cancel_pending_event")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_stops_polling_when_update_matches_zero_rows_due_to_stale_generation(
        self, mock_session_ctx, _mock_cancel, mock_complete_deletion
    ):
        """process_agent stops polling when UPDATE with generation filter matches 0 rows."""
        # Create agent dict with enrollment_generation
        agent = {
            "agent_id": "test-agent-123",
            "operational_state": states.GET_QUOTE,
            "enrollment_generation": 1,
        }

        # Create mock stored_agent
        mock_stored_agent = MagicMock()
        mock_stored_agent.operational_state = states.GET_QUOTE
        mock_stored_agent.enrollment_generation = 1
        mock_stored_agent.mb_policy = None

        # Mock session for initial read
        mock_read_session = MagicMock()
        mock_query_chain = MagicMock()
        mock_query_chain.options.return_value = mock_query_chain
        mock_query_chain.filter_by.return_value = mock_query_chain
        mock_query_chain.first.return_value = mock_stored_agent
        mock_read_session.query.return_value = mock_query_chain

        # Mock session for UPDATE (returns 0 rows)
        mock_update_session = MagicMock()
        mock_update_chain = MagicMock()
        mock_update_chain.filter_by.return_value = mock_update_chain
        mock_update_chain.filter.return_value = mock_update_chain
        mock_update_chain.update.return_value = 0  # No rows updated (stale generation)
        mock_update_session.query.return_value = mock_update_chain

        # session_context yields read session first, then update session
        sessions = [mock_read_session, mock_update_session]
        session_idx = [0]

        @contextmanager
        def fake_session_ctx():
            yield sessions[session_idx[0]]
            session_idx[0] += 1

        mock_session_ctx.side_effect = fake_session_ctx

        asyncio.run(cloud_verifier_tornado.process_agent(agent, states.GET_QUOTE))

        # Verify _complete_deletion_if_terminated was called (stops polling)
        mock_complete_deletion.assert_called_once_with("test-agent-123", 1)

    @patch("keylime.cloud_verifier_tornado._complete_deletion_if_terminated")
    @patch("keylime.cloud_verifier_tornado._cancel_pending_event")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_stops_stale_coroutine_when_db_has_newer_generation(
        self, mock_session_ctx, mock_cancel, _mock_complete_deletion
    ):
        """process_agent stops a stale coroutine whose generation is behind the DB row."""
        # Stale agent dict has generation 0
        agent = {
            "agent_id": "test-agent-456",
            "operational_state": states.GET_QUOTE,
            "enrollment_generation": 0,
        }

        # DB row has generation 1 (replacement enrollment)
        mock_stored_agent = MagicMock()
        mock_stored_agent.operational_state = states.GET_QUOTE
        mock_stored_agent.enrollment_generation = 1
        mock_stored_agent.mb_policy = None

        mock_read_session = MagicMock()
        mock_query_chain = MagicMock()
        mock_query_chain.options.return_value = mock_query_chain
        mock_query_chain.filter_by.return_value = mock_query_chain
        mock_query_chain.first.return_value = mock_stored_agent
        mock_read_session.query.return_value = mock_query_chain

        @contextmanager
        def fake_session_ctx():
            yield mock_read_session

        mock_session_ctx.side_effect = fake_session_ctx

        asyncio.run(cloud_verifier_tornado.process_agent(agent, states.GET_QUOTE))

        # Stale coroutine should stop — cancel pending event, no UPDATE attempted
        mock_cancel.assert_called_once_with(agent)
        # No update session was needed — the coroutine returned early
        _mock_complete_deletion.assert_not_called()


def _runtime_policy(exclude: str) -> str:
    """Return a valid serialized runtime policy whose content depends on ``exclude``."""
    policy = copy.deepcopy(ima.EMPTY_RUNTIME_POLICY)
    policy["excludes"] = [exclude]
    return json.dumps(policy)


class _DbBackedTestCase(unittest.TestCase):
    """Base class running the verifier code against a real in-memory SQLite database."""

    AGENT_A = "aaaaaaaa-0000-0000-0000-00000000000a"
    AGENT_B = "bbbbbbbb-0000-0000-0000-00000000000b"
    VERIFIER_ID = "pull"  # config.get is patched to return "pull" for every key

    def setUp(self):
        self.engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
        VerfierMain.metadata.create_all(self.engine)
        self.session_manager = SessionManager()
        AgentAttestStates.get_instance().map.clear()
        cloud_verifier_tornado._pending_events.clear()

        patches = [
            patch(
                "keylime.cloud_verifier_tornado.session_context",
                lambda: self.session_manager.session_context(self.engine),
            ),
            patch("keylime.cloud_verifier_tornado.EvidenceItem.delete_all"),
            patch("keylime.cloud_verifier_tornado.Attestation.delete_all"),
            patch("keylime.cloud_verifier_tornado.config.get", return_value="pull"),
            patch("keylime.cloud_verifier_tornado.config.getboolean", return_value=False),
            patch("keylime.cloud_verifier_tornado.signing.get_runtime_policy_keys", return_value=None),
            patch("keylime.cloud_verifier_tornado.ima.verify_runtime_policy"),
            patch("keylime.cloud_verifier_tornado.keylime_api_version.is_supported_version", return_value=True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.ensure_future = patch("asyncio.ensure_future", side_effect=lambda c: c.close()).start()
        self.cancel_timeout = patch("keylime.cloud_verifier_tornado.push_agent_monitor.cancel_agent_timeout").start()
        self.addCleanup(patch.stopall)

    def tearDown(self):
        AgentAttestStates.get_instance().map.clear()
        cloud_verifier_tornado._pending_events.clear()
        self.engine.dispose()

    def session(self) -> Session:
        """Return a fresh, independent session on the test database."""
        return Session(bind=self.engine, expire_on_commit=False)

    def add_policy(self, name, policy_json=None, mb_policy=None):
        """Insert an IMA policy (when ``policy_json`` is given) or an MB policy row; return its id."""
        with self.session() as s:
            if policy_json is not None:
                row = VerifierAllowlist(**ima.runtime_policy_db_contents(name, policy_json))
            else:
                row = VerifierMbpolicy(name=name, mb_policy=mb_policy)
            s.add(row)
            s.commit()
            return row.id

    def add_agent(self, agent_id, state=states.GET_QUOTE, generation=11, ima_policy_id=None, mb_policy_id=None):
        """Insert an agent row directly."""
        with self.session() as s:
            s.add(
                VerfierMain(
                    agent_id=agent_id,
                    operational_state=state,
                    enrollment_generation=generation,
                    ima_policy_id=ima_policy_id,
                    mb_policy_id=mb_policy_id,
                    verifier_id=self.VERIFIER_ID,
                    ip="10.0.0.1",
                    port=9002,
                    ak_tpm="ak-replacement",
                    attestation_count=3,
                    boottime=100,
                    next_ima_ml_entry=5,
                    tpm_policy='{"mask": "0x0"}',
                    supported_version="2.1",
                )
            )
            s.commit()

    def get_agent(self, agent_id) -> Any:
        with self.session() as s:
            return s.query(VerfierMain).filter_by(agent_id=agent_id).one_or_none()

    def get_allowlist(self, name) -> Any:
        with self.session() as s:
            return s.query(VerifierAllowlist).filter_by(name=name).one_or_none()

    def get_mbpolicy(self, name) -> Any:
        with self.session() as s:
            return s.query(VerifierMbpolicy).filter_by(name=name).one_or_none()

    def post(self, agent_id, runtime_policy="", mb_policy="", runtime_policy_name="", mb_policy_name=""):
        """Invoke AgentsHandler.post() for ``agent_id``; return the HTTP status code."""
        body = {
            "cloudagent_ip": "127.0.0.1",
            "cloudagent_port": "9002",
            "supported_version": "2.1",
            "mtls_cert": "disabled",
            "runtime_policy_name": runtime_policy_name,
            "runtime_policy": base64.b64encode(runtime_policy.encode()).decode(),
            "runtime_policy_key": "",
            "mb_policy": mb_policy,
            "mb_policy_name": mb_policy_name,
            "v": "test-v",
            "tpm_policy": "{}",
            "metadata": "{}",
            "ima_sign_verification_keys": "",
            "revocation_key": "",
            "accept_tpm_hash_algs": ["sha256"],
            "accept_tpm_encryption_algs": ["rsa"],
            "accept_tpm_signing_algs": ["rsassa"],
            "ak_tpm": "test-ak",
        }
        handler = _make_agents_handler(agent_id)
        handler.request.body = json.dumps(body).encode()
        with (
            patch.object(
                cloud_verifier_tornado.AgentsHandler,
                "_AgentsHandler__validate_input",
                return_value=({"agents": agent_id, "api_version": "2.1"}, agent_id),
            ),
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
        ):
            handler.post()
        mock_echo.assert_called_once()
        return mock_echo.call_args[0][1]


class TestPostSharedAutoNamedPolicies(_DbBackedTestCase):
    """POST onto an auto-named (agent UUID) policy that already exists."""

    def test_shared_ima_policy_with_different_content_returns_409(self):
        """T1: other agent keeps its IMA policy; no agent row is created."""
        p1 = _runtime_policy("/p1")
        policy_id = self.add_policy(self.AGENT_A, p1)
        self.add_agent(self.AGENT_B, ima_policy_id=policy_id)
        checksum_before = self.get_allowlist(self.AGENT_A).checksum

        status = self.post(self.AGENT_A, runtime_policy=_runtime_policy("/p2"))

        self.assertEqual(status, 409)
        self.assertEqual(self.get_allowlist(self.AGENT_A).checksum, checksum_before)
        self.assertEqual(self.get_allowlist(self.AGENT_A).ima_policy, p1)
        self.assertEqual(self.get_agent(self.AGENT_B).ima_policy_id, policy_id)
        self.assertIsNone(self.get_agent(self.AGENT_A))

    def test_shared_ima_policy_with_same_content_is_reused(self):
        """T2: identical content is silently reused by both agents."""
        p1 = _runtime_policy("/p1")
        policy_id = self.add_policy(self.AGENT_A, p1)
        self.add_agent(self.AGENT_B, ima_policy_id=policy_id)

        status = self.post(self.AGENT_A, runtime_policy=p1)

        self.assertEqual(status, 200)
        self.assertEqual(self.get_agent(self.AGENT_A).ima_policy_id, policy_id)
        self.assertEqual(self.get_agent(self.AGENT_B).ima_policy_id, policy_id)
        self.assertEqual(self.get_allowlist(self.AGENT_A).ima_policy, p1)

    def test_orphan_ima_policy_with_different_content_is_updated(self):
        """T3: unused auto-named IMA policy is updated in place and linked."""
        policy_id = self.add_policy(self.AGENT_A, _runtime_policy("/p1"))
        p2 = _runtime_policy("/p2")

        status = self.post(self.AGENT_A, runtime_policy=p2)

        self.assertEqual(status, 200)
        stored = self.get_allowlist(self.AGENT_A)
        self.assertEqual(stored.id, policy_id)
        self.assertEqual(stored.ima_policy, p2)
        self.assertEqual(stored.checksum, ima.runtime_policy_db_contents(self.AGENT_A, p2)["checksum"])
        self.assertEqual(self.get_agent(self.AGENT_A).ima_policy_id, policy_id)

    def test_shared_mb_policy_with_different_content_returns_409(self):
        """T4: other agent keeps its MB policy; no agent row is created."""
        mb_id = self.add_policy(self.AGENT_A, mb_policy='{"old": true}')
        self.add_agent(self.AGENT_B, mb_policy_id=mb_id)

        status = self.post(self.AGENT_A, mb_policy='{"new": true}')

        self.assertEqual(status, 409)
        self.assertEqual(self.get_mbpolicy(self.AGENT_A).mb_policy, '{"old": true}')
        self.assertEqual(self.get_agent(self.AGENT_B).mb_policy_id, mb_id)
        self.assertIsNone(self.get_agent(self.AGENT_A))

    def test_empty_mb_policy_onto_shared_mb_policy_returns_409(self):
        """An empty submitted mb_policy counts as different content."""
        mb_id = self.add_policy(self.AGENT_A, mb_policy='{"old": true}')
        self.add_agent(self.AGENT_B, mb_policy_id=mb_id)

        status = self.post(self.AGENT_A, mb_policy="")

        self.assertEqual(status, 409)
        self.assertEqual(self.get_mbpolicy(self.AGENT_A).mb_policy, '{"old": true}')

    def test_orphan_mb_policy_update_rolls_back_when_agent_insert_fails(self):
        """T5: the deferred MB update commits only together with the agent row."""
        self.add_policy(self.AGENT_A, mb_policy='{"old": true}')
        real_add = Session.add

        def failing_add(session_self, instance, *args, **kwargs):
            if isinstance(instance, VerfierMain):
                raise SQLAlchemyError("insert failed")
            return real_add(session_self, instance, *args, **kwargs)

        with patch.object(Session, "add", failing_add):
            status = self.post(self.AGENT_A, mb_policy='{"new": true}')

        self.assertEqual(status, 400)
        self.assertEqual(self.get_mbpolicy(self.AGENT_A).mb_policy, '{"old": true}')
        self.assertIsNone(self.get_agent(self.AGENT_A))

    def test_orphan_mb_policy_with_different_content_is_updated(self):
        """Unused auto-named MB policy is updated together with the agent insert."""
        mb_id = self.add_policy(self.AGENT_A, mb_policy='{"old": true}')

        status = self.post(self.AGENT_A, mb_policy='{"new": true}')

        self.assertEqual(status, 200)
        self.assertEqual(self.get_mbpolicy(self.AGENT_A).mb_policy, '{"new": true}')
        self.assertEqual(self.get_agent(self.AGENT_A).mb_policy_id, mb_id)


class TestReenrollmentGenerationGuards(_DbBackedTestCase):
    """Re-enrollment of TERMINATED agents and stale callbacks of the old enrollment."""

    OLD_GEN = 11

    def _reenroll(self):
        """Tombstone AGENT_A (generation OLD_GEN) and re-enroll it; return the new generation."""
        self.add_agent(self.AGENT_A, state=states.TERMINATED, generation=self.OLD_GEN)
        self.assertEqual(self.post(self.AGENT_A, runtime_policy=_runtime_policy("/new")), 200)
        return self.get_agent(self.AGENT_A).enrollment_generation

    def test_reenroll_terminated_agent_persists_new_enrollment(self):
        """T6: one row with a fresh generation and correct policy links."""
        new_gen = self._reenroll()

        with self.session() as s:
            rows = s.query(VerfierMain).filter_by(agent_id=self.AGENT_A).all()
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row.operational_state, states.START)
            self.assertEqual(row.ima_policy.name, self.AGENT_A)
            self.assertEqual(row.ima_policy.ima_policy, _runtime_policy("/new"))
            self.assertEqual(row.mb_policy.name, self.AGENT_A)
        self.assertNotIn(new_gen, (self.OLD_GEN, 0))

    def test_stale_delete_does_not_remove_replacement(self):
        """T7: split read/delete with the old generation leaves the replacement intact."""
        new_gen = self._reenroll()
        AgentAttestStates.get_instance().get_by_agent_id(self.AGENT_A).set_next_ima_ml_entry(5)
        self.cancel_timeout.reset_mock()

        with self.session_manager.session_context(self.engine) as s:
            cloud_verifier_tornado.verifier_db_delete_agent(s, self.AGENT_A, expected_generation=self.OLD_GEN)

        row = self.get_agent(self.AGENT_A)
        self.assertIsNotNone(row)
        self.assertEqual(row.enrollment_generation, new_gen)
        self.assertIsNotNone(self.get_allowlist(self.AGENT_A))
        self.assertIn(self.AGENT_A, AgentAttestStates.get_instance().map)
        self.cancel_timeout.assert_not_called()

        # A TERMINATED replacement is not deleted by a stale completion either
        with self.session() as s:
            s.query(VerfierMain).filter_by(agent_id=self.AGENT_A).update({"operational_state": states.TERMINATED})
            s.commit()
        cloud_verifier_tornado._complete_deletion_if_terminated(self.AGENT_A, self.OLD_GEN)
        self.assertIsNotNone(self.get_agent(self.AGENT_A))

    def test_stale_timeout_callback_leaves_replacement_untouched(self):
        """T8: process_agent with the old enrollment's dict neither writes nor schedules."""
        self.add_agent(self.AGENT_A, generation=22)
        old_agent = {
            "agent_id": self.AGENT_A,
            "operational_state": states.GET_QUOTE,
            "enrollment_generation": self.OLD_GEN,
            "ip": "192.168.0.99",
            "port": 1234,
            "ak_tpm": "ak-old",
            "attestation_count": 999,
            "pending_event": None,
        }

        with patch("keylime.cloud_verifier_tornado.tornado.ioloop.IOLoop.current") as mock_loop:
            asyncio.run(cloud_verifier_tornado.process_agent(old_agent, states.GET_QUOTE_RETRY))

        mock_loop.return_value.call_later.assert_not_called()
        row = self.get_agent(self.AGENT_A)
        self.assertEqual(row.enrollment_generation, 22)
        self.assertEqual((row.ip, row.port, row.ak_tpm, row.attestation_count), ("10.0.0.1", 9002, "ak-replacement", 3))
        self.assertEqual(row.operational_state, states.GET_QUOTE)

    def test_stale_successful_quote_is_discarded(self):
        """T9: an old successful quote does not touch shared state or the replacement."""
        self.add_agent(self.AGENT_A, generation=22)
        state = AgentAttestStates.get_instance().get_by_agent_id(self.AGENT_A)
        state.set_next_ima_ml_entry(5)
        old_agent = {
            "agent_id": self.AGENT_A,
            "enrollment_generation": self.OLD_GEN,
            "ip": "192.168.0.99",
            "port": 1234,
            "supported_version": "2.1",
            "ssl_context": None,
            "tpm_policy": '{"mask": "0x0"}',
        }
        response = MagicMock(status_code=200, body=json.dumps({"results": {}}))

        async def fake_request(*_args, **_kwargs):
            return response

        with (
            patch("keylime.cloud_verifier_tornado.tornado_requests.request", side_effect=fake_request),
            patch("keylime.cloud_verifier_tornado.cloud_verifier_common.process_quote_response") as mock_pqr,
            patch("keylime.cloud_verifier_tornado.rmc") as mock_rmc,
        ):
            asyncio.run(cloud_verifier_tornado.invoke_get_quote(old_agent, None, "{}", False))

        mock_pqr.assert_not_called()
        mock_rmc.record_create.assert_not_called()
        self.ensure_future.assert_not_called()
        self.assertIs(AgentAttestStates.get_instance().get_by_agent_id(self.AGENT_A), state)
        self.assertEqual(state.get_next_ima_ml_entry(), 5)
        row = self.get_agent(self.AGENT_A)
        self.assertEqual((row.next_ima_ml_entry, row.boottime), (5, 100))

    def test_store_attestation_state_respects_generation(self):
        """T10: matching generation writes the IMA state; a mismatch writes nothing."""
        self.add_agent(self.AGENT_A, generation=22)
        state = AgentAttestState(self.AGENT_A)
        state.set_next_ima_ml_entry(42)
        state.set_boottime(777)
        state.get_pcr_state(10)  # mark PCR 10 as used (SHA1)
        state.set_ima_pcrs({10: b"\x01" * 20})

        cloud_verifier_tornado.store_attestation_state(state, expected_generation=self.OLD_GEN)
        row = self.get_agent(self.AGENT_A)
        self.assertEqual((row.next_ima_ml_entry, row.boottime, row.pcr10), (5, 100, None))

        cloud_verifier_tornado.store_attestation_state(state, expected_generation=22)
        row = self.get_agent(self.AGENT_A)
        self.assertEqual((row.next_ima_ml_entry, row.boottime, row.pcr10), (42, 777, b"\x01" * 20))
        self.assertEqual(row.ima_pcrs, [10])

    def test_policy_delete_keeps_concurrent_replacement(self):
        """T12: a replacement enrolled during policy DELETE survives and blocks the delete."""
        policy_id = self.add_policy("shared-pol", _runtime_policy("/p"))
        self.add_agent(self.AGENT_A, state=states.TERMINATED, generation=self.OLD_GEN, ima_policy_id=policy_id)
        real_delete = cloud_verifier_tornado.verifier_db_delete_agent

        def swap_then_delete(session, agent_id, expected_generation=None):
            session.query(VerfierMain).filter_by(agent_id=agent_id).update(
                {"enrollment_generation": 22, "operational_state": states.GET_QUOTE}
            )
            real_delete(session, agent_id, expected_generation=expected_generation)

        handler = object.__new__(cloud_verifier_tornado.AllowlistHandler)
        handler._req_handler_override = MagicMock()
        with (
            patch.object(
                cloud_verifier_tornado.AllowlistHandler,
                "_AllowlistHandler__validate_input",
                return_value=(True, "shared-pol"),
            ),
            patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent", side_effect=swap_then_delete),
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
        ):
            handler.delete()

        mock_echo.assert_called_once()
        self.assertEqual(mock_echo.call_args[0][1], 409)
        handler._req_handler_override.set_status.assert_not_called()
        row = self.get_agent(self.AGENT_A)
        self.assertEqual((row.enrollment_generation, row.ima_policy_id), (22, policy_id))
        self.assertIsNotNone(self.get_allowlist("shared-pol"))


class TestNewEnrollmentGeneration(unittest.TestCase):
    """T11: _new_enrollment_generation never returns 0 or the previous generation."""

    def test_redraws_zero_and_previous(self):
        with patch("keylime.cloud_verifier_tornado.secrets.randbits", side_effect=[0, 7, 0, 9]) as mock_bits:
            self.assertEqual(cloud_verifier_tornado._new_enrollment_generation(7), 9)
        self.assertEqual(mock_bits.call_count, 4)
        mock_bits.assert_called_with(63)


class TestPutTerminatedAgent(_DbBackedTestCase):
    """T13: PUT stop/reactivate on a TERMINATED agent returns 404 and changes nothing."""

    def _put(self, action):
        handler = _make_agents_handler(self.AGENT_A)
        with (
            patch.object(
                cloud_verifier_tornado.AgentsHandler,
                "_AgentsHandler__validate_input",
                return_value=({"agents": self.AGENT_A, action: None}, self.AGENT_A),
            ),
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
            patch("keylime.cloud_verifier_tornado.process_agent") as mock_process,
        ):
            handler.put()
        mock_echo.assert_called_once()
        mock_process.assert_not_called()
        return mock_echo.call_args[0][1]

    def test_stop_and_reactivate_return_404(self):
        self.add_agent(self.AGENT_A, state=states.TERMINATED)
        for action in ("stop", "reactivate"):
            with self.subTest(action=action):
                self.assertEqual(self._put(action), 404)
                self.assertEqual(self.get_agent(self.AGENT_A).operational_state, states.TERMINATED)
        self.ensure_future.assert_not_called()


if __name__ == "__main__":
    unittest.main()
