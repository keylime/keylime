"""Unit tests for cloud_verifier_tornado deletion and pending-event management.

Tests cover:
1. _register_pending_event / _cancel_pending_event helpers
2. store_attestation_state graceful handling when agent is deleted
3. AgentsHandler.get() race condition: session.refresh() raises InvalidRequestError
   when the attestation loop deletes the agent between query and refresh
"""

# pylint: disable=protected-access

import asyncio
import base64
import json
import unittest
from contextlib import contextmanager
from unittest.mock import AsyncMock, MagicMock, patch

from sqlalchemy.exc import InvalidRequestError, SQLAlchemyError

from keylime import cloud_verifier_tornado
from keylime.cloud_verifier_tornado import VerifyEvidenceHandler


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


class TestStoreAttestationState(unittest.TestCase):
    """Test store_attestation_state graceful handling of deleted agents."""

    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_skips_when_agent_not_in_db(self, mock_session_ctx):
        """store_attestation_state returns gracefully when agent is deleted from DB."""
        mock_session = MagicMock()
        mock_session.get.return_value = None
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        mock_attest_state = MagicMock()
        mock_attest_state.get_ima_pcrs.return_value = {"10": "some_value"}
        mock_attest_state.agent_id = "deleted-agent"
        mock_attest_state.get_agent_id.return_value = "deleted-agent"

        # Should not raise (previously would AssertionError)
        cloud_verifier_tornado.store_attestation_state(mock_attest_state)

        # Verify no attempt to set attributes on None
        mock_session.add.assert_not_called()


class TestCompleteDeletionIfTerminated(unittest.TestCase):
    """Test _complete_deletion_if_terminated helper."""

    @patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_deletes_when_agent_is_terminated(self, mock_session_ctx, mock_delete):
        """Completes deletion when agent exists and is TERMINATED."""
        mock_session = MagicMock()
        mock_agent = MagicMock()
        mock_agent.operational_state = 8  # states.TERMINATED
        mock_session.query.return_value.filter_by.return_value.first.return_value = mock_agent
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123")

        mock_delete.assert_called_once_with(mock_session, "agent-123")

    @patch("keylime.cloud_verifier_tornado.verifier_db_delete_agent")
    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_noop_when_agent_already_deleted(self, mock_session_ctx, mock_delete):
        """Logs and returns when agent no longer exists in DB."""
        mock_session = MagicMock()
        mock_session.query.return_value.filter_by.return_value.first.return_value = None
        mock_session_ctx.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123")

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

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123")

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

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123")

        mock_delete.assert_not_called()
        mock_logger.warning.assert_called_once()

    @patch("keylime.cloud_verifier_tornado.session_context")
    def test_handles_sqlalchemy_error(self, mock_session_ctx):
        """Logs and does not raise on SQLAlchemyError."""
        mock_session_ctx.return_value.__enter__ = MagicMock(side_effect=SQLAlchemyError("connection lost"))
        mock_session_ctx.return_value.__exit__ = MagicMock(return_value=False)

        cloud_verifier_tornado._complete_deletion_if_terminated("agent-123")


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


class TestVerifyEvidenceDispatch(unittest.TestCase):
    """Verify the evidence-type dispatch and the SEV-SNP verification wrapper."""

    def _handler(self, body):
        handler = VerifyEvidenceHandler.__new__(VerifyEvidenceHandler)
        handler.request = MagicMock()
        handler.request.uri = "/v2.1/verify/evidence"
        handler.request.path = "/v2.1/verify/evidence"
        handler.request.body = json.dumps(body).encode()
        handler._req_handler_override = MagicMock()
        return handler

    def test_post_dispatches_tpm_evidence(self):
        """tpm evidence is verified through _tpm_verify and its claims returned."""
        handler = self._handler({"type": "tpm", "data": {"quote": "q"}})
        with (
            patch("keylime.cloud_verifier_tornado.web_util.get_restful_params", return_value={"verify": "evidence"}),
            patch.object(VerifyEvidenceHandler, "_tpm_verify", return_value=({"claim": 1}, None)) as mock_tpm,
            patch.object(VerifyEvidenceHandler, "_tee_verify") as mock_tee,
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
        ):
            handler.post()

        mock_tpm.assert_called_once_with({"quote": "q"})
        mock_tee.assert_not_called()
        self.assertEqual(mock_echo.call_args[0][3]["claims"], {"claim": 1})

    def test_post_dispatches_tee_evidence(self):
        """tee evidence is verified through _tee_verify and its claims returned."""
        handler = self._handler({"type": "tee", "data": {"tee": "snp"}})
        with (
            patch("keylime.cloud_verifier_tornado.web_util.get_restful_params", return_value={"verify": "evidence"}),
            patch.object(VerifyEvidenceHandler, "_tpm_verify") as mock_tpm,
            patch.object(VerifyEvidenceHandler, "_tee_verify", return_value=({"claim": 2}, None)) as mock_tee,
            patch("keylime.cloud_verifier_tornado.web_util.echo_json_response") as mock_echo,
        ):
            handler.post()

        mock_tee.assert_called_once_with({"tee": "snp"})
        mock_tpm.assert_not_called()
        self.assertEqual(mock_echo.call_args[0][3]["claims"], {"claim": 2})

    def test_sev_snp_verify_returns_snp_claims(self):
        """_sev_snp_verify forwards the decoded report and returns the claims from snp.verify_attestation."""
        handler = VerifyEvidenceHandler.__new__(VerifyEvidenceHandler)
        report = b"snp-report-bytes"
        data = {"snp-report": base64.b64encode(report).decode("ascii")}
        with patch(
            "keylime.cloud_verifier_tornado.snp.verify_attestation", return_value=({"snp": "claim"}, None)
        ) as mock:
            claims, failure = handler._sev_snp_verify(data, b"nonce", b"x", b"y")

        mock.assert_called_once_with(report, b"nonce", b"x", b"y")
        self.assertEqual(claims, {"snp": "claim"})
        self.assertIsNone(failure)


class TestProcessAgentFailureCounter(unittest.IsolatedAsyncioTestCase):
    """Verify legacy PULL poller increments and persists total_attestation_failures."""

    def setUp(self):
        from sqlalchemy import create_engine  # pylint: disable=import-outside-toplevel

        from keylime.db.keylime_db import SessionManager  # pylint: disable=import-outside-toplevel
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel

        self.engine = create_engine("sqlite://")
        VerfierMain.metadata.create_all(self.engine, checkfirst=True)
        self.session_manager = SessionManager()
        self.agent_id = "pull-test-agent-1"

        with self.session_manager.session_context(self.engine) as session:
            session.add(
                VerfierMain(
                    agent_id=self.agent_id,
                    ip="127.0.0.1",
                    port=9002,
                    operational_state=1,  # START
                    attestation_count=0,
                    consecutive_attestation_failures=None,
                    total_attestation_failures=0,
                    accept_attestations=True,
                )
            )

    @contextmanager
    def _fake_session_context(self):
        with self.session_manager.session_context(self.engine) as session:
            yield session

    def _make_agent_dict(self, **overrides):
        agent = {
            "agent_id": self.agent_id,
            "ip": "127.0.0.1",
            "port": 9002,
            "operational_state": 3,  # GET_QUOTE
            "severity_level": None,
            "last_event_id": None,
            "attestation_count": 0,
            "consecutive_attestation_failures": None,
            "total_attestation_failures": 0,
            "num_retries": 0,
            "pending_event": None,
            "request_timeout": 5.0,
        }
        agent.update(overrides)
        return agent

    def _get_db_agent(self):
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel

        with self.session_manager.session_context(self.engine) as session:
            row = session.query(VerfierMain).filter_by(agent_id=self.agent_id).one()
            return {
                "operational_state": row.operational_state,
                "severity_level": row.severity_level,
                "last_event_id": row.last_event_id,
                "total_attestation_failures": row.total_attestation_failures,
                "consecutive_attestation_failures": row.consecutive_attestation_failures,
            }

    def test_from_db_obj_includes_total_attestation_failures(self):
        """_from_db_obj exposes the counter so polled agents read it from the database row."""
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel

        with self.session_manager.session_context(self.engine) as session:
            row = session.query(VerfierMain).filter_by(agent_id=self.agent_id).one()

        agent = cloud_verifier_tornado._from_db_obj(row)

        self.assertEqual(agent["total_attestation_failures"], 0)

    async def test_failed_and_invalid_quote_increment_and_persist(self):
        """FAILED and INVALID_QUOTE each increment total_attestation_failures once and persist atomically."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict()

        irrecoverable_failure = Failure(Component.QUOTE_VALIDATION)
        irrecoverable_failure.add_event("invalid_quote", "bad quote", False)

        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error") as mock_notify,
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, irrecoverable_failure)

        mock_notify.assert_awaited_once()
        db_state = self._get_db_agent()
        self.assertEqual(db_state["operational_state"], states.INVALID_QUOTE)
        self.assertEqual(db_state["total_attestation_failures"], 1)
        self.assertIsNone(db_state["consecutive_attestation_failures"])

        # Subsequent FAILED transition accumulates to 2 without duplicate increment
        failed_failure = Failure(Component.INTERNAL, ["verifier"])
        failed_failure.add_event("no_quote", "agent unreachable", False)

        # Reset severity_level to verify FAILED state transition is also persisted with incremented counter
        agent["severity_level"] = None
        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.FAILED, failed_failure)

        db_state = self._get_db_agent()
        self.assertEqual(db_state["operational_state"], states.FAILED)
        self.assertEqual(db_state["total_attestation_failures"], 2)
        self.assertIsNone(db_state["consecutive_attestation_failures"])

    async def test_recoverable_failures_accumulate_and_recovery_preserves_total(self):
        """Repeated recoverable failures accumulate (even at same severity) and recovery does not reset total."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict(total_attestation_failures=None, consecutive_attestation_failures=2)

        def _make_recoverable_failure():
            f = Failure(Component.IMA)
            f.add_event("recoverable_err", "transient failure", True)
            f.highest_severity = MagicMock(severity=1)
            return f

        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
            patch("keylime.cloud_verifier_tornado.invoke_get_quote") as mock_invoke,
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, _make_recoverable_failure())
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, _make_recoverable_failure())

        self.assertEqual(mock_invoke.await_count, 2)
        db_state = self._get_db_agent()
        self.assertEqual(db_state["total_attestation_failures"], 2)
        self.assertEqual(db_state["consecutive_attestation_failures"], 2)

        # Successful recovery to GET_QUOTE does not reset total_attestation_failures
        agent["operational_state"] = states.GET_QUOTE
        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
            patch("keylime.cloud_verifier_tornado.config.getfloat", return_value=0.0),
            patch("keylime.cloud_verifier_tornado.invoke_get_quote"),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.GET_QUOTE)

        db_state = self._get_db_agent()
        self.assertEqual(db_state["operational_state"], states.GET_QUOTE)
        self.assertEqual(db_state["total_attestation_failures"], 2)
        self.assertEqual(db_state["consecutive_attestation_failures"], 2)

    async def test_invoke_get_quote_failure_paths_increment_via_process_agent(self):
        """invoke_get_quote -> process_agent increments total_attestation_failures on HTTP error and bad quote."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict(
            ssl_context=None,
            supported_version="2.1",
            tpm_policy='{"mask": "0x0"}',
            ima_pcrs=[],
            next_ima_ml_entry=0,
            nonce="nonce",
            public_key="pk",
            b64_encrypted_V="",
            v=None,
        )

        # 1. HTTP 503 -> FAILED -> process_agent increments to 1
        bad_http_resp = MagicMock(status_code=503, body=b"")
        with (
            patch("keylime.cloud_verifier_tornado.tornado_requests.request", new=AsyncMock(return_value=bad_http_resp)),
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.invoke_get_quote(agent, None, "", False)
            await asyncio.sleep(0)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 1)

        # 2. HTTP 200 with invalid quote -> INVALID_QUOTE -> process_agent increments to 2
        agent["ssl_context"] = None
        agent["pending_event"] = None
        agent["request_timeout"] = 5.0
        agent["severity_level"] = None
        ok_http_resp = MagicMock(status_code=200, body=b'{"results": {}}')
        quote_failure = Failure(Component.QUOTE_VALIDATION)
        quote_failure.add_event("bad_quote", "quote failed", False)

        with (
            patch("keylime.cloud_verifier_tornado.tornado_requests.request", new=AsyncMock(return_value=ok_http_resp)),
            patch("keylime.cloud_verifier_tornado.get_AgentAttestStates") as mock_states,
            patch(
                "keylime.cloud_verifier_tornado.cloud_verifier_common.process_quote_response",
                return_value=quote_failure,
            ),
            patch("keylime.cloud_verifier_tornado.store_attestation_state"),
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            mock_states.return_value.get_by_agent_id.return_value = MagicMock()
            await cloud_verifier_tornado.invoke_get_quote(agent, None, "", False)
            await asyncio.sleep(0)

        db_state = self._get_db_agent()
        self.assertEqual(db_state["operational_state"], states.INVALID_QUOTE)
        self.assertEqual(db_state["total_attestation_failures"], 2)

    async def test_persistence_retry_does_not_double_count(self):
        """A persistence retry with the same Failure object increments total_attestation_failures only once."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict()
        failure = Failure(Component.QUOTE_VALIDATION)
        failure.add_event("invalid_quote", "bad quote", False)

        call_count = 0

        @contextmanager
        def flaky_session_context():
            nonlocal call_count
            call_count += 1
            # 1st call: initial read; 2nd call: third DB op (fail once); 3rd+: retry succeeds
            if call_count == 2:
                raise RuntimeError("transient DB error")
            with self.session_manager.session_context(self.engine) as session:
                yield session

        with (
            patch("keylime.cloud_verifier_tornado.session_context", flaky_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, failure)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 1)

        # A subsequent distinct failure still increments to 2
        next_failure = Failure(Component.QUOTE_VALIDATION)
        next_failure.add_event("invalid_quote_2", "bad quote again", False)
        agent["severity_level"] = None
        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, next_failure)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 2)

    async def test_retry_exhaustion_uses_fresh_default_failure_per_agent(self):
        """GET_QUOTE_RETRY exhaustion creates a fresh Failure per invocation, not a shared default."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel

        second_agent_id = "pull-test-agent-2"
        with self.session_manager.session_context(self.engine) as session:
            session.add(
                VerfierMain(
                    agent_id=second_agent_id,
                    ip="127.0.0.2",
                    port=9002,
                    operational_state=states.GET_QUOTE,
                    attestation_count=0,
                    consecutive_attestation_failures=None,
                    total_attestation_failures=0,
                    accept_attestations=True,
                )
            )

        def agent_for(agent_id, ip):
            return self._make_agent_dict(agent_id=agent_id, ip=ip, operational_state=states.GET_QUOTE, num_retries=5)

        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
            patch("keylime.cloud_verifier_tornado.config.getint", return_value=5),
        ):
            await cloud_verifier_tornado.process_agent(agent_for(self.agent_id, "127.0.0.1"), states.GET_QUOTE_RETRY)
            await cloud_verifier_tornado.process_agent(agent_for(second_agent_id, "127.0.0.2"), states.GET_QUOTE_RETRY)

        for agent_id in (self.agent_id, second_agent_id):
            with self.session_manager.session_context(self.engine) as session:
                row = session.query(VerfierMain).filter_by(agent_id=agent_id).one()
            self.assertEqual(row.operational_state, states.FAILED)
            self.assertEqual(row.total_attestation_failures, 1)

    async def test_recoverable_failure_increments_atomically_on_engine_value(self):
        """A recoverable failure increments on top of a value persisted concurrently by TPMEngine."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict(operational_state=states.GET_QUOTE, total_attestation_failures=0)

        with self.session_manager.session_context(self.engine) as session:
            session.query(VerfierMain).filter_by(agent_id=self.agent_id).update({"total_attestation_failures": 1})

        recoverable_failure = Failure(Component.IMA)
        recoverable_failure.add_event("recoverable_err", "transient failure", True)
        recoverable_failure.highest_severity = MagicMock(severity=1)

        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
            patch("keylime.cloud_verifier_tornado.invoke_get_quote"),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, recoverable_failure)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 2)

    async def test_provide_v_key_delivery_failure_does_not_increment(self):
        """Key-delivery errors from invoke_provide_v do not increment total_attestation_failures."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict(operational_state=states.PROVIDE_V)
        key_delivery_failure = Failure(Component.INTERNAL, ["verifier"])
        key_delivery_failure.add_event("provide_v_failed", "HTTP 403 from agent", False)

        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.FAILED, key_delivery_failure)

        db_state = self._get_db_agent()
        self.assertEqual(db_state["operational_state"], states.FAILED)
        self.assertEqual(db_state["total_attestation_failures"], 0)

    async def test_interleaved_engine_failure_not_overwritten_by_poller(self):
        """Poller state transitions preserve DB increments made concurrently by TPMEngine."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        # Poller holds stale in-memory total_attestation_failures=0
        agent = self._make_agent_dict(operational_state=states.GET_QUOTE, total_attestation_failures=0)

        # Simulate TPMEngine._process_results incrementing total_attestation_failures in DB to 1
        with self.session_manager.session_context(self.engine) as session:
            session.query(VerfierMain).filter_by(agent_id=self.agent_id).update({"total_attestation_failures": 1})

        # Poller performs a normal GET_QUOTE transition; must not overwrite 1 with stale 0
        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
            patch("keylime.cloud_verifier_tornado.config.getfloat", return_value=0.0),
            patch("keylime.cloud_verifier_tornado.invoke_get_quote"),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.GET_QUOTE)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 1)

        # Subsequent poller failure increments from stored 1 -> 2
        poller_failure = Failure(Component.QUOTE_VALIDATION)
        poller_failure.add_event("invalid_quote", "bad quote", False)
        with (
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error"),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, poller_failure)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 2)

    async def test_key_delivery_failure_retry_keeps_classification(self):
        """A persistence retry of a key-delivery failure does not count it as an attestation failure."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict(operational_state=states.PROVIDE_V)
        key_delivery_failure = Failure(Component.INTERNAL, ["verifier"])
        key_delivery_failure.add_event("provide_v_failed", "HTTP 403 from agent", False)

        call_count = 0

        @contextmanager
        def flaky_session_context():
            nonlocal call_count
            call_count += 1
            # 1st call: initial read; 2nd call: failure-state write fails once.
            # process_agent mutates agent["operational_state"] to FAILED before that
            # write, so the retry must reuse the original (key-delivery) classification.
            if call_count == 2:
                raise RuntimeError("transient DB error")
            with self.session_manager.session_context(self.engine) as session:
                yield session

        with (
            patch("keylime.cloud_verifier_tornado.session_context", flaky_session_context),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.FAILED, key_delivery_failure)

        db_state = self._get_db_agent()
        self.assertEqual(db_state["operational_state"], states.FAILED)
        self.assertEqual(db_state["total_attestation_failures"], 0)

    async def test_update_agent_api_version_does_not_overwrite_counter(self):
        """Version negotiation writes only the negotiated version, never a stale counter."""
        from keylime.db.verifier_db import VerfierMain  # pylint: disable=import-outside-toplevel

        # Counter persisted by another writer while the in-memory copy still says 0
        with self.session_manager.session_context(self.engine) as session:
            session.query(VerfierMain).filter_by(agent_id=self.agent_id).update({"total_attestation_failures": 1})

        agent = self._make_agent_dict(supported_version="1.0", ssl_context=None, total_attestation_failures=0)
        response = MagicMock(status_code=200, body=json.dumps({"results": {"supported_versions": ["2.0"]}}).encode())

        versions = {"1.0": (1, 0), "2.0": (2, 0)}
        with (
            patch("keylime.cloud_verifier_tornado.tornado_requests.request", new=AsyncMock(return_value=response)),
            patch("keylime.cloud_verifier_tornado.keylime_api_version.negotiate_version", return_value="2.0"),
            patch("keylime.cloud_verifier_tornado.keylime_api_version.validate_version", return_value=True),
            patch("keylime.cloud_verifier_tornado.str_to_version", side_effect=versions.get),
            patch("keylime.cloud_verifier_tornado.session_context", self._fake_session_context),
        ):
            updated = await cloud_verifier_tornado.update_agent_api_version(agent)

        self.assertIsNotNone(updated)
        assert updated is not None  # narrows the type for pyright
        self.assertEqual(updated["supported_version"], "2.0")
        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 1)

    async def test_recoverable_failure_write_error_retries_before_polling(self):
        """A failed counter write is retried before the poller requests another quote."""
        from keylime.common import states  # pylint: disable=import-outside-toplevel
        from keylime.failure import Component, Failure  # pylint: disable=import-outside-toplevel

        agent = self._make_agent_dict(operational_state=states.GET_QUOTE)
        recoverable_failure = Failure(Component.IMA)
        recoverable_failure.add_event("recoverable_err", "transient failure", True)
        recoverable_failure.highest_severity = MagicMock(severity=1)

        call_count = 0

        @contextmanager
        def flaky_session_context():
            nonlocal call_count
            call_count += 1
            # 1st call: initial read; 2nd call: counter write fails once
            if call_count == 2:
                raise SQLAlchemyError("transient DB error")
            with self.session_manager.session_context(self.engine) as session:
                yield session

        quote = AsyncMock()
        with (
            patch("keylime.cloud_verifier_tornado.session_context", flaky_session_context),
            patch("keylime.cloud_verifier_tornado.notify_error", new=AsyncMock()),
            patch("keylime.cloud_verifier_tornado.verifier_read_policy_from_cache", return_value=""),
            patch("keylime.cloud_verifier_tornado.invoke_get_quote", new=quote),
        ):
            await cloud_verifier_tornado.process_agent(agent, states.INVALID_QUOTE, recoverable_failure)
            # The failed write must be retried before the poller moves on
            self.assertEqual(self._get_db_agent()["total_attestation_failures"], 0)
            self.assertEqual(quote.await_count, 0)

            for _ in range(5):
                await asyncio.sleep(0)

        self.assertEqual(self._get_db_agent()["total_attestation_failures"], 1)
        self.assertEqual(quote.await_count, 1)


if __name__ == "__main__":
    unittest.main()
