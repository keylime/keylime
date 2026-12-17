"""
Unit tests for keylime.verification.tpm_engine module
"""

# pylint: disable=protected-access,attribute-defined-outside-init
# Testing requires access to protected methods and dynamic test attributes

import unittest
from unittest.mock import MagicMock, PropertyMock, patch

from keylime.failure import Component, Failure
from keylime.verification.tpm_engine import TPMEngine


class TestTPMEngineProcessResults(unittest.TestCase):
    """Tests for TPMEngine._process_results method behavior"""

    def setUp(self):
        """Set up test fixtures"""
        # Create mock attestation with required attributes
        self.mock_attestation = MagicMock()
        self.mock_attestation.agent_id = "test-agent-123"
        self.mock_attestation.evaluation = None
        self.mock_attestation.system_info = None
        self.mock_attestation.evidence = MagicMock()

        # Mock evidence view to return empty results
        mock_view = MagicMock()
        mock_view.filter.return_value = mock_view
        mock_view.result.return_value = []
        self.mock_attestation.evidence.view.return_value = mock_view

        # Create mock agent with required attributes
        self.mock_agent = MagicMock()
        self.mock_agent.agent_id = "test-agent-123"
        self.mock_agent.attestation_count = 0
        self.mock_agent.accept_attestations = True
        self.mock_agent.ima_policy = None
        self.mock_agent.mb_policy = None
        self.mock_agent.tpm_policy = {}
        self.mock_agent.ak_tpm = "mock-ak"
        self.mock_agent.accept_tpm_signing_algs = []
        self.mock_agent.accept_tpm_hash_algs = []

        self.mock_attestation.agent = self.mock_agent

        # Create engine instance
        self.engine = TPMEngine(self.mock_attestation)

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.AuthSession.delete_active_session_for_agent")
    def test_process_results_push_mode_failure_preserves_session(
        self, mock_delete_session, mock_getboolean, mock_config_get
    ):
        """In push mode, failed attestation should preserve auth session"""
        # Configure mocks
        mock_config_get.return_value = "push"  # Push mode
        mock_getboolean.return_value = True  # extend_token_on_attestation

        # Create a failure
        failure = Failure(Component.QUOTE_VALIDATION)
        failure.add_event("test_failure", "Test failure", True)

        # Mock all required methods and properties
        with patch.object(self.engine, "_select_ima_log_item", return_value=None):
            with patch.object(self.engine, "_determine_failure_reason"):
                with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                    with patch.object(
                        type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                    ):
                        # Process results with failure
                        self.engine._process_results(failure)

        # In push mode, session should NOT be deleted
        mock_delete_session.assert_not_called()

        # accept_attestations should remain True in push mode
        self.assertTrue(self.mock_agent.accept_attestations)

        # Evaluation should be set to fail
        self.assertEqual(self.mock_attestation.evaluation, "fail")

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.AuthSession.delete_active_session_for_agent")
    def test_process_results_pull_mode_failure_deletes_session(
        self, mock_delete_session, mock_getboolean, mock_config_get
    ):
        """In pull mode, failed attestation should delete auth session"""
        # Configure mocks
        mock_config_get.return_value = "pull"  # Pull mode
        mock_getboolean.return_value = True  # extend_token_on_attestation

        # Create a failure
        failure = Failure(Component.QUOTE_VALIDATION)
        failure.add_event("test_failure", "Test failure", True)

        # Mock all required methods and properties
        with patch.object(self.engine, "_select_ima_log_item", return_value=None):
            with patch.object(self.engine, "_determine_failure_reason"):
                with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                    with patch.object(
                        type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                    ):
                        # Process results with failure
                        self.engine._process_results(failure)

        # In pull mode, session SHOULD be deleted
        mock_delete_session.assert_called_once_with("test-agent-123")

        # accept_attestations should be set to False in pull mode
        self.assertFalse(self.mock_agent.accept_attestations)

        # Evaluation should be set to fail
        self.assertEqual(self.mock_attestation.evaluation, "fail")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    def test_process_results_success_extends_token(self, mock_getboolean):
        """Successful attestation should extend auth token"""
        # Configure mocks
        mock_getboolean.return_value = True  # extend_token_on_attestation

        # Mock _extend_auth_token
        with patch.object(self.engine, "_extend_auth_token") as mock_extend:
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            # Process results with no failure (success)
                            self.engine._process_results(None)

            # Token should be extended on success
            mock_extend.assert_called_once()

        # Attestation count should increment
        self.assertEqual(self.mock_agent.attestation_count, 1)

        # Evaluation should be set to pass
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    def test_process_results_success_no_extend_when_disabled(self, mock_getboolean):
        """Successful attestation should not extend token when disabled"""
        # Configure mocks
        mock_getboolean.return_value = False  # extend_token_on_attestation disabled

        # Mock _extend_auth_token
        with patch.object(self.engine, "_extend_auth_token") as mock_extend:
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            # Process results with no failure (success)
                            self.engine._process_results(None)

            # Token should NOT be extended when disabled
            mock_extend.assert_not_called()

        # Attestation count should still increment
        self.assertEqual(self.mock_agent.attestation_count, 1)

        # Evaluation should be set to pass
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.AuthSession.delete_active_session_for_agent")
    def test_process_results_failure_does_not_extend_token(
        self, _mock_delete_session, mock_getboolean, mock_config_get
    ):
        """Failed attestation should never extend auth token"""
        # Configure mocks for push mode
        mock_config_get.return_value = "push"
        mock_getboolean.return_value = True  # extend_token_on_attestation enabled

        # Create a failure
        failure = Failure(Component.QUOTE_VALIDATION)
        failure.add_event("test_failure", "Test failure", True)

        # Mock _extend_auth_token
        with patch.object(self.engine, "_extend_auth_token") as mock_extend:
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            # Process results with failure
                            self.engine._process_results(failure)

            # Token should NOT be extended on failure, even if enabled
            mock_extend.assert_not_called()

        # Evaluation should be set to fail
        self.assertEqual(self.mock_attestation.evaluation, "fail")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    def test_process_results_success_recovers_from_timeout(
        self, mock_schedule_timeout, mock_is_push_mode, mock_getboolean
    ):
        """Successful attestation should re-enable accept_attestations for PUSH mode recovery"""
        # Configure mocks
        mock_getboolean.return_value = True  # extend_token_on_attestation
        mock_is_push_mode.return_value = True  # PUSH mode agent

        # Simulate agent that has timed out (accept_attestations=False)
        self.mock_agent.accept_attestations = False
        self.mock_agent.consecutive_attestation_failures = 0

        # Mock _extend_auth_token
        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            # Process results with no failure (successful attestation)
                            self.engine._process_results(None)

        # accept_attestations should be re-enabled for recovery
        self.assertTrue(
            self.mock_agent.accept_attestations,
            "Successful attestation should re-enable accept_attestations to allow PUSH mode agents to recover from timeout",
        )

        # Consecutive failures should be reset
        self.assertEqual(self.mock_agent.consecutive_attestation_failures, 0)

        # Attestation count should increment
        self.assertEqual(self.mock_agent.attestation_count, 1)

        # Timeout should be scheduled for PUSH mode
        mock_schedule_timeout.assert_called_once_with("test-agent-123")

        # Evaluation should be set to pass
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    def test_process_results_push_failure_clears_timeout(
        self, mock_getboolean, mock_schedule_timeout, mock_is_push_mode, mock_config_get
    ):
        """Failed attestation from PUSH agent should clear timeout state (TIMEOUT -> FAIL)"""
        mock_config_get.return_value = "push"
        mock_getboolean.return_value = True
        mock_is_push_mode.return_value = True

        self.mock_agent.accept_attestations = False
        self.mock_agent.consecutive_attestation_failures = 0

        failure = Failure(Component.QUOTE_VALIDATION)
        failure.add_event("test_failure", "Test failure", True)

        with patch.object(self.engine, "_select_ima_log_item", return_value=None):
            with patch.object(self.engine, "_determine_failure_reason"):
                with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                    with patch.object(
                        type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                    ):
                        self.engine._process_results(failure)

        self.assertTrue(
            self.mock_agent.accept_attestations,
            "Failed attestation from PUSH agent should re-enable accept_attestations to clear timeout state",
        )
        self.assertEqual(self.mock_agent.consecutive_attestation_failures, 1)
        mock_schedule_timeout.assert_called_once_with("test-agent-123")
        self.assertEqual(self.mock_attestation.evaluation, "fail")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    def test_process_results_push_fail_to_pass_blocked_by_default(
        self, _mock_schedule_timeout, mock_is_push_mode, mock_getboolean
    ):
        """PUSH mode: FAIL → PASS should be blocked by default (auto_recover_attestation_failures=False)"""

        def getboolean_side_effect(_section, key, fallback=None):
            if key == "auto_recover_attestation_failures":
                return False
            if key == "extend_token_on_attestation":
                return True
            return fallback

        mock_getboolean.side_effect = getboolean_side_effect
        mock_is_push_mode.return_value = True

        self.mock_agent.accept_attestations = True
        self.mock_agent.consecutive_attestation_failures = 3

        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            self.engine._process_results(None)

        self.assertTrue(self.mock_agent.accept_attestations)
        self.assertEqual(
            self.mock_agent.consecutive_attestation_failures,
            3,
            "FAIL → PASS should be blocked: consecutive_attestation_failures must not be reset",
        )
        self.assertEqual(self.mock_agent.attestation_count, 1)
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    def test_process_results_push_fail_to_pass_allowed_when_configured(
        self, _mock_schedule_timeout, mock_is_push_mode, mock_getboolean
    ):
        """PUSH mode: FAIL → PASS should be allowed when auto_recover_attestation_failures=True"""

        def getboolean_side_effect(_section, key, fallback=None):
            if key == "auto_recover_attestation_failures":
                return True
            if key == "extend_token_on_attestation":
                return True
            return fallback

        mock_getboolean.side_effect = getboolean_side_effect
        mock_is_push_mode.return_value = True

        self.mock_agent.accept_attestations = True
        self.mock_agent.consecutive_attestation_failures = 3

        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            self.engine._process_results(None)

        self.assertTrue(self.mock_agent.accept_attestations)
        self.assertEqual(
            self.mock_agent.consecutive_attestation_failures,
            0,
            "FAIL → PASS should be allowed: consecutive_attestation_failures must be reset when configured",
        )
        self.assertEqual(self.mock_agent.attestation_count, 1)
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    def test_process_results_push_fail_timeout_pass_blocked_by_default(
        self, _mock_schedule_timeout, mock_is_push_mode, mock_getboolean
    ):
        """PUSH mode: FAIL → TIMEOUT → PASS should be blocked by default (no bypass via timeout)"""

        def getboolean_side_effect(_section, key, fallback=None):
            if key == "auto_recover_attestation_failures":
                return False
            if key == "extend_token_on_attestation":
                return True
            return fallback

        mock_getboolean.side_effect = getboolean_side_effect
        mock_is_push_mode.return_value = True

        self.mock_agent.accept_attestations = False
        self.mock_agent.consecutive_attestation_failures = 3

        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            self.engine._process_results(None)

        self.assertTrue(self.mock_agent.accept_attestations)
        self.assertEqual(
            self.mock_agent.consecutive_attestation_failures,
            3,
            "FAIL → TIMEOUT → PASS must not bypass auto_recover_attestation_failures=False",
        )
        self.assertEqual(self.mock_agent.attestation_count, 1)
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    def test_process_results_push_fail_timeout_pass_allowed_when_configured(
        self, _mock_schedule_timeout, mock_is_push_mode, mock_getboolean
    ):
        """PUSH mode: FAIL → TIMEOUT → PASS should be allowed when auto_recover_attestation_failures=True"""

        def getboolean_side_effect(_section, key, fallback=None):
            if key == "auto_recover_attestation_failures":
                return True
            if key == "extend_token_on_attestation":
                return True
            return fallback

        mock_getboolean.side_effect = getboolean_side_effect
        mock_is_push_mode.return_value = True

        self.mock_agent.accept_attestations = False
        self.mock_agent.consecutive_attestation_failures = 3

        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            self.engine._process_results(None)

        self.assertTrue(self.mock_agent.accept_attestations)
        self.assertEqual(
            self.mock_agent.consecutive_attestation_failures,
            0,
            "FAIL → TIMEOUT → PASS should clear failures when auto_recover_attestation_failures=True",
        )
        self.assertEqual(self.mock_agent.attestation_count, 1)
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    def test_process_results_push_pcr_failure_persists_last_event_and_severity(
        self, mock_getboolean, _mock_schedule_timeout, mock_is_push_mode, mock_config_get
    ):
        """Failed PCR validation should persist last_event_id and severity_level on the committed agent"""
        mock_config_get.return_value = "push"
        mock_getboolean.return_value = True
        mock_is_push_mode.return_value = True

        self.mock_agent.consecutive_attestation_failures = 0
        self.mock_agent.severity_level = 0
        self.mock_agent.last_event_id = "stale.event"
        self.mock_attestation.previous_authenticated_attestation = None

        failure = Failure(Component.PCR_VALIDATION)
        failure.add_event(
            "invalid_pcr_0",
            {"context": "PCR value is not in allowlist", "got": "0x00", "expected": "0x11"},
            True,
        )
        highest_severity_event = failure.highest_severity_event
        self.assertIsNotNone(highest_severity_event)
        self.assertEqual(
            highest_severity_event.event_id if highest_severity_event is not None else None,
            "pcr_validation.invalid_pcr_0",
        )

        with patch.object(self.engine, "_select_ima_log_item", return_value=None):
            with patch.object(self.engine, "_determine_failure_reason"):
                with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                    with patch.object(
                        type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                    ):
                        self.engine._clear_agent_fields()
                        self.engine._process_results(failure)

        self.assertEqual(self.mock_agent.last_event_id, "pcr_validation.invalid_pcr_0")
        self.assertIsNotNone(self.mock_agent.severity_level)
        highest_severity = failure.highest_severity
        self.assertEqual(
            self.mock_agent.severity_level,
            highest_severity.severity if highest_severity is not None else None,
        )
        self.assertEqual(self.mock_attestation.evaluation, "fail")

    def _run_verification_step(self, failure):
        """Run one _clear_agent_fields + _process_results cycle, as verify_evidence() does"""
        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            self.engine._clear_agent_fields()
                            self.engine._process_results(failure)

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    def test_process_results_push_fail_pass_fail_differently_updates_failure_cause(
        self, mock_getboolean, _mock_schedule_timeout, mock_is_push_mode, mock_config_get
    ):
        """PCR fail, then clean pass, then IMA fail: agent failure cause must track the latest attestation

        The fields must show the PCR cause after step 1, be null after the passing step 2
        (even though auto_recover_attestation_failures=False leaves the consecutive-failure
        counter untouched), and show the IMA cause -- not the stale PCR one -- after step 3.
        A previous authenticated attestation exists throughout, so _clear_agent_fields()
        early-returns and cannot be relied on to clear the stale cause.
        """

        def getboolean_side_effect(_section, key, fallback=None):
            if key == "auto_recover_attestation_failures":
                return False
            if key == "extend_token_on_attestation":
                return True
            return fallback

        mock_config_get.return_value = "push"
        mock_getboolean.side_effect = getboolean_side_effect
        mock_is_push_mode.return_value = True

        self.mock_agent.consecutive_attestation_failures = 0
        self.mock_agent.severity_level = None
        self.mock_agent.last_event_id = None
        self.mock_attestation.previous_authenticated_attestation = MagicMock()

        # Step 1: PCR allowlist mismatch
        pcr_failure = Failure(Component.PCR_VALIDATION)
        pcr_failure.add_event(
            "invalid_pcr_0",
            {"context": "PCR value is not in allowlist", "got": "0x00", "expected": "0x11"},
            True,
        )
        self._run_verification_step(pcr_failure)

        self.assertEqual(self.mock_attestation.evaluation, "fail")
        self.assertEqual(self.mock_agent.consecutive_attestation_failures, 1)
        self.assertEqual(self.mock_agent.last_event_id, "pcr_validation.invalid_pcr_0")
        self.assertEqual(
            self.mock_agent.severity_level,
            pcr_failure.highest_severity.severity if pcr_failure.highest_severity is not None else None,
        )

        # Step 2: clean quote passes; failure cause clears, blocked-recovery counter does not
        self._run_verification_step(None)

        self.assertEqual(self.mock_attestation.evaluation, "pass")
        self.assertEqual(self.mock_agent.consecutive_attestation_failures, 1)
        self.assertIsNone(self.mock_agent.last_event_id)
        self.assertIsNone(self.mock_agent.severity_level)

        # Step 3: IMA failure must surface its own cause, not the stale PCR one
        ima_failure = Failure(Component.IMA)
        ima_failure.add_event(
            "pcr_mismatch",
            {"context": "IMA PCR value does not match the IMA log"},
            True,
        )
        self._run_verification_step(ima_failure)

        self.assertEqual(self.mock_attestation.evaluation, "fail")
        self.assertEqual(self.mock_agent.consecutive_attestation_failures, 2)
        self.assertEqual(self.mock_agent.last_event_id, "ima.pcr_mismatch")
        self.assertEqual(
            self.mock_agent.severity_level,
            ima_failure.highest_severity.severity if ima_failure.highest_severity is not None else None,
        )

    @patch("keylime.verification.tpm_engine.config.getboolean")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    def test_process_results_push_success_leaves_severity_fields_cleared(
        self, _mock_schedule_timeout, mock_is_push_mode, mock_getboolean
    ):
        """Successful attestation should leave severity_level and last_event_id as None after clearing"""
        mock_getboolean.return_value = True
        mock_is_push_mode.return_value = True

        self.mock_agent.consecutive_attestation_failures = 0
        self.mock_agent.severity_level = 6
        self.mock_agent.last_event_id = "pcr_validation.invalid_pcr_0"
        self.mock_attestation.previous_authenticated_attestation = None

        with patch.object(self.engine, "_extend_auth_token"):
            with patch.object(self.engine, "_select_ima_log_item", return_value=None):
                with patch.object(self.engine, "_determine_failure_reason"):
                    with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                        with patch.object(
                            type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                        ):
                            self.engine._clear_agent_fields()
                            self.engine._process_results(None)

        self.assertIsNone(self.mock_agent.severity_level)
        self.assertIsNone(self.mock_agent.last_event_id)
        self.assertEqual(self.mock_attestation.evaluation, "pass")

    @patch("keylime.verification.tpm_engine.config.get")
    @patch("keylime.verification.tpm_engine.agent_util.is_push_mode_agent")
    @patch("keylime.verification.tpm_engine.push_agent_monitor.schedule_agent_timeout")
    @patch("keylime.verification.tpm_engine.config.getboolean")
    def test_process_results_push_failure_without_severity_event_does_not_crash(
        self, mock_getboolean, _mock_schedule_timeout, mock_is_push_mode, mock_config_get
    ):
        """Failure without a highest-severity event should not crash and should leave severity fields as None"""
        mock_config_get.return_value = "push"
        mock_getboolean.return_value = True
        mock_is_push_mode.return_value = True

        self.mock_agent.consecutive_attestation_failures = 0
        self.mock_agent.severity_level = 6
        self.mock_agent.last_event_id = "pcr_validation.invalid_pcr_0"
        # Previous authenticated attestation exists, so _clear_agent_fields() early-returns;
        # the stale cause must still not survive this failure
        self.mock_attestation.previous_authenticated_attestation = MagicMock()

        failure = Failure(Component.PCR_VALIDATION)
        failure.recoverable = False
        self.assertTrue(failure)
        self.assertIsNone(failure.highest_severity_event)
        self.assertIsNone(failure.highest_severity)

        with patch.object(self.engine, "_select_ima_log_item", return_value=None):
            with patch.object(self.engine, "_determine_failure_reason"):
                with patch.object(type(self.engine), "attest_state", new_callable=PropertyMock, return_value=None):
                    with patch.object(
                        type(self.engine), "failure_reason", new_callable=PropertyMock, return_value=None
                    ):
                        self.engine._clear_agent_fields()
                        self.engine._process_results(failure)

        self.assertIsNone(self.mock_agent.severity_level)
        self.assertIsNone(self.mock_agent.last_event_id)
        self.assertEqual(self.mock_attestation.evaluation, "fail")


class TestTPMEngineFreshPolicy(unittest.TestCase):
    """Tests for TPMEngine fresh policy loading"""

    def setUp(self):
        """Set up test fixtures"""
        # Create mock attestation with required attributes
        self.mock_attestation = MagicMock()
        self.mock_attestation.agent_id = "test-agent-123"
        self.mock_attestation.system_info = None
        self.mock_attestation.evidence = MagicMock()

        # Mock evidence view to return empty results
        mock_view = MagicMock()
        mock_view.filter.return_value = mock_view
        mock_view.result.return_value = []
        self.mock_attestation.evidence.view.return_value = mock_view

        # Create mock agent with IMA policy
        self.mock_agent = MagicMock()
        self.mock_agent.agent_id = "test-agent-123"
        self.mock_agent.ima_policy = MagicMock()
        self.mock_agent.ima_policy.ima_policy = {"verification-keys": "old-keys", "version": 1}
        self.mock_agent.ima_policy_id = 42
        self.mock_agent.mb_policy = None
        self.mock_agent.tpm_policy = {}
        self.mock_agent.ak_tpm = "mock-ak"
        self.mock_agent.accept_tpm_signing_algs = []
        self.mock_agent.accept_tpm_hash_algs = []

        self.mock_attestation.agent = self.mock_agent

        # Create engine instance
        self.engine = TPMEngine(self.mock_attestation)

    @patch("keylime.models.base.db_manager.session_context")
    def test_ima_policy_reload_bypasses_cache(self, mock_session_context):
        """Test that ima_policy property reloads fresh policy from database"""
        # Create a fresh agent with updated policy ID
        fresh_agent = MagicMock()
        fresh_agent.ima_policy_id = 43  # Different ID indicates policy was updated

        # Mock database query result with new policy
        mock_result = MagicMock()
        mock_result.fetchone.return_value = ['{"verification-keys": "new-keys", "version": 2}']
        mock_session = MagicMock()
        mock_session.execute.return_value = mock_result
        mock_session_context.return_value.__enter__.return_value = mock_session

        # Simulate verify_evidence() reloading the agent
        self.engine._fresh_agent = fresh_agent  # pylint: disable=attribute-defined-outside-init

        # Access the ima_policy property
        policy = self.engine.ima_policy

        # Verify the fresh policy from database was used, not the cached one
        self.assertEqual(policy["verification-keys"], "new-keys")
        self.assertEqual(policy["version"], 2)

        # Verify raw SQL query was executed to bypass ORM cache
        mock_session.execute.assert_called_once()

    def test_ima_policy_uses_cached_when_no_fresh_agent(self):
        """Test that ima_policy falls back to cached policy when no fresh agent"""
        # Access the ima_policy property without setting _fresh_agent
        policy = self.engine.ima_policy

        # Verify the cached policy from the original agent was used
        self.assertEqual(policy["verification-keys"], "old-keys")
        self.assertEqual(policy["version"], 1)

    def test_agent_property_uses_fresh_agent_when_available(self):
        """Test that agent property returns fresh agent when available"""
        # Create a fresh agent
        fresh_agent = MagicMock()
        fresh_agent.agent_id = "test-agent-123"
        fresh_agent.attestation_count = 5  # Different from original

        # Simulate verify_evidence() reloading the agent
        self.engine._fresh_agent = fresh_agent  # pylint: disable=attribute-defined-outside-init

        # Access the agent property
        agent = self.engine.agent

        # Verify the fresh agent was returned
        self.assertEqual(agent.attestation_count, 5)
        self.assertIs(agent, fresh_agent)


if __name__ == "__main__":
    unittest.main()
