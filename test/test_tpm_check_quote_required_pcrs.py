"""CVE-2026-137396: reject quotes that omit requested or policy required PCRs (e.g. PCR 10 for IMA)."""

import copy
import hashlib
import json
import unittest
from datetime import datetime, timezone
from test.tpm_quote_forge import make_ak, make_quote
from unittest.mock import MagicMock, patch

from keylime import config
from keylime.common.algorithms import Hash
from keylime.failure import Component, Failure
from keylime.ima import ima
from keylime.tpm.tpm_main import Tpm
from keylime.verification.tpm_engine import TPMEngine

NONCE = b"abcdefghijklmnopqrst"
PCR_VALUES = {i: hashlib.sha256(bytes([i])).digest() for i in range(24)}

# IMA entry for a file that is not in the runtime policy
EVIL_IMA_LOG = "10 " + "00" * 20 + " ima-ng sha256:" + "bb" * 32 + " /usr/bin/evil\n"


def runtime_policy():
    policy = copy.deepcopy(ima.EMPTY_RUNTIME_POLICY)
    policy["meta"]["generator"] = ima.RUNTIME_POLICY_GENERATOR.LegacyAllowList
    policy["digests"] = {"/usr/bin/good": ["aa" * 32]}
    return policy


class TestCheckQuoteRequiredPcrs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # No measured boot log: do not load the parser, as it needs tpm2-tools
        no_log = ({}, None, {}, Failure(Component.MEASURED_BOOT))
        patcher = patch("keylime.tpm.tpm_main.mba.bootlog_parse", return_value=no_log)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        cls.key, cls.ak = make_ak()

    def check(self, pcrs, **kwargs):
        quote = make_quote(self.key, NONCE, pcrs, PCR_VALUES)
        return Tpm().check_quote(
            None, NONCE, None, quote, self.ak, hash_alg=Hash.SHA256, skip_clock_check=True, **kwargs
        )

    def assertMissing(self, failure, pcrs):
        self.assertTrue(failure)
        events = {e.event_id.split(".")[-1]: e for e in failure.events}
        self.assertIn("missing_required_pcrs", events)
        self.assertEqual(json.loads(events["missing_required_pcrs"].context)["data"], pcrs)

    def test_runtime_policy_quote_without_ima_pcr_rejected(self):
        # No mask (as in push mode), but a runtime policy is configured
        failure = self.check([0], runtime_policy=runtime_policy(), ima_measurement_list=EVIL_IMA_LOG)
        self.assertMissing(failure, [config.IMA_PCR])

    def test_runtime_policy_and_mask_quote_without_ima_pcr_rejected(self):
        # Pull mode: the verifier requested PCR 10, but the agent omitted it
        failure = self.check(
            [0],
            tpm_policy={"mask": hex(1 << 0 | 1 << config.IMA_PCR)},
            runtime_policy=runtime_policy(),
            ima_measurement_list=EVIL_IMA_LOG,
        )
        self.assertMissing(failure, [config.IMA_PCR])

    def test_requested_pcr_missing_rejected(self):
        failure = self.check([0], tpm_policy={"mask": hex(1 << 0 | 1 << 7)})
        self.assertMissing(failure, [7])

    def test_runtime_policy_quote_with_ima_pcr_verifies_ima(self):
        # With PCR 10 the IMA log is verified and the unknown file detected
        failure = self.check([0, config.IMA_PCR], runtime_policy=runtime_policy(), ima_measurement_list=EVIL_IMA_LOG)
        self.assertTrue(failure)
        self.assertNotIn("missing_required_pcrs", [e.event_id.split(".")[-1] for e in failure.events])

    def test_no_runtime_policy_quote_without_ima_pcr_accepted(self):
        self.assertFalse(self.check([0], tpm_policy={"mask": hex(1 << 0)}))

    def test_empty_runtime_policy_quote_without_ima_pcr_accepted(self):
        self.assertFalse(self.check([0], runtime_policy=copy.deepcopy(ima.EMPTY_RUNTIME_POLICY)))

    def test_populated_policy_marked_empty_quote_without_ima_pcr_rejected(self):
        policy = runtime_policy()
        policy["meta"]["generator"] = ima.RUNTIME_POLICY_GENERATOR.EmptyAllowList
        failure = self.check([0], runtime_policy=policy, ima_measurement_list=EVIL_IMA_LOG)
        self.assertMissing(failure, [config.IMA_PCR])

    def test_required_pcrs(self):
        self.assertEqual(Tpm.required_pcrs({}, None, None, "accept-all"), set())
        self.assertEqual(Tpm.required_pcrs({"mask": "0x401"}, None, None, "accept-all"), {0, 10})
        self.assertEqual(Tpm.required_pcrs({}, runtime_policy(), None, "accept-all"), {config.IMA_PCR})
        self.assertEqual(Tpm.required_pcrs({}, copy.deepcopy(ima.EMPTY_RUNTIME_POLICY), None, "accept-all"), set())
        for key, value in (("excludes", ["/tmp/.*"]), ("ima-buf", {"x": ["aa" * 32]}), ("verification-keys", "k")):
            with self.subTest(key=key):
                policy = copy.deepcopy(ima.EMPTY_RUNTIME_POLICY)
                policy[key] = value
                self.assertEqual(Tpm.required_pcrs({}, policy, None, "accept-all"), {config.IMA_PCR})
        self.assertEqual(
            Tpm.required_pcrs({}, None, json.dumps({"some": "policy"}), "accept-all"), set(config.MEASUREDBOOT_PCRS)
        )
        self.assertEqual(Tpm.required_pcrs({}, None, json.dumps({}), "accept-all"), set())


class TestPushModeRequestsRequiredPcrs(unittest.TestCase):
    """Push mode must request PCR 10 and the IMA log whenever check_quote() requires PCR 10."""

    def engine(self, generator):
        policy = runtime_policy()
        policy["meta"]["generator"] = generator
        agent = MagicMock()
        agent.ima_policy.ima_policy = policy
        agent.ima_policy.generator = generator
        agent.mb_policy = None
        agent.tpm_policy = {}
        attestation = MagicMock()
        attestation.agent = agent
        return TPMEngine(attestation), policy

    def test_generators(self):
        for generator in ima.RUNTIME_POLICY_GENERATOR:
            with self.subTest(generator=generator.name):
                engine, policy = self.engine(generator)
                required = config.IMA_PCR in Tpm.required_pcrs({}, policy, None, "accept-all")
                self.assertEqual(engine.expects_ima_log, required)
                self.assertEqual(config.IMA_PCR in engine.required_pcr_nums, required)


class TestPushModePreviousPassWithoutImaLog(unittest.TestCase):
    """A previous pass without IMA log (e.g. the policy did not require it then) starts IMA verification over."""

    def engine(self, prev_has_ima_log):
        boot_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
        prev = MagicMock()
        prev.system_info.boot_time = boot_time
        prev.evidence.view.return_value.filter.return_value.to_list.return_value = (
            [MagicMock()] if prev_has_ima_log else []
        )
        attestation = MagicMock()
        attestation.agent.ima_policy.ima_policy = runtime_policy()
        attestation.system_info.boot_time = boot_time
        attestation.previous_passed_attestation = prev
        return TPMEngine(attestation), prev

    def test_offset_and_previous_ima_log(self):
        engine, _ = self.engine(prev_has_ima_log=False)
        item = MagicMock()
        item.capabilities.entry_count = 5
        # For an attestation without IMA log it returns None, and adds an error to that attestation
        with patch.object(TPMEngine, "_select_ima_log_item", return_value=None) as select:
            self.assertIsNone(engine.previous_passed_ima_log)
            self.assertEqual(engine._determine_ima_offset(item), 0)  # pylint: disable=protected-access
        select.assert_not_called()

    def test_previous_ima_log_reused(self):
        engine, _ = self.engine(prev_has_ima_log=True)
        prev_log = MagicMock(next_starting_offset=3)
        with patch.object(TPMEngine, "_select_ima_log_item", return_value=prev_log):
            self.assertIs(engine.previous_passed_ima_log, prev_log)
            item = MagicMock()
            item.capabilities.entry_count = 5
            self.assertEqual(engine._determine_ima_offset(item), 3)  # pylint: disable=protected-access


if __name__ == "__main__":
    unittest.main()
