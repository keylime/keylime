"""CVE-2026-137395: reject quotes whose signature does not verify."""

import base64
import hashlib
import unittest

try:
    from test.tpm_quote_forge import make_ak, make_quote
except ModuleNotFoundError:
    from tpm_quote_forge import make_ak, make_quote  # type: ignore[import-not-found]  # pylint: disable=import-error

from unittest.mock import patch

from keylime.common.algorithms import Hash
from keylime.failure import Component, Failure
from keylime.tpm.tpm_main import Tpm

NONCE = b"abcdefghijklmnopqrst"
PCR_VALUES = {i: hashlib.sha256(bytes([i])).digest() for i in range(24)}


class TestCheckQuoteSignature(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # No measured boot log: do not load the parser, as it needs tpm2-tools
        no_log = ({}, None, {}, Failure(Component.MEASURED_BOOT))
        patcher = patch("keylime.tpm.tpm_main.mba.bootlog_parse", return_value=no_log)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        cls.key, cls.ak = make_ak()

    def check(self, quote):
        return Tpm().check_quote(None, NONCE, None, quote, self.ak, hash_alg=Hash.SHA256, skip_clock_check=True)

    def test_valid_signature_accepted(self):
        self.assertFalse(self.check(make_quote(self.key, NONCE, [0, 1], PCR_VALUES)))

    def test_bad_signature_rejected(self):
        failure = self.check(make_quote(self.key, NONCE, [0, 1], PCR_VALUES, bad_signature=True))
        self.assertTrue(failure)
        self.assertFalse(failure.recoverable)
        self.assertTrue(failure.events[0].event_id.endswith(".quote_validation"))

    def test_wrong_ak_rejected(self):
        other_key, _ = make_ak()
        self.assertTrue(self.check(make_quote(other_key, NONCE, [0, 1], PCR_VALUES)))

    def test_exception_with_empty_message_rejected(self):
        with patch("keylime.tpm.tpm_main.tpm_util.checkquote", side_effect=Exception()):
            failure = self.check(make_quote(self.key, NONCE, [0, 1], PCR_VALUES))
        self.assertTrue(failure)
        self.assertFalse(failure.recoverable)

    def test_tpm2_checkquote_error_never_empty(self):
        quote = make_quote(self.key, NONCE, [0, 1], PCR_VALUES, bad_signature=True)
        # pylint: disable=protected-access
        pcrs, err = Tpm._tpm2_checkquote(base64.b64encode(self.ak).decode(), quote, NONCE.decode(), "sha256", False)
        self.assertEqual(pcrs, {})
        self.assertTrue(err)

    def test_tpm2_checkquote_success_returns_none(self):
        quote = make_quote(self.key, NONCE, [0, 1], PCR_VALUES)
        # pylint: disable=protected-access
        pcrs, err = Tpm._tpm2_checkquote(base64.b64encode(self.ak).decode(), quote, NONCE.decode(), "sha256", False)
        self.assertEqual(sorted(pcrs), [0, 1])
        self.assertIsNone(err)


if __name__ == "__main__":
    unittest.main()
