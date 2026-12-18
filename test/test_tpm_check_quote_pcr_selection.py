"""CVE-2026-137397: PCR numbers must come from the signed quote, not from the unsigned pcrblob."""

import base64
import hashlib
import struct
import unittest
from test.tpm_quote_forge import make_ak, make_quote
from unittest.mock import patch

from keylime.common.algorithms import Hash
from keylime.failure import Component, Failure
from keylime.tpm.tpm_main import Tpm

NONCE = b"abcdefghijklmnopqrst"
PCR_VALUES = {i: hashlib.sha256(bytes([i])).digest() for i in range(24)}


def replace_pcrblob(quote, transform):
    quoteblob, sigblob, pcrblob = quote[1:].split(":")
    pcrblob = base64.b64encode(transform(base64.b64decode(pcrblob))).decode()
    return f"r{quoteblob}:{sigblob}:{pcrblob}"


class TestCheckQuotePcrSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # No measured boot log: do not load the parser, as it needs tpm2-tools
        no_log = ({}, None, {}, Failure(Component.MEASURED_BOOT))
        patcher = patch("keylime.tpm.tpm_main.mba.bootlog_parse", return_value=no_log)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        cls.key, cls.ak = make_ak()

    def check(self, quote, tpm_policy=None):
        return Tpm().check_quote(
            None, NONCE, None, quote, self.ak, tpm_policy=tpm_policy, hash_alg=Hash.SHA256, skip_clock_check=True
        )

    def test_honest_quote_accepted(self):
        tpm_policy = {"11": [PCR_VALUES[11].hex()], "mask": hex(1 << 11)}
        self.assertFalse(self.check(make_quote(self.key, NONCE, [11], PCR_VALUES), tpm_policy))

    def test_honest_multi_chunk_quote_accepted(self):
        pcrs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16]
        self.assertFalse(self.check(make_quote(self.key, NONCE, pcrs, PCR_VALUES)))

    def test_relabelled_pcr_rejected(self):
        # PCR 11 is signed, but the pcrblob claims PCR 15
        tpm_policy = {"15": [PCR_VALUES[11].hex()], "mask": hex(1 << 15)}
        failure = self.check(make_quote(self.key, NONCE, [11], PCR_VALUES, blob_pcrs=[15]), tpm_policy)
        self.assertTrue(failure)
        self.assertFalse(failure.recoverable)
        self.assertIn("differs from the signed PCR selection", failure.events[0].context)

    def test_permuted_pcrs_rejected(self):
        # PCRs 0, 1 are signed, but the pcrblob claims PCRs 1, 2
        tpm_policy = {"1": [PCR_VALUES[0].hex()], "2": [PCR_VALUES[1].hex()]}
        self.assertTrue(self.check(make_quote(self.key, NONCE, [0, 1], PCR_VALUES, blob_pcrs=[1, 2]), tpm_policy))

    def test_pcr_select_count_mismatch_rejected(self):
        quote = make_quote(self.key, NONCE, [0, 1], PCR_VALUES)
        self.assertTrue(self.check(replace_pcrblob(quote, lambda b: struct.pack("<I", 2) + b[4:])))

    def test_additional_bank_in_pcrblob_rejected(self):
        # Add an unsigned sha1 bank to the pcrblob
        def add_bank(blob):
            return blob[:12] + struct.pack("<HB", 0x0004, 3) + (1).to_bytes(3, "little") + b"\0\0" + blob[20:]

        quote = make_quote(self.key, NONCE, [0, 1], PCR_VALUES)
        self.assertTrue(self.check(replace_pcrblob(quote, add_bank)))


if __name__ == "__main__":
    unittest.main()
