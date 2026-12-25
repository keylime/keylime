"""Unit tests for the check of the TPM trust store at registrar startup."""

import os
import unittest
from unittest.mock import DEFAULT, Mock, patch

from keylime import cert_utils
from keylime.cmd import registrar

CERT_STORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tpm_cert_store"))


@patch.multiple(registrar, apply=DEFAULT, db_manager=DEFAULT, da_manager=DEFAULT, initialize_shared_memory=DEFAULT)
class TestRegistrarStartup(unittest.TestCase):
    """Issue #1559: malformed CA certificates are reported once, before the worker processes are forked."""

    def _run_main(self, action="warn"):
        """Run main() and return what was logged before and after forking."""
        env = {"KEYLIME_TENANT_TPM_CERT_STORE": CERT_STORE_DIR, "KEYLIME_REGISTRAR_MALFORMED_CERT_ACTION": action}
        before_fork = []

        def start_multi():
            before_fork.extend(log.output)
            # What a worker does when an agent registers with an IAK/IDevID issued by an unknown CA
            cert_utils.verify_cert(Mock(), CERT_STORE_DIR, "IAK", action)

        with patch.dict(os.environ, env), patch.object(cert_utils, "_checked_ca_certs", set()):
            with patch.object(registrar, "RegistrarServer") as mock_server:
                mock_server.return_value.start_multi.side_effect = start_multi
                with self.assertLogs("keylime", level="WARNING") as log:
                    registrar.main()

        return "\n".join(before_fork), log.output[len(before_fork) :]

    def test_malformed_ca_certs_are_reported_before_forking(self, **_mocks):
        for action, warnings in (("warn", 1), ("ignore", 0)):
            with self.subTest(action=action):
                before_fork, after_fork = self._run_main(action)
                self.assertEqual(before_fork.count("CA certificate(s)"), warnings, msg=before_fork)
                self.assertEqual(after_fork, ["ERROR:keylime.cert_utils:No Root CA matched IAK Certificate"])

    def test_unreadable_store_does_not_stop_startup(self, **_mocks):
        with patch("keylime.tpm_ek_ca.cert_loader", side_effect=PermissionError("unreadable")):
            before_fork, _ = self._run_main()
        self.assertIn("Error loading trusted certificates from the TPM cert store: unreadable", before_fork)


if __name__ == "__main__":
    unittest.main()
