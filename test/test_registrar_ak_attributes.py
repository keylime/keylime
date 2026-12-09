"""CVE-2026-137398: only restricted signing AKs bound to the TPM are accepted."""

import base64
import hashlib
import unittest
from test.tpm_quote_forge import make_ak, make_quote
from typing import cast
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import registry

from keylime.common.algorithms import Hash
from keylime.failure import Component, Failure
from keylime.models.base import db_manager
from keylime.models.registrar.registrar_agent import RegistrarAgent
from keylime.models.verifier.auth_session import AuthSession
from keylime.tpm import tpm2_objects
from keylime.tpm.tpm_main import Tpm

AK_ATTRS = tpm2_objects.AK_EXPECTED_ATTRS


class TestRegistrarAkAttributes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # pylint: disable=protected-access
        db_manager._engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
        db_manager._registry = registry()
        db_manager._service = "registrar"
        RegistrarAgent.process_schema()
        db_manager.registry.metadata.create_all(db_manager.engine)
        _, cls.ek = make_ak(tpm2_objects.EK_LOW_ATTRIBUTES)

    def register(self, aik_tpm):
        agent = cast(RegistrarAgent, RegistrarAgent.empty())
        agent.update(
            {
                "agent_id": "d432fbb3-d2f1-4a97-9ef7-75bd81c00000",
                "ek_tpm": base64.b64encode(self.ek).decode(),
                "aik_tpm": base64.b64encode(aik_tpm).decode(),
                "ip": "127.0.0.1",
                "port": 9002,
            }
        )
        return agent

    def assertAkRejected(self, attrs):
        agent = self.register(make_ak(attrs)[1])
        self.assertFalse(agent.changes_valid)
        self.assertTrue(agent.errors["aik_tpm"])

    def test_valid_ak_accepted(self):
        agent = self.register(make_ak(AK_ATTRS)[1])
        self.assertTrue(agent.changes_valid, agent.errors)

    def test_valid_ak_with_extra_attributes_accepted(self):
        agent = self.register(make_ak(AK_ATTRS | tpm2_objects.OA_NODA | tpm2_objects.OA_ADMINWITHPOLICY)[1])
        self.assertTrue(agent.changes_valid, agent.errors)

    def test_unrestricted_key_rejected(self):
        self.assertAkRejected(AK_ATTRS & ~tpm2_objects.OA_RESTRICTED)

    def test_non_signing_key_rejected(self):
        self.assertAkRejected(AK_ATTRS & ~tpm2_objects.OA_SIGN_ENCRYPT)

    def test_decryption_key_rejected(self):
        self.assertAkRejected((AK_ATTRS & ~tpm2_objects.OA_SIGN_ENCRYPT) | tpm2_objects.OA_DECRYPT)
        self.assertAkRejected(AK_ATTRS | tpm2_objects.OA_DECRYPT)

    def test_duplicable_key_rejected(self):
        self.assertAkRejected(AK_ATTRS & ~tpm2_objects.OA_FIXEDTPM)
        self.assertAkRejected(AK_ATTRS & ~tpm2_objects.OA_FIXEDPARENT)

    def test_imported_key_rejected(self):
        self.assertAkRejected(AK_ATTRS & ~tpm2_objects.OA_SENSITIVEDATAORIGIN)

    def test_malformed_ak_rejected(self):
        agent = self.register(b"NOT_A_TPM2B_PUBLIC_STRUCTURE")
        self.assertFalse(agent.changes_valid)
        self.assertTrue(agent.errors["aik_tpm"])


class TestCheckQuoteAkAttributes(unittest.TestCase):
    """AKs stored before the registrar validated them must be rejected when verifying quotes."""

    NONCE = b"abcdefghijklmnopqrst"

    @classmethod
    def setUpClass(cls):
        # No measured boot log: do not load the parser, as it needs tpm2-tools
        no_log = ({}, None, {}, Failure(Component.MEASURED_BOOT))
        patcher = patch("keylime.tpm.tpm_main.mba.bootlog_parse", return_value=no_log)
        patcher.start()
        cls.addClassCleanup(patcher.stop)

    def check(self, attrs):
        key, ak = make_ak(attrs)
        values = {i: hashlib.sha256(bytes([i])).digest() for i in range(24)}
        quote = make_quote(key, self.NONCE, [0, 1], values)
        return Tpm().check_quote(None, self.NONCE, None, quote, ak, hash_alg=Hash.SHA256, skip_clock_check=True)

    def test_valid_ak_accepted(self):
        self.assertFalse(self.check(AK_ATTRS))

    def test_unrestricted_ak_rejected(self):
        failure = self.check(AK_ATTRS & ~tpm2_objects.OA_RESTRICTED)
        self.assertTrue(failure)
        self.assertFalse(failure.recoverable)

    def test_decryption_ak_rejected(self):
        self.assertTrue(self.check(AK_ATTRS | tpm2_objects.OA_DECRYPT))


class TestReceivePopAkAttributes(unittest.TestCase):
    """Push mode must not issue a session token for an invalid AK."""

    def receive_pop(self, attrs):
        _, ak = make_ak(attrs)
        agent = MagicMock(agent_id="agent", ak_tpm=base64.b64encode(ak).decode())
        session = MagicMock(agent_id="agent", errors={})
        proof = {"message": base64.b64encode(b"attest").decode(), "signature": base64.b64encode(b"sig").decode()}
        data = {
            "data": {"attributes": {"authentication_provided": [{"authentication_type": "tpm_pop", "data": proof}]}}
        }
        with patch("keylime.models.verifier.auth_session.Tpm") as tpm:
            AuthSession.receive_pop(session, agent, data)
        return session, tpm.verify_tpm_object

    def test_valid_ak_verified(self):
        session, verify = self.receive_pop(AK_ATTRS)
        session._add_error.assert_not_called()  # pylint: disable=protected-access
        verify.assert_called_once()
        self.assertTrue(session.active)

    def test_unrestricted_ak_rejected(self):
        session, verify = self.receive_pop(AK_ATTRS & ~tpm2_objects.OA_RESTRICTED)
        session._add_error.assert_called_once()  # pylint: disable=protected-access
        self.assertEqual(session._add_error.call_args[0][0], "ak_tpm")  # pylint: disable=protected-access
        verify.assert_not_called()
        self.assertIsNot(session.active, True)


if __name__ == "__main__":
    unittest.main()
