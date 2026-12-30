import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from test.ca_test_env import CA_TEST_ENV, cert_key_env
from unittest import mock

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509 import load_der_x509_crl

from keylime import ca_impl_openssl, ca_util, cloud_verifier_common, crypto, fs_util

# Useful constants for the test
PACKAGE_ROOT = Path(__file__).parents[1]
CODE_ROOT = f"{PACKAGE_ROOT}/keylime/"

# Custom imports
sys.path.insert(0, CODE_ROOT)

_env_patcher = None


def setUpModule() -> None:
    global _env_patcher
    _env_patcher = mock.patch.dict(os.environ, CA_TEST_ENV)
    _env_patcher.start()


def tearDownModule() -> None:
    assert _env_patcher is not None
    _env_patcher.stop()


class CA_Util_Test(unittest.TestCase):
    def test_load_cert_by_path(self):
        curdir = os.path.dirname(os.path.abspath(__file__))
        cert_path = os.path.join(curdir, "data", "ca", "cacert.crt")
        cert = ca_util.load_cert_by_path(cert_path)

        self.assertEqual(cert.serial_number, 1)

    def test_ca_util(self):
        ca_util.read_password("42")

        # Create directory to be our working dir.
        working_dir = tempfile.mkdtemp()
        assert working_dir
        try:
            # cmd_init()
            ca_util.cmd_init(working_dir)

            # cmd_mkcert()
            ca_util.cmd_mkcert(working_dir, "foo bar")

            # cmd_certpkg()
            ca_util.cmd_certpkg(working_dir, "foo bar")

            # cmd_revoke()
            ca_util.cmd_revoke(working_dir, "foo bar")
        except Exception as e:
            self.fail(e)
        finally:
            # Remove temporary directory.
            shutil.rmtree(working_dir)

    def test_ca_import_priv_classic(self):
        curdir = os.path.dirname(os.path.abspath(__file__))
        keydir = os.path.join(curdir, "data", "ima_keys")
        ca_util.read_password("42")
        # Create directory to be our working dir.
        working_dir = tempfile.mkdtemp()
        assert working_dir
        try:
            fs_util.ch_dir(working_dir)
            ca_util.cmd_import_priv(working_dir, os.path.join(keydir, "rsa2048.pem"), 3)
            priv = ca_util.read_private(False)
            load_pem_private_key(bytes(priv[0]["ca"]), None, default_backend())
        except Exception as e:
            self.fail(e)
        finally:
            # Remove temporary directory.
            shutil.rmtree(working_dir)
            fs_util.ch_dir(curdir)

    def test_ca_import_priv_pkcs8(self):
        curdir = os.path.dirname(os.path.abspath(__file__))
        key = os.path.join(curdir, "data", "ca-private.pem")
        ca_util.read_password("42")
        # Create directory to be our working dir.
        working_dir = tempfile.mkdtemp()
        assert working_dir
        try:
            fs_util.ch_dir(working_dir)
            ca_util.cmd_import_priv(working_dir, key, 2)
            priv = ca_util.read_private(False)
            load_pem_private_key(bytes(priv[0]["ca"]), None, default_backend())
        except Exception as e:
            self.fail(e)
        finally:
            # Remove temporary directory.
            shutil.rmtree(working_dir)
            fs_util.ch_dir(curdir)


class TestCertKeyAlgorithm(unittest.TestCase):
    def setUp(self):
        ca_util.read_password("42")
        temp_dir = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(temp_dir.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp_dir.name)

    def test_rejected_values_change_nothing(self):
        ca_util.cmd_init(".")
        ca_util.cmd_mkcert(".", "server")
        before = {path: path.read_bytes() for path in Path(".").iterdir()}

        needs = "mldsa65 requires python-cryptography 49 and OpenSSL 3.5"
        for env, cryptography_version, openssl_version, message in (
            (cert_key_env("dsa"), "49.0.0", (3, 5), "cert_key_algorithm: 'dsa'.*: rsa, ecdsa, mldsa65"),
            (cert_key_env("ecdsa", "p256"), "49.0.0", (3, 5), "curve: 'p256'.*: secp256r1, secp384r1, secp521r1"),
            (cert_key_env("mldsa65"), "48.0.1", (3, 5), needs),
            (cert_key_env("mldsa65"), "49.0.0", (3, 4), needs),
        ):
            version_patch = mock.patch("cryptography.__version__", cryptography_version)
            openssl_patch = mock.patch("ssl.OPENSSL_VERSION_INFO", openssl_version)
            with self.subTest(env, openssl=openssl_version), mock.patch.dict(os.environ, env):
                with version_patch, openssl_patch:
                    with self.assertRaisesRegex(ValueError, message):
                        ca_util.cmd_init(".")
                    with self.assertRaisesRegex(ValueError, message):
                        ca_util.cmd_mkcert(".", "server")
                self.assertEqual({path: path.read_bytes() for path in Path(".").iterdir()}, before)

    def test_replace_key_with_shorter_one(self):
        ca_util.cmd_init(".")
        ca_util.cmd_mkcert(".", "server")
        with mock.patch.dict(os.environ, cert_key_env("ecdsa")):
            ca_util.cmd_mkcert(".", "server")

        key_pem = Path("server-private.pem").read_bytes()
        self.assertEqual(key_pem, ca_util.read_private()[0]["server"])
        key = load_pem_private_key(key_pem, None)
        assert isinstance(key, EllipticCurvePrivateKey)
        self.assertEqual(
            Path("server-public.pem").read_bytes(),
            key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
        )
        cert = ca_util.load_cert_by_path("server-cert.crt")
        self.assertEqual(Path("server-cert.crt").read_bytes(), cert.public_bytes(serialization.Encoding.PEM))

    def test_imported_intermediate_ca(self):
        root_cert, root_key, _ = ca_impl_openssl.mk_cacert("root")
        ca_cert, ca_key = ca_impl_openssl.mk_signed_cert(root_cert, root_key, "intermediate", 2)
        Path("cacert.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        ca_key_pem = ca_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        Path("ca.key").write_bytes(ca_key_pem)
        ca_util.cmd_import_priv(".", "ca.key", 2)
        ca_util.cmd_mkcert(".", "server")
        ca_util.load_cert_by_path("server-cert.crt").verify_directly_issued_by(ca_cert)

        crl = ca_impl_openssl.gencrl([3], Path("cacert.crt").read_text(encoding="utf-8"), ca_key_pem.decode())
        self.assertEqual(load_der_x509_crl(crl).issuer, ca_cert.subject)

    def test_imported_key_of_another_type_is_logged(self):
        ca_cert, _, _ = ca_impl_openssl.mk_cacert()
        Path("cacert.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        ec_key = PACKAGE_ROOT / "test" / "data" / "sign-runtime-policy" / "ec-p521-private.pem"
        ca_util.cmd_import_priv(".", str(ec_key), 2)
        with self.assertLogs("keylime.ca-util", "ERROR") as logs:
            ca_util.cmd_mkcert(".", "server")
        self.assertIn("Cert does not validate against CA", logs.output[0])

    def test_revocation_key_stays_rsa(self):
        with mock.patch.dict(os.environ, cert_key_env("ecdsa")):
            ca_util.cmd_init(".")
            ca_util.cmd_mkcert(".", "RevocationNotifier")

        agent = {key: "" for key in ("ip", "agent_id", "port", "tpm_policy", "meta_data")}
        agent["revocation_key"] = Path("RevocationNotifier-private.pem").read_text(encoding="utf-8")
        message = cloud_verifier_common.prepare_error(agent)
        pubkey = crypto.x509_import_pubkey(Path("RevocationNotifier-cert.crt").read_bytes())
        self.assertTrue(crypto.rsa_verify(pubkey, message["msg"], message["signature"]))
