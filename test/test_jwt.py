import base64
import datetime
import errno
import ipaddress
import json
import os
import shutil
import stat
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from typing import Any, Literal, Tuple, cast
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from jwcrypto.common import JWException
from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS

from keylime.jwt import (
    DEFAULT_EXPIRATION_SECONDS,
    JwtIssuerUnresolvableError,
    JwtKeyError,
    JwtKeyIncompatibleError,
    JwtSigner,
    JwtSigningError,
    derive_issuer,
    generate_signing_key,
    load_signing_key,
    resolve_signing_key,
    validate_iss,
)


def decode_segment(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def verify_token(token: str, jwk: JWK) -> dict:
    verifier = JWS()
    verifier.deserialize(token)
    verifier.verify(jwk.public())
    return json.loads(verifier.payload.decode())


def mldsa_available() -> bool:
    """Feature probe: can this jwcrypto/cryptography build produce ML-DSA keys?"""
    try:
        JWK.generate(kty="AKP", alg="ML-DSA-65")  # type: ignore[call-overload]  # AKP missing from jwcrypto's type stubs
        return True
    except (JWException, ValueError, TypeError, ImportError, NotImplementedError):
        return False


class JwtSignerTest(unittest.TestCase):
    ISSUER = "https://verifier.example.com"

    signing_key: JWK

    def _signer(self, algorithm: str = "ES256", **kwargs) -> JwtSigner:
        self.signing_key = generate_signing_key(algorithm)
        return JwtSigner(self.signing_key, algorithm, issuer=self.ISSUER, **kwargs)

    # --- signing basics (AC1) ---

    def test_sign_es256_produces_valid_jwt(self):
        signer = self._signer("ES256")
        token = signer.sign({"sub": "default"})
        header = decode_segment(token.split(".", maxsplit=1)[0])
        self.assertEqual(header["alg"], "ES256")
        self.assertEqual(header["typ"], "JWT")
        claims = verify_token(token, self.signing_key)
        self.assertEqual(claims["sub"], "default")
        self.assertEqual(claims["iss"], self.ISSUER)

    def test_sign_supported_algorithm_variants(self):
        for algorithm in (
            "ES384",
            "ES512",
            "ES256K",
            "EdDSA",
            "Ed25519",
            "Ed448",
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
        ):
            with self.subTest(algorithm=algorithm):
                signer = self._signer(algorithm)
                token = signer.sign({"alg_test": algorithm})
                claims = verify_token(token, self.signing_key)
                self.assertEqual(claims["alg_test"], algorithm)

    # --- standard claims (AC5, AC6) ---

    def test_jti_unique_across_tokens(self):
        signer = self._signer()
        first = decode_segment(signer.sign({}).split(".")[1])
        second = decode_segment(signer.sign({}).split(".")[1])
        self.assertNotEqual(first["jti"], second["jti"])

    def test_exp_equals_iat_plus_expiration(self):
        signer = self._signer(expiration_seconds=300)
        claims = decode_segment(signer.sign({}).split(".")[1])
        self.assertEqual(claims["exp"], claims["iat"] + 300)
        self.assertEqual(claims["nbf"], claims["iat"])
        self.assertIsInstance(claims["iat"], int)
        self.assertIsInstance(claims["exp"], int)
        # iat must be anchored to wall-clock time, not a fixed value
        self.assertLess(abs(claims["iat"] - time.time()), 60)

    def test_custom_expiration_honored(self):
        signer = self._signer(expiration_seconds=60)
        claims = decode_segment(signer.sign({}).split(".")[1])
        self.assertEqual(claims["exp"], claims["iat"] + 60)

    def test_default_expiration_is_300(self):
        signer = self._signer()
        claims = decode_segment(signer.sign({}).split(".")[1])
        self.assertEqual(claims["exp"], claims["iat"] + DEFAULT_EXPIRATION_SECONDS)

    def test_invalid_expiration_rejected(self):
        jwk = generate_signing_key()
        for expiration in (0, -1, 86401, True):
            with self.subTest(expiration=expiration):
                with self.assertRaises(JwtSigningError):
                    JwtSigner(jwk, "ES256", issuer=self.ISSUER, expiration_seconds=expiration)

    def test_expiration_boundary_values_accepted(self):
        # 1 second and MAXIMUM_EXPIRATION_SECONDS are the smallest and
        # largest legal lifetimes; the bounds are inclusive
        for expiration in (1, 86400):
            with self.subTest(expiration=expiration):
                signer = self._signer(expiration_seconds=expiration)
                claims = decode_segment(signer.sign({}).split(".")[1])
                self.assertEqual(claims["exp"], claims["iat"] + expiration)

    # --- kid (AC4, signer half) ---

    def test_kid_is_rfc7638_thumbprint(self):
        jwk = generate_signing_key("ES256")
        signer = JwtSigner(jwk, "ES256", issuer=self.ISSUER)
        header = decode_segment(signer.sign({}).split(".", maxsplit=1)[0])
        self.assertEqual(header["kid"], jwk.thumbprint())
        self.assertEqual(signer.kid, jwk.thumbprint())

    def test_preset_kid_is_overwritten_by_thumbprint(self):
        # The kid is always the RFC 7638 derivation, even for a directly
        # constructed signer, so token and JWKS kids can never diverge
        jwk = generate_signing_key("ES256")
        jwk["kid"] = "attacker-chosen-kid"
        signer = JwtSigner(jwk, "ES256", issuer=self.ISSUER)
        header = decode_segment(signer.sign({}).split(".", maxsplit=1)[0])
        self.assertEqual(header["kid"], jwk.thumbprint())

    def test_fully_specified_ed_names_bind_the_curve(self):
        # RFC 9864 registers the fully-specified Ed25519/Ed448 identifiers
        # in place of the polymorphic EdDSA, and RFC 8812 names the curve
        # behind ES256K. In every case the static check binds the key curve
        # exactly, before the probe runs -- unlike EdDSA, which takes either
        # curve.
        cases: Tuple[Tuple[str, Literal["OKP", "EC"], str], ...] = (
            ("Ed25519", "OKP", "Ed448"),
            ("Ed448", "OKP", "Ed25519"),
            ("ES256K", "EC", "P-256"),
        )
        for algorithm, kty, wrong_curve in cases:
            with self.subTest(algorithm=algorithm):
                jwk = JWK.generate(kty=kty, crv=wrong_curve)
                with self.assertRaises(JwtKeyIncompatibleError):
                    JwtSigner(jwk, algorithm, issuer=self.ISSUER)

    def test_brainpool_operator_key_signs(self):
        # BP256R1 sits outside jwcrypto's DEFAULT JWS policy even though
        # the library can sign it once the algorithm is pinned -- so the
        # probe and sign() must pin the configured algorithm instead of
        # rejecting a working key at the default policy.
        pem = ec.generate_private_key(ec.BrainpoolP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = os.path.join(tmp_dir, "bp.pem")
            with open(path, "wb") as f:
                f.write(pem)
            os.chmod(path, 0o600)
            jwk = load_signing_key(path, None, "BP256R1")
        signer = JwtSigner(jwk, "BP256R1", issuer=self.ISSUER)
        token = signer.sign({"bp": True})
        header = decode_segment(token.split(".", maxsplit=1)[0])
        self.assertEqual(header["alg"], "BP256R1")
        # a default-policy verifier rejects it; a pinned one verifies
        verifier = JWS()
        verifier.allowed_algs = ["BP256R1"]
        verifier.deserialize(token)
        verifier.verify(jwk.public())

    def test_signer_isolated_from_caller_key_mutation(self):
        # jwcrypto keys are mutable: once constructed, the signer must not
        # follow later changes to the caller's JWK object. The token below
        # verifies against the public key captured BEFORE the mutation;
        # a signer sharing the caller's object would sign with the corrupted
        # scalar (or stamp the mutated kid) and fail this verification.
        key = generate_signing_key("ES256")
        public_before = key.public().export()
        signer = JwtSigner(key, "ES256", issuer=self.ISSUER)
        kid = signer.kid
        key["kid"] = "mutated-kid"
        key["crv"] = "P-384"
        # Swap in another key's private scalar (a format-valid value, so
        # jwcrypto accepts the mutation): a signer sharing the caller's
        # object would sign with the wrong key while stamping the old kid
        key["d"] = generate_signing_key("ES256")["d"]
        token = signer.sign({"sub": "frozen-key"})
        header = decode_segment(token.split(".", maxsplit=1)[0])
        self.assertEqual(header.get("kid"), kid)
        verifier = JWS()
        verifier.deserialize(token)
        verifier.verify(JWK.from_json(public_before))
        claims = json.loads(verifier.payload.decode())
        self.assertEqual(claims["sub"], "frozen-key")

    def test_non_finite_numeric_claims_rejected(self):
        # json.dumps serializes NaN/Infinity by default, producing a payload
        # no strict JSON consumer can parse; the signer must refuse it
        signer = self._signer()
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(JwtSigningError):
                    signer.sign({"measurement": value})

    # --- claims injection: the signer owns the standard claims ---

    def test_caller_cannot_forge_standard_claims(self):
        signer = self._signer()
        forged = {
            "iss": "https://evil.example.com",
            "exp": 4102444800,
            "jti": "fixed-value",
            "iat": 1,
            "nbf": 1,
        }
        claims = decode_segment(signer.sign(forged).split(".")[1])
        self.assertEqual(claims["iss"], self.ISSUER)
        self.assertEqual(claims["exp"], claims["iat"] + DEFAULT_EXPIRATION_SECONDS)
        self.assertNotEqual(claims["jti"], "fixed-value")
        self.assertNotEqual(claims["iat"], 1)
        self.assertEqual(claims["nbf"], claims["iat"])

    def test_caller_cannot_inject_header(self):
        signer = self._signer()
        # alg/kid/typ in the claims dict must never reach the header
        header = decode_segment(signer.sign({"alg": "HS256", "kid": "forged", "typ": "JWS"}).split(".", maxsplit=1)[0])
        self.assertEqual(header["alg"], "ES256")
        self.assertEqual(header["typ"], "JWT")
        self.assertEqual(header["kid"], signer.kid)

    # --- issuer: fail closed until set (12719 owns resolution) ---

    def test_sign_without_issuer_raises(self):
        jwk = generate_signing_key()
        signer = JwtSigner(jwk, "ES256")
        with self.assertRaises(JwtSigningError):
            signer.sign({})

    def test_issuer_fixed_at_construction(self):
        # There is deliberately no issuer setter: the issuer is resolved
        # once at startup (from jwt_issuer or the certificate SANs) and
        # validated there, so nothing downstream can sign with an issuer
        # that bypassed validation. setattr keeps the assignment dynamic:
        # a direct attribute write is a static type error against the
        # read-only property.
        signer = self._signer()
        with self.assertRaises(AttributeError):
            setattr(signer, "issuer", "https://other.example.com")
        claims = decode_segment(signer.sign({}).split(".")[1])
        self.assertEqual(claims["iss"], signer.issuer)

    # --- denylist (AC2) ---

    def test_denied_algorithm_rejected_on_operator_key_load(self):
        jwk = generate_signing_key("ES256")
        pem = jwk.export_to_pem(private_key=True, password=None)
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = os.path.join(tmp_dir, "denied-key.pem")
            with open(path, "wb") as f:
                f.write(pem)
            os.chmod(path, 0o600)
            for algorithm in ("HS256", "none", "HS384", "HS512"):
                with self.subTest(algorithm=algorithm):
                    with self.assertRaises(JwtSigningError):
                        load_signing_key(path, None, algorithm)

    def test_denied_algorithm_rejected_on_signer_construction(self):
        jwk = generate_signing_key("ES256")
        for algorithm in ("HS256", "none"):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(JwtSigningError):
                    JwtSigner(jwk, algorithm, issuer=self.ISSUER)

    def test_denied_algorithm_rejected_on_auto_generation(self):
        for algorithm in ("HS256", "none"):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(JwtSigningError):
                    generate_signing_key(algorithm)

    def test_empty_or_whitespace_algorithm_rejected(self):
        jwk = generate_signing_key("ES256")
        for algorithm in ("", "   "):
            with self.subTest(algorithm=algorithm):
                with self.assertRaises(JwtSigningError):
                    JwtSigner(jwk, algorithm, issuer=self.ISSUER)

    def test_symmetric_key_structurally_rejected(self):
        # Even if the algorithm string were bypassed, an oct key can never sign
        oct_key = JWK.generate(kty="oct", size=256)
        with self.assertRaises(JwtSigningError):
            JwtSigner(oct_key, "ES256", issuer=self.ISSUER)

    # --- key/algorithm compatibility (curve-level) ---

    def test_es256_with_p384_key_rejected(self):
        jwk = JWK.generate(kty="EC", crv="P-384")
        with self.assertRaises(JwtKeyIncompatibleError):
            JwtSigner(jwk, "ES256", issuer=self.ISSUER)

    def test_es256_with_rsa_key_rejected(self):
        # Key-type mismatch must be caught at construction, not first left
        # to the probe-sign: the error names the required key type
        jwk = JWK.generate(kty="RSA", size=3072)
        with self.assertRaises(JwtKeyIncompatibleError) as ctx:
            JwtSigner(jwk, "ES256", issuer=self.ISSUER)
        self.assertIn("requires a EC key", str(ctx.exception))

    def test_es512_with_p256_key_rejected(self):
        jwk = JWK.generate(kty="EC", crv="P-256")
        with self.assertRaises(JwtKeyIncompatibleError):
            JwtSigner(jwk, "ES512", issuer=self.ISSUER)

    def test_eddsa_with_x25519_key_rejected(self):
        # X25519 is OKP but a key-agreement curve; only the probe-sign
        # (or the explicit curve check) catches it
        jwk = JWK.generate(kty="OKP", crv="X25519")
        with self.assertRaises(JwtKeyIncompatibleError):
            JwtSigner(jwk, "EdDSA", issuer=self.ISSUER)

    def test_eddsa_with_ed448_key_signs(self):
        # RFC 8037 section 3.1 defines the EdDSA variant by the OKP key
        # subtype and registers Ed448 alongside Ed25519; the token carries
        # the interoperable alg name "EdDSA" either way
        jwk = JWK.generate(kty="OKP", crv="Ed448")
        signer = JwtSigner(jwk, "EdDSA", issuer=self.ISSUER)
        token = signer.sign({"curve": "Ed448"})
        header = decode_segment(token.split(".", maxsplit=1)[0])
        self.assertEqual(header["alg"], "EdDSA")
        claims = verify_token(token, jwk)
        self.assertEqual(claims["curve"], "Ed448")

    def test_eddsa_with_x448_key_rejected(self):
        jwk = JWK.generate(kty="OKP", crv="X448")
        with self.assertRaises(JwtKeyIncompatibleError):
            JwtSigner(jwk, "EdDSA", issuer=self.ISSUER)

    def test_eddsa_generation_default_is_ed25519(self):
        jwk = generate_signing_key("EdDSA")
        self.assertEqual(jwk.get("crv"), "Ed25519")

    def test_rsa_below_minimum_modulus_rejected(self):
        jwk = JWK.generate(kty="RSA", size=1024)
        with self.assertRaises(JwtKeyIncompatibleError):
            JwtSigner(jwk, "RS256", issuer=self.ISSUER)

    def test_rsa_2048_accepted_with_warning(self):
        jwk = JWK.generate(kty="RSA", size=2048)
        with self.assertLogs("keylime.jwt", level="WARNING"):
            signer = JwtSigner(jwk, "RS256", issuer=self.ISSUER)
        signer.sign({"ok": True})

    def test_unknown_algorithm_with_operator_key_gated_by_probe_sign(self):
        # An algorithm outside the map needs an operator key, and the
        # probe-sign is the gate. A wrong pairing passes no static check
        # (XX256 is unmapped) but must fail the probe-sign: an X25519 key
        # can never sign with it.
        x25519 = JWK.generate(kty="OKP", crv="X25519")
        with self.assertRaises(JwtKeyIncompatibleError):
            JwtSigner(x25519, "XX256", issuer=self.ISSUER)

    @unittest.skipUnless(mldsa_available(), "ML-DSA key support not available in this jwcrypto/cryptography build")
    def test_mapped_library_algorithm_without_generation_support_cannot_auto_generate(self):
        # ML-DSA is registered in jwcrypto but has no auto-generation
        # entry (AKP generation support varies by build); it needs an
        # operator-provided key.
        with self.assertRaises(JwtSigningError):
            generate_signing_key("ML-DSA-65")

    def test_unknown_algorithm_name_with_operator_key_fails_probe_sign(self):
        # A made-up algorithm name (not registered in JOSE at all, unlike
        # ES256K) can never sign; the probe-sign self-test is the gate and
        # must reject it with the self-test message
        jwk = JWK.generate(kty="EC", crv="P-256")
        with self.assertRaises(JwtKeyIncompatibleError) as ctx:
            JwtSigner(jwk, "XX256", issuer=self.ISSUER)
        self.assertIn("self-test failed", str(ctx.exception))

    def test_unknown_algorithm_name_cannot_auto_generate(self):
        with self.assertRaises(JwtSigningError):
            generate_signing_key("XX256")

    def test_es256k_operator_key_signs(self):
        # ES256K is in the map, so the static check binds the curve
        # (jwcrypto stores P-256K keys under their SEC name, secp256k1)
        # and the probe confirms the pairing end to end.
        jwk = JWK.generate(kty="EC", crv="P-256K")
        signer = JwtSigner(jwk, "ES256K", issuer=self.ISSUER)
        claims = verify_token(signer.sign({"agility": True}), jwk)
        self.assertTrue(claims["agility"])

    @unittest.skipUnless(mldsa_available(), "ML-DSA key support not available in this jwcrypto/cryptography build")
    def test_ml_dsa_operator_key_signs(self):
        # PQC path: ML-DSA keys are kty "AKP"; works wherever the installed
        # jwcrypto supports them, no version check needed
        jwk = JWK.generate(kty="AKP", alg="ML-DSA-65")  # type: ignore[call-overload]  # AKP missing from jwcrypto's type stubs
        signer = JwtSigner(jwk, "ML-DSA-65", issuer=self.ISSUER)
        claims = verify_token(signer.sign({"pqc": True}), jwk)
        self.assertTrue(claims["pqc"])
        self.assertEqual(signer.kid, jwk.thumbprint())


class JwtKeyLifecycleTest(unittest.TestCase):
    """Key loading, auto-generation, persistence (AC3, AC7, AC8, AC9)."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)
        self.key_path = os.path.join(self.tmp_dir, "jwt_signing_key.pem")

    def _write(self, data: bytes) -> None:
        """Write a key file with the permissions load_signing_key requires."""
        with open(self.key_path, "wb") as f:
            f.write(data)
        os.chmod(self.key_path, 0o600)

    def _self_signed_cert_pem(self) -> bytes:
        """Build a minimal self-signed certificate PEM (the classic
        jwt_signing_key-points-at-the-wrong-file mistake)."""
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "jwt-test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    def test_unsupported_pem_algorithm_is_wrapped(self):
        # cryptography raises UnsupportedAlgorithm (not a ValueError) for an
        # encrypted PEM with an unsupported cipher or an unsupported key
        # type; the JwtKeyError contract must hold there too instead of
        # leaking the library exception through startup.
        self._write(b"placeholder")
        with patch("keylime.jwt.JWK.from_pem", side_effect=UnsupportedAlgorithm("cipher not supported")):
            with self.assertRaises(JwtKeyError) as ctx:
                load_signing_key(self.key_path, None, "ES256")
        self.assertIn("cannot load JWT signing key", str(ctx.exception))

    def test_encrypted_pem_correct_password(self):
        jwk = generate_signing_key("ES256")
        encrypted = jwk.export_to_pem(private_key=True, password=b"secret")
        self._write(encrypted)
        loaded = load_signing_key(self.key_path, "secret", "ES256")
        self.assertEqual(loaded.thumbprint(), jwk.thumbprint())

    def test_encrypted_pem_wrong_password(self):
        jwk = generate_signing_key("ES256")
        encrypted = jwk.export_to_pem(private_key=True, password=b"secret")
        self._write(encrypted)
        with self.assertRaises(JwtKeyError):
            load_signing_key(self.key_path, "wrong", "ES256")

    def test_encrypted_pem_missing_password(self):
        jwk = generate_signing_key("ES256")
        encrypted = jwk.export_to_pem(private_key=True, password=b"secret")
        self._write(encrypted)
        with self.assertRaises(JwtKeyError):
            load_signing_key(self.key_path, None, "ES256")

    def test_public_key_pem_rejected_with_clear_error(self):
        jwk = generate_signing_key("ES256")
        self._write(jwk.export_to_pem(private_key=False, password=None))
        with self.assertRaises(JwtKeyError) as ctx:
            load_signing_key(self.key_path, None, "ES256")
        self.assertIn("no private key material", str(ctx.exception))

    def test_certificate_pem_rejected_with_clear_error(self):
        self._write(self._self_signed_cert_pem())
        with self.assertRaises(JwtKeyError) as ctx:
            load_signing_key(self.key_path, None, "ES256")
        self.assertIn("no private key material", str(ctx.exception))

    def test_public_pem_at_autogen_path_gets_remediation_message(self):
        jwk = generate_signing_key("ES256")
        self._write(jwk.export_to_pem(private_key=False, password=None))
        with self.assertRaises(JwtKeyError) as ctx:
            resolve_signing_key(None, None, "ES256", self.key_path)
        self.assertIn("Remove the file to regenerate", str(ctx.exception))

    def test_world_readable_key_file_is_hard_error(self):
        # Works when running as root: asserted via stat, not OS denial
        generate_signing_key("ES256", persist_path=self.key_path)
        os.chmod(self.key_path, 0o644)
        with self.assertRaises(JwtKeyError) as ctx:
            resolve_signing_key(None, None, "ES256", self.key_path)
        self.assertIn("group/world accessible", str(ctx.exception))
        # hard error, not a silent regeneration: the file is untouched
        self.assertTrue(os.path.exists(self.key_path))
        self.assertEqual(stat.S_IMODE(os.stat(self.key_path).st_mode), 0o644)

    def test_non_regular_file_is_hard_error(self):
        # A FIFO passes the permission check (0600) but must be rejected
        # before anything is read; the nonblocking open guarantees the
        # check cannot hang on a writer that never appears. The load runs
        # in a thread with a join timeout so a regression (blocking open)
        # fails the test instead of hanging the suite.
        fifo = os.path.join(self.tmp_dir, "key.fifo")
        try:
            os.mkfifo(fifo, 0o600)
        except (AttributeError, OSError):
            self.skipTest("os.mkfifo is not available")
        outcome = {}

        def load():
            try:
                load_signing_key(fifo, None, "ES256")
            except Exception as e:  # pylint: disable=broad-exception-caught
                outcome["error"] = e

        loader = threading.Thread(target=load)
        loader.start()
        loader.join(timeout=10)
        self.assertFalse(loader.is_alive(), "load_signing_key hung on a FIFO instead of rejecting it")
        self.assertIsInstance(outcome.get("error"), JwtKeyError)
        self.assertIn("not a regular file", str(outcome.get("error")))

    def test_symlinked_operator_key_loads(self):
        # Standard key-delivery layouts publish files as symlinks
        # (Kubernetes Secret volumes, certbot live/): the operator path
        # follows them. The fd-bound checks still apply to the target,
        # and the resolved path is logged.
        real = os.path.join(self.tmp_dir, "..data")
        os.mkdir(real, 0o700)
        target = os.path.join(real, "key.pem")
        jwk = generate_signing_key("ES256", persist_path=target)
        link = os.path.join(self.tmp_dir, "key.pem")
        os.symlink(os.path.join("..data", "key.pem"), link)
        with self.assertLogs("keylime.jwt", level="INFO") as logs:
            loaded = load_signing_key(link, None, "ES256")
        self.assertEqual(loaded.thumbprint(), jwk.thumbprint())
        self.assertTrue(any(str(target) in line for line in logs.output), logs.output)

    def test_symlinked_operator_key_target_checks_still_apply(self):
        # Following the symlink must not weaken the target checks: a
        # world-readable target is rejected exactly as a direct one is
        real = os.path.join(self.tmp_dir, "real.pem")
        generate_signing_key("ES256", persist_path=real)
        os.chmod(real, 0o644)
        link = os.path.join(self.tmp_dir, "link.pem")
        os.symlink("real.pem", link)
        with self.assertRaises(JwtKeyError) as ctx:
            load_signing_key(link, None, "ES256")
        self.assertIn("group/world accessible", str(ctx.exception))

    def test_symlinked_autogen_key_is_hard_error(self):
        # A symlink planted at the auto-generation path is a hard error,
        # not a followed load and not a silent regeneration (which would
        # rotate the kid without operator intent): the verifier owns
        # that directory, so a symlink there is refused outright
        real = os.path.join(self.tmp_dir, "real.pem")
        generate_signing_key("ES256", persist_path=real)
        autogen = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        os.makedirs(os.path.dirname(autogen), mode=0o700)
        os.symlink(real, autogen)
        with self.assertRaises(JwtKeyError) as ctx:
            resolve_signing_key(None, None, "ES256", autogen)
        self.assertIn("symlinks are refused", str(ctx.exception))
        self.assertTrue(os.path.islink(autogen))

    def test_directory_as_key_path_is_hard_error(self):
        with self.assertRaises(JwtKeyError) as ctx:
            load_signing_key(self.tmp_dir, None, "ES256")
        self.assertIn("not a regular file", str(ctx.exception))

    def test_nonexistent_key_file_is_hard_error(self):
        with self.assertRaises(JwtKeyError):
            load_signing_key(os.path.join(self.tmp_dir, "absent.pem"), None, "ES256")

    # --- auto-generation (AC7, AC8) ---

    def test_autogenerate_es256_and_sign(self):
        jwk = generate_signing_key("ES256", persist_path=self.key_path)
        signer = JwtSigner(jwk, "ES256", issuer="https://v.example.com")
        claims = verify_token(signer.sign({"auto": True}), jwk)
        self.assertTrue(claims["auto"])
        self.assertTrue(os.path.exists(self.key_path))

    def test_autogenerate_ps384_makes_rsa_key(self):
        jwk = generate_signing_key("PS384", persist_path=self.key_path)
        self.assertEqual(jwk.get("kty"), "RSA")
        signer = JwtSigner(jwk, "PS384", issuer="https://v.example.com")
        verify_token(signer.sign({}), jwk)

    def test_autogenerate_rsa_key_size(self):
        # Auto-generated RSA keys are RSA_GENERATION_SIZE bits, not the
        # 2048-bit minimum operator keys may use. The size is decoded from
        # the public modulus independently of the module's own helper, so a
        # bug in _rsa_modulus_size cannot hide behind this assertion.
        jwk = generate_signing_key("RS256", persist_path=self.key_path)
        n = jwk.export_public(as_dict=True)["n"]
        modulus = int.from_bytes(base64.urlsafe_b64decode(n + "=" * (-len(n) % 4)), "big")
        self.assertEqual(modulus.bit_length(), 3072)

    # --- persistence and restart reuse (AC9) ---

    def test_persisted_key_reused_across_restarts(self):
        first = generate_signing_key("ES256", persist_path=self.key_path)
        resolved = resolve_signing_key(None, None, "ES256", self.key_path)
        self.assertEqual(resolved.thumbprint(), first.thumbprint())
        self.assertEqual(resolved.get("kid"), first.get("kid"))

    def test_deleted_key_file_regenerates_new_kid(self):
        first = generate_signing_key("ES256", persist_path=self.key_path)
        os.unlink(self.key_path)
        second = resolve_signing_key(None, None, "ES256", self.key_path)
        self.assertNotEqual(second.thumbprint(), first.thumbprint())

    def test_corrupt_key_file_is_hard_error_not_regenerated(self):
        generate_signing_key("ES256", persist_path=self.key_path)
        self._write(b"not a pem file at all")
        with self.assertRaises(JwtKeyError):
            resolve_signing_key(None, None, "ES256", self.key_path)
        # the corrupt file must still be there (no silent regeneration)
        self.assertTrue(os.path.exists(self.key_path))

    def test_unreadable_key_file_is_hard_error(self):
        if os.getuid() == 0:
            self.skipTest("permission checks do not apply when running as root")
        generate_signing_key("ES256", persist_path=self.key_path)
        os.chmod(self.key_path, 0o000)
        with self.assertRaises(JwtKeyError):
            resolve_signing_key(None, None, "ES256", self.key_path)

    def test_algorithm_change_is_hard_error_until_operator_acts(self):
        # A persisted key that cannot serve the configured algorithm is a
        # hard error, like any other unusable file: nothing is regenerated
        # while the file exists, so the kid cannot rotate silently. The
        # operator decides -- revert the algorithm, remove the file (which
        # regenerates and rotates), or bring an operator key.
        first = generate_signing_key("ES256", persist_path=self.key_path)
        with open(self.key_path, "rb") as f:
            key_before = f.read()
        with self.assertRaises(JwtKeyError) as ctx:
            resolve_signing_key(None, None, "PS384", self.key_path)
        self.assertIn("remove the file to generate a new key", str(ctx.exception))
        self.assertIn(str(first.get("kid")), str(ctx.exception))
        # the stored key and its kid survive untouched
        with open(self.key_path, "rb") as f:
            self.assertEqual(f.read(), key_before)
        self.assertEqual(resolve_signing_key(None, None, "ES256", self.key_path).thumbprint(), first.thumbprint())
        # and only the operator's removal unlocks regeneration
        os.unlink(self.key_path)
        rotated = resolve_signing_key(None, None, "PS384", self.key_path)
        self.assertEqual(rotated.get("kty"), "RSA")
        self.assertNotEqual(rotated.thumbprint(), first.thumbprint())

    def test_unmapped_algorithm_without_persisted_key_gives_map_error(self):
        with self.assertRaises(JwtSigningError) as ctx:
            resolve_signing_key(None, None, "XX256", self.key_path)
        self.assertIn("extend the algorithm key-type map", str(ctx.exception))

    def test_unmapped_algorithm_with_incompatible_persisted_key_is_hard_error(self):
        # An unmapped algorithm gates on the probe; a persisted key it
        # cannot sign with is the same hard error as the mapped mismatch:
        # nothing regenerates while the file exists.
        generate_signing_key("ES256", persist_path=self.key_path)
        with self.assertRaises(JwtKeyError) as ctx:
            resolve_signing_key(None, None, "XX256", self.key_path)
        self.assertIn("not compatible with the configured algorithm", str(ctx.exception))
        self.assertIn("remove the file to generate a new key", str(ctx.exception))

    def test_unreadable_key_directory_fails_before_touching_the_key(self):
        # A directory that can be written but no longer read (0300) passes
        # the mode and owner checks. Without the pre-open, mkstemp and the
        # replace would succeed and only the post-rename sync would fail
        # -- after the previous key was already destroyed. With it, the
        # failure lands before anything is written and the key survives.
        if os.getuid() == 0:
            self.skipTest("directory read checks do not apply when running as root")
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        os.makedirs(os.path.dirname(path), mode=0o700)
        generate_signing_key("ES256", persist_path=path)
        with open(path, "rb") as f:
            key_before = f.read()
        os.chmod(os.path.dirname(path), 0o300)
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=path)
        self.assertIn("Nothing was written", str(ctx.exception))
        # restore read access for the assertions and cleanup
        os.chmod(os.path.dirname(path), 0o700)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), key_before)
        self.assertEqual(
            [
                n
                for n in os.listdir(os.path.dirname(path))
                if n.startswith(".jwt_signing_key.") and not n.endswith(".lock")
            ],
            [],
        )

    def test_es256k_persisted_key_is_used(self):
        # ES256K is mapped: the static check matches secp256k1 (jwcrypto's
        # stored name for the P-256K curve) and the resolution succeeds.
        jwk = JWK.generate(kty="EC", crv="P-256K")
        self._write(jwk.export_to_pem(private_key=True, password=None))
        resolved = resolve_signing_key(None, None, "ES256K", self.key_path)
        self.assertEqual(resolved.thumbprint(), jwk.thumbprint())

    def test_fresh_directory_never_partially_initialized_under_hostile_umask(self):
        # The directory is created by a single atomic mkdir under a pinned
        # umask, so the mode is 0700 by mechanism: no chmod window, no
        # temporary directory, regardless of the process umask. Under
        # umask 0277 a naive mkdir(0o700) would yield 0500 -- this is the
        # load-bearing oracle for the umask pinning.
        old_umask = os.umask(0o277)
        self.addCleanup(os.umask, old_umask)
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        generate_signing_key("ES256", persist_path=path)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        self.assertTrue(os.path.exists(path))
        # there is no temp-directory stage at all; keep the property
        # pinned so a future rewrite cannot reintroduce one
        leftovers = [n for n in os.listdir(self.tmp_dir) if n.startswith(".signing.tmp.")]
        self.assertEqual(leftovers, [])

    def test_concurrent_directory_creation_reuses_winner(self):
        # Two processes can race to create signing/. mkdir is atomic: the
        # loser gets EEXIST and must validate the winner's directory and
        # proceed to the lock -- not crash, and not clobber it (rename()
        # would have silently replaced the winner's empty directory, the
        # race that forced the direct-mkdir design). The deterministic
        # variant of this race is covered by
        # test_directory_creation_race_loser_validates_winner; this test
        # exercises the real scheduling.
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        errors = []
        barrier = threading.Barrier(2)

        def resolve():
            barrier.wait()
            try:
                resolve_signing_key(None, None, "ES256", path)
            except Exception as e:  # pylint: disable=broad-exception-caught
                errors.append(e)

        threads = [threading.Thread(target=resolve) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        # no temp-dir stage exists to leak
        leftovers = [n for n in os.listdir(self.tmp_dir) if n.startswith(".signing.tmp.")]
        self.assertEqual(leftovers, [])

    def test_directory_creation_race_loser_validates_winner(self):
        # Deterministic injection of the creation race: the patched mkdir
        # plays the winner (publishing the directory) and then raises
        # FileExistsError, so the resolver takes the loser path. It must
        # validate the winner's directory and proceed -- not abort, not
        # replace it.
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        key_dir = os.path.dirname(path)
        real_mkdir = os.mkdir

        def racing_mkdir(p, mode=0o777, *, dir_fd=None):
            if p == key_dir:
                real_mkdir(p, 0o700)
                raise FileExistsError(errno.EEXIST, "lost the race", p)
            return real_mkdir(p, mode, dir_fd=dir_fd)

        with patch("keylime.jwt.os.mkdir", side_effect=racing_mkdir):
            generate_signing_key("ES256", persist_path=path)
        self.assertTrue(os.path.exists(path))
        self.assertEqual(stat.S_IMODE(os.stat(key_dir).st_mode), 0o700)

    def test_symlink_at_key_dir_rejected(self):
        # A symlink at the signing-directory path is not followed: isdir()
        # would resolve it and silently accept unknown state behind the
        # link.
        real_dir = os.path.join(self.tmp_dir, "real-signing")
        os.mkdir(real_dir, 0o700)
        link = os.path.join(self.tmp_dir, "signing")
        os.symlink(real_dir, link)
        path = os.path.join(link, "jwt.pem")
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=path)
        self.assertIn("not a directory", str(ctx.exception))
        self.assertFalse(os.path.exists(path))

    def test_regular_file_at_key_dir_rejected(self):
        # A regular file where the signing directory should be is a clear
        # misconfiguration, reported as such rather than as a permissions
        # accident.
        key_dir = os.path.join(self.tmp_dir, "signing")
        with open(key_dir, "w", encoding="utf-8") as f:
            f.write("not a directory")
        path = os.path.join(key_dir, "jwt.pem")
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=path)
        self.assertIn("not a directory", str(ctx.exception))

    def test_missing_work_dir_tree_created_private(self):
        # A working directory that does not exist yet (custom KEYLIME_DIR
        # plus an external database leaves nothing else to create it) is
        # built component by component, each with mode 0700 by mechanism
        # under the pinned umask -- the previous makedirs left
        # intermediate components at the default mode and failed outright
        # when the parent was missing at mkdtemp time.
        old_umask = os.umask(0o027)
        self.addCleanup(os.umask, old_umask)
        work_dir = os.path.join(self.tmp_dir, "var", "lib", "keylime")
        path = os.path.join(work_dir, "signing", "jwt.pem")
        generate_signing_key("ES256", persist_path=path)
        for component in (
            os.path.join(self.tmp_dir, "var"),
            os.path.join(self.tmp_dir, "var", "lib"),
            work_dir,
            os.path.join(work_dir, "signing"),
        ):
            self.assertEqual(stat.S_IMODE(os.stat(component).st_mode), 0o700)
        self.assertTrue(os.path.exists(path))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_race_with_file_at_missing_component_reports_key_error(self):
        # A racing process that creates a FILE where a missing working
        # directory component was about to be created must surface as
        # the documented JwtKeyError, not a raw FileExistsError: the
        # bare re-raise in the FileExistsError handler is never seen
        # by its sibling OSError handler, and nothing up the call
        # chain wraps it either. The race is exercised by planting the
        # file before the walk reaches that component.
        work_dir = os.path.join(self.tmp_dir, "var", "lib", "keylime")
        path = os.path.join(work_dir, "signing", "jwt.pem")

        def _race_like_creator(component):
            # Simulate the racing process: the component appears as a
            # regular file between the lexists walk and the mkdir.
            with open(component, "w", encoding="utf-8") as f:
                f.write("not a directory")
            raise FileExistsError(component)

        with patch("keylime.jwt._mkdir_pinned", side_effect=_race_like_creator):
            with self.assertRaises(JwtKeyError) as ctx:
                generate_signing_key("ES256", persist_path=path)
        self.assertIn("cannot create working directory component", str(ctx.exception))
        self.assertIn("not a directory", str(ctx.exception))

    def test_persisted_file_permissions(self):
        generate_signing_key("ES256", persist_path=self.key_path)
        mode = stat.S_IMODE(os.stat(self.key_path).st_mode)
        self.assertEqual(mode, 0o600)
        # assert on a directory created by the persistence code itself
        sub = os.path.join(self.tmp_dir, "signing", "k.pem")
        generate_signing_key("ES256", persist_path=sub)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(sub)).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(sub).st_mode), 0o600)

    def test_persist_rejects_group_accessible_directory(self):
        # A pre-existing directory looser than 0700 is a hard error: with
        # write access to it, a local user can replace the persisted key,
        # so persisting under it would give false assurance
        loose_dir = os.path.join(self.tmp_dir, "loose")
        os.mkdir(loose_dir, 0o755)
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=os.path.join(loose_dir, "k.pem"))
        self.assertIn("chmod 700", str(ctx.exception))
        self.assertFalse(os.path.exists(os.path.join(loose_dir, "k.pem")))

    def test_signing_key_directory_owned_by_other_user_rejected(self):
        # Mode alone gives false assurance when the directory belongs to
        # somebody else: that account can replace the stored key and the
        # lock file even inside a 0700 directory that the verifier can
        # write into. Especially for a privileged verifier, which writes
        # regardless of mode, the ownership check is what closes the
        # planted-entry case.
        if os.getuid() != 0:
            self.skipTest("requires root to chown")
        foreign_dir = os.path.join(self.tmp_dir, "foreign")
        os.mkdir(foreign_dir, 0o700)
        os.chown(foreign_dir, 1, 1)
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=os.path.join(foreign_dir, "k.pem"))
        self.assertIn("chown", str(ctx.exception))
        self.assertFalse(os.path.exists(os.path.join(foreign_dir, "k.pem")))

    def test_signing_key_directory_mode_000_repaired_by_owner(self):
        # A crash between the directory creation and its chmod (or a
        # umask-0777 creator) strands a mode-000 directory the owner can no
        # longer open. chmod by path needs ownership, not access permission,
        # so the next start repairs the owner bits instead of failing
        # every boot from that point on.
        dead_dir = os.path.join(self.tmp_dir, "dead")
        os.mkdir(dead_dir, 0o700)
        os.chmod(dead_dir, 0o000)
        generate_signing_key("ES256", persist_path=os.path.join(dead_dir, "k.pem"))
        self.assertEqual(stat.S_IMODE(os.stat(dead_dir).st_mode), 0o700)
        self.assertTrue(os.path.exists(os.path.join(dead_dir, "k.pem")))

    def test_group_accessible_stranded_directory_is_not_laundered(self):
        # A directory with group bits AND no owner bits must not be repaired
        # into acceptance: the group/world policy applies to the mode as
        # found, and repair-first would silently wipe the very bits the
        # directory is rejected for. A pure mode-000 directory still gets
        # the repair; see test_signing_key_directory_mode_000_repaired_by_owner.
        stranded_dir = os.path.join(self.tmp_dir, "stranded-group")
        os.mkdir(stranded_dir, 0o700)
        # 0070: no owner bits, group access -- the launderable case
        os.chmod(stranded_dir, 0o0070)
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=os.path.join(stranded_dir, "k.pem"))
        self.assertIn("group/world accessible", str(ctx.exception))
        self.assertEqual(stat.S_IMODE(os.stat(stranded_dir).st_mode), 0o0070)
        self.assertFalse(os.path.exists(os.path.join(stranded_dir, "k.pem")))

    def test_directory_sync_failing_filesystem_still_persists(self):
        # The parent-directory sync (first call) and the rename sync
        # (third call) are best-effort durability: a filesystem without
        # directory fsync support must not fail the boot -- the key file
        # sync in the middle remains mandatory. Exactly three fsync calls
        # happen on this path, so a flow change fails the mock too.
        path = os.path.join(self.tmp_dir, "signing", "jwt.pem")
        unsupported = [
            OSError(errno.ENOTSUP, "no dir fsync support"),
            None,
            OSError(errno.ENOTSUP, "no dir fsync support"),
        ]
        with patch("keylime.jwt.os.fsync", side_effect=unsupported):
            generate_signing_key("ES256", persist_path=path)
        self.assertTrue(os.path.exists(path))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_directory_sync_real_io_error_is_persistence_failure(self):
        # ENOTSUP/EINVAL warn and let the boot continue; any other fsync
        # error is a real I/O failure and must not hide behind the
        # warning. The replace already happened when it fires, so the
        # error says the new key is in place and the old one is gone --
        # it does not suggest rolling back.
        path = os.path.join(self.tmp_dir, "signing", "jwt.pem")
        os.makedirs(os.path.dirname(path), mode=0o700)
        with open(path, "wb") as f:
            f.write(b"old")
        # Three fsyncs on the preexisting-directory path: parent, key file,
        # rename. EIO lands on the rename sync -- after the replace.
        with patch("keylime.jwt.os.fsync", side_effect=[None, None, OSError(errno.EIO, "I/O error")]):
            with self.assertRaises(JwtKeyError) as ctx:
                generate_signing_key("ES256", persist_path=path)
        self.assertIn("already in place", str(ctx.exception))
        # the replacement did happen: the old content is gone
        with open(path, "rb") as f:
            self.assertNotEqual(f.read(), b"old")

    def test_parent_sync_real_io_error_is_clear_startup_failure(self):
        # ENOTSUP/EINVAL from the parent sync warn, but a real I/O error
        # must fail the boot clearly. The parent sync runs BEFORE anything
        # is written into the directory, so the failure leaves no partial
        # state and the next start safely retries.
        path = os.path.join(self.tmp_dir, "signing", "jwt.pem")
        os.makedirs(os.path.dirname(path), mode=0o700)
        with patch("keylime.jwt.os.fsync", side_effect=[OSError(errno.EIO, "I/O error")]):
            with self.assertRaises(JwtKeyError) as ctx:
                generate_signing_key("ES256", persist_path=path)
        self.assertIn("Nothing was written", str(ctx.exception))
        self.assertEqual(os.listdir(os.path.dirname(path)), [])

    def test_parent_directory_synced_for_preexisting_signing_dir(self):
        # The parent sync is not only for the boot that created the
        # directory: a creator that died before its own sync leaves the
        # directory entry's durability unproven, so every later start
        # repeats it -- existence of the directory proves nothing. Exactly
        # three fsyncs on this path (parent, key file, rename), so removing
        # the existing-branch sync fails this count.
        path = os.path.join(self.tmp_dir, "signing", "jwt.pem")
        os.makedirs(os.path.dirname(path), mode=0o700)
        with patch("keylime.jwt.os.fsync", side_effect=[None, None, None]) as sync:
            generate_signing_key("ES256", persist_path=path)
        self.assertEqual(sync.call_count, 3)
        self.assertTrue(os.path.exists(path))

    def test_generate_probes_candidate_key_before_persisting(self):
        # A candidate that fails the self-test must never reach the disk:
        # the probe runs before the atomic replace, so the previous key and
        # its kid survive a failing candidate untouched (and no temporary
        # file is left behind either).
        first = generate_signing_key("ES256", persist_path=self.key_path)
        with open(self.key_path, "rb") as f:
            key_before = f.read()
        with patch("keylime.jwt._probe_sign", side_effect=JwtKeyIncompatibleError("probe failed")):
            with self.assertRaises(JwtKeyIncompatibleError):
                generate_signing_key("ES256", persist_path=self.key_path)
        with open(self.key_path, "rb") as f:
            self.assertEqual(f.read(), key_before)
        self.assertEqual(resolve_signing_key(None, None, "ES256", self.key_path).thumbprint(), first.thumbprint())
        leftovers = [
            n for n in os.listdir(self.tmp_dir) if n.startswith(".jwt_signing_key.") and not n.endswith(".lock")
        ]
        self.assertEqual(leftovers, [])

    def test_key_file_owned_by_another_user_rejected(self):
        # The verifier typically runs as root and reads any 0600 file
        # regardless of owner, so the mode check alone would accept a key
        # planted by a local user with write access to the key's
        # directory. Ownership closes that. Only meaningful as root (a
        # non-root process cannot read someone else's 0600 file anyway,
        # and cannot chown to test it).
        if os.getuid() != 0:
            self.skipTest("requires root to chown")
        jwk = generate_signing_key("ES256")
        self._write(jwk.export_to_pem(private_key=True, password=None))
        os.chown(self.key_path, 1, 1)
        with self.assertRaises(JwtKeyError) as ctx:
            load_signing_key(self.key_path)
        self.assertIn("planted", str(ctx.exception))

    def test_key_file_owned_by_running_user_accepted(self):
        jwk = generate_signing_key("ES256")
        self._write(jwk.export_to_pem(private_key=True, password=None))
        loaded = load_signing_key(self.key_path)
        self.assertEqual(loaded.get("kid"), jwk.get("kid"))

    def test_persist_unwritable_directory_is_clear_error(self):
        # A read-only key directory fails at mkstemp; the error must be a
        # JwtKeyError naming the directory, not a raw PermissionError
        if os.getuid() == 0:
            self.skipTest("permission checks do not apply when running as root")
        noperm_dir = os.path.join(self.tmp_dir, "noperm")
        os.mkdir(noperm_dir, 0o500)
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=os.path.join(noperm_dir, "k.pem"))
        self.assertIn(noperm_dir, str(ctx.exception))
        self.assertIn("temporary file", str(ctx.exception))

    def test_persist_key_directory_is_a_file_is_clear_error(self):
        # makedirs over an existing regular file fails; wrapped, not a raw
        # FileExistsError
        blocker = os.path.join(self.tmp_dir, "blocker")
        with open(blocker, "wb") as f:
            f.write(b"not a directory")
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=os.path.join(blocker, "k.pem"))
        self.assertIn(blocker, str(ctx.exception))

    def test_persist_target_is_a_directory_is_clear_error(self):
        # os.replace onto a directory fails at the final step; wrapped, not
        # a raw IsADirectoryError, and the temporary file is cleaned up
        target_dir = os.path.join(self.tmp_dir, "target")
        os.mkdir(target_dir, 0o700)
        with self.assertRaises(JwtKeyError) as ctx:
            generate_signing_key("ES256", persist_path=target_dir)
        self.assertIn("persist", str(ctx.exception))
        leftovers = [n for n in os.listdir(self.tmp_dir) if n.startswith(".jwt_signing_key.")]
        self.assertEqual(leftovers, [])

    def test_password_with_empty_key_path_warns(self):
        generate_signing_key("ES256", persist_path=self.key_path)
        with self.assertLogs("keylime.jwt", level="WARNING") as logs:
            resolve_signing_key(None, "some-password", "ES256", self.key_path)
        # the message names both options, so the operator knows which one
        # to fix
        self.assertTrue(
            any("jwt_signing_key_password is set but jwt_signing_key is empty" in line for line in logs.output),
            logs.output,
        )

    def test_missing_operator_key_is_fatal_without_autogen_fallback(self):
        # A typo in jwt_signing_key (or an unmounted secret volume) must
        # stop the verifier; it must never silently fall back to an
        # auto-generated key that relying parties were never provisioned
        # to trust
        absent = os.path.join(self.tmp_dir, "absent.pem")
        autogen = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        with self.assertRaises(JwtKeyError):
            resolve_signing_key(absent, None, "ES256", autogen)
        self.assertFalse(os.path.exists(autogen))

    def test_permission_check_uses_the_opened_file(self):
        # The checks must read the opened file descriptor, not re-stat
        # the path: a file swapped in at the path between the open and
        # the check must not influence the judgment of what was opened.
        # Here the opened file is group-readable (must be rejected) and
        # the decoy swapped onto the path is 0600.
        generate_signing_key("ES256", persist_path=self.key_path)
        os.chmod(self.key_path, 0o644)
        decoy = os.path.join(self.tmp_dir, "decoy.pem")
        generate_signing_key("ES256", persist_path=decoy)
        real_open = os.open

        def open_then_swap(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if path == self.key_path:
                os.replace(decoy, path)
            return fd

        with patch("keylime.jwt.os.open", side_effect=open_then_swap):
            with self.assertRaises(JwtKeyError) as ctx:
                load_signing_key(self.key_path, None, "ES256")
        self.assertIn("group/world accessible", str(ctx.exception))

    def test_operator_key_path_used_when_configured(self):
        jwk = generate_signing_key("ES256")
        pem = jwk.export_to_pem(private_key=True, password=None)
        self._write(pem)
        resolved = resolve_signing_key(self.key_path, None, "ES256", "/nonexistent/autogen.pem")
        self.assertEqual(resolved.thumbprint(), jwk.thumbprint())

    def test_operator_key_corruption_is_hard_error(self):
        self._write(b"garbage")
        with self.assertRaises(JwtKeyError):
            resolve_signing_key(self.key_path, None, "ES256", None)

    # --- concurrent resolution (multiple instances, restart overlap) ---

    def test_lock_file_mode_repaired_before_use(self):
        # A creator that died between open and its fchmod under a
        # restrictive umask leaves a mode-000 lock file behind. The next
        # start must repair it (its owner may chmod without read access)
        # and keep converging on the same lock inode, not fail forever.
        first = resolve_signing_key(None, None, "ES256", self.key_path)
        lock_path = os.path.join(os.path.dirname(self.key_path), f".{os.path.basename(self.key_path)}.lock")
        self.assertTrue(os.path.exists(lock_path))
        os.chmod(lock_path, 0o000)
        resolved = resolve_signing_key(None, None, "ES256", self.key_path)
        self.assertEqual(resolved.thumbprint(), first.thumbprint())
        self.assertEqual(stat.S_IMODE(os.stat(lock_path).st_mode), 0o600)

    def test_concurrent_resolution_converges_on_one_kid(self):
        # Two verifier processes resolving a fresh shared path must end up
        # with the same key: the persisted file and every in-memory signer
        # agree on one kid, so no process silently rotates on the next
        # start. The barrier maximizes overlap; under the lock the result
        # is deterministic, not probabilistic.
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        kids = []
        barrier = threading.Barrier(2)

        def resolve():
            barrier.wait()
            kids.append(resolve_signing_key(None, None, "ES256", path).get("kid"))

        threads = [threading.Thread(target=resolve) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(kids[0], kids[1])
        persisted = load_signing_key(path, None, "ES256")
        self.assertEqual(kids[0], persisted.get("kid"))

    def test_concurrent_incompatible_resolution_fails_loudly_for_all(self):
        # With a persisted key the configured algorithm cannot serve, the
        # earlier regeneration race cannot happen: every contender fails
        # the same hard error and the stored key is untouched, so no
        # process can half-rotate the kid while another one starts.
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        old = generate_signing_key("ES256", persist_path=path)
        errors = []
        barrier = threading.Barrier(2)

        def resolve():
            barrier.wait()
            try:
                resolve_signing_key(None, None, "PS384", path)
            except JwtKeyError as e:
                errors.append(e)

        threads = [threading.Thread(target=resolve) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(errors), 2)
        self.assertEqual(str(errors[0]), str(errors[1]))
        persisted = load_signing_key(path, None, "ES256")
        self.assertEqual(persisted.get("kid"), old.get("kid"))

    def test_reuse_retries_a_previously_failed_rename_sync(self):
        # A previous start may have replaced the key and stopped at its
        # rename fsync: the file is visible and loads fine, so a reader
        # that trusts directory existence would silently absorb the
        # writer's failed durability confirmation. Reuse retries the sync
        # under the lock, before the key is served again.
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        first = generate_signing_key("ES256", persist_path=path)
        # existing-key resolve order: the lock's parent sync, then the reuse sync
        with patch("keylime.jwt.os.fsync", side_effect=[None, OSError(errno.EIO, "I/O error")]):
            with self.assertRaises(JwtKeyError) as ctx:
                resolve_signing_key(None, None, "ES256", path)
        self.assertIn("restore storage health and restart to retry", str(ctx.exception))
        # nothing was harmed: the same key is still there
        self.assertEqual(resolve_signing_key(None, None, "ES256", path).thumbprint(), first.thumbprint())

    def test_reuse_on_unsyncable_filesystem_still_resolves(self):
        # Filesystems without directory fsync keep their warning on the
        # reuse path too: the boot succeeds with the existing key.
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        first = generate_signing_key("ES256", persist_path=path)
        unsyncable = OSError(errno.ENOTSUP, "no dir fsync")
        with patch("keylime.jwt.os.fsync", side_effect=[unsyncable, unsyncable]):
            resolved = resolve_signing_key(None, None, "ES256", path)
        self.assertEqual(resolved.thumbprint(), first.thumbprint())

    def test_autogen_lock_file_permissions(self):
        # The cross-process lock file carries no secrets but is still
        # created with restrictive permissions, next to the key
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        resolve_signing_key(None, None, "ES256", path)
        lock = os.path.join(self.tmp_dir, "signing", ".jwt_signing_key.pem.lock")
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(lock)).st_mode), 0o700)

    def test_autogen_lock_permissions_are_umask_proof(self):
        # A hostile umask must not degrade the lock directory or file:
        # both modes are enforced by mechanism, like _persist_key
        old_umask = os.umask(0o777)
        self.addCleanup(os.umask, old_umask)
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        resolve_signing_key(None, None, "ES256", path)
        lock = os.path.join(self.tmp_dir, "signing", ".jwt_signing_key.pem.lock")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(lock)).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)

    def test_autogen_lock_failure_is_wrapped(self):
        # A lock acquisition failure (e.g. ENOLCK on a filesystem without
        # flock support) must surface as JwtKeyError, not a raw OSError
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        with patch("keylime.jwt.fcntl.flock", side_effect=OSError(37, "No locks available")):
            with self.assertRaises(JwtKeyError) as ctx:
                resolve_signing_key(None, None, "ES256", path)
        self.assertIn("lock", str(ctx.exception))

    def test_autogen_lock_wait_is_logged(self):
        # A contended lock logs before blocking, so a hung holder is
        # visible in the journal instead of a silent startup hang
        path = os.path.join(self.tmp_dir, "signing", "jwt_signing_key.pem")
        calls = []

        def flock_then_succeed(_fd, operation):
            calls.append(operation)
            if len(calls) == 1:
                raise BlockingIOError()  # the non-blocking probe

        with patch("keylime.jwt.fcntl.flock", side_effect=flock_then_succeed):
            with self.assertLogs("keylime.jwt", level="INFO") as logs:
                resolve_signing_key(None, None, "ES256", path)
        self.assertTrue(any("waiting for another process" in line for line in logs.output), logs.output)

    def test_autogen_lock_symlink_is_rejected(self):
        # A symlink planted at the lock file path must not be followed
        # (with O_CREAT it would make the verifier create a file at the
        # symlink's target)
        real = os.path.join(self.tmp_dir, "real-lock")
        with open(real, "wb") as f:
            f.write(b"x")
        signing_dir = os.path.join(self.tmp_dir, "signing")
        os.makedirs(signing_dir, mode=0o700)
        lock = os.path.join(signing_dir, ".jwt_signing_key.pem.lock")
        os.symlink(real, lock)
        with self.assertRaises(JwtKeyError) as ctx:
            resolve_signing_key(None, None, "ES256", os.path.join(signing_dir, "jwt_signing_key.pem"))
        self.assertIn("lock file", str(ctx.exception))


class DeriveIssuerTest(unittest.TestCase):
    """Issuer derivation from certificate SANs (URI over DNS over IP,
    localhost and unusable addresses -- loopback included -- filtered
    per tier, fail-closed with a jwt_issuer remediation)."""

    @staticmethod
    def _cert(dns_names=(), uri_names=(), ip_addresses=()):
        """Build a self-signed certificate with the given SAN lists."""
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer-test")])
        san = x509.SubjectAlternativeName(
            [x509.DNSName(d) for d in dns_names]
            + [x509.UniformResourceIdentifier(u) for u in uri_names]
            + [x509.IPAddress(ipaddress.ip_network(a) if "/" in a else ipaddress.ip_address(a)) for a in ip_addresses]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(san, critical=False)
            .sign(key, hashes.SHA256())
        )

    def test_port_out_of_range_rejected(self):
        # The port is interpolated into the issuer URL; values outside
        # the TCP port range (and bools, which are ints by subclassing)
        # produce a URL no relying party can resolve to this verifier.
        # The error names the port option, not only jwt_issuer: a bad
        # port is fixed in the [verifier] section regardless of which
        # issuer path is in use. Non-int values are part of the contract
        # under test, so the sequence is typed loosely on purpose.
        bad_ports: Tuple[Any, ...] = (-1, 0, 65536, True, "8881", None)
        for port in bad_ports:
            with self.subTest(port=port):
                with self.assertRaises(JwtSigningError) as ctx:
                    derive_issuer(self._cert(dns_names=["verifier.example.com"]), port)
                self.assertIn("port", str(ctx.exception))
        # Boundary values are accepted.
        self.assertEqual(
            derive_issuer(self._cert(dns_names=["verifier.example.com"]), 1),
            "https://verifier.example.com:1",
        )
        self.assertEqual(
            derive_issuer(self._cert(dns_names=["verifier.example.com"]), 65535),
            "https://verifier.example.com:65535",
        )

    def test_uri_san_used_verbatim(self):
        self.assertEqual(
            derive_issuer(self._cert(uri_names=["spiffe://cluster/ns/default/sa/verifier"]), 8881),
            "spiffe://cluster/ns/default/sa/verifier",
        )

    def test_uri_san_deliberately_exempt_from_localhost_filter(self):
        # A URI SAN is explicit identity intent (e.g. a SPIFFE ID), not a
        # hostname, so the localhost filter does not apply to this tier --
        # the same way an explicit jwt_issuer naming localhost is the
        # operator's stated intent.
        issuer = derive_issuer(self._cert(uri_names=["https://localhost:8881"]), 8881)
        self.assertEqual(issuer, "https://localhost:8881")

    def test_dns_san_becomes_https_url_with_port(self):
        self.assertEqual(
            derive_issuer(self._cert(dns_names=["verifier.example.com"]), 8881),
            "https://verifier.example.com:8881",
        )

    def test_uri_san_wins_over_dns(self):
        cert = self._cert(dns_names=["verifier.example.com"], uri_names=["spiffe://example.org/verifier"])
        self.assertEqual(derive_issuer(cert, 8881), "spiffe://example.org/verifier")

    def test_localhost_only_sans_rejected(self):
        for names in [("localhost",), ("localhost.localdomain",), ("localhost4",), ("localhost6",), ("x.localhost",)]:
            with self.subTest(names=names):
                # The unresolvable subclass: this is the warn-and-start
                # class for the verifier, not a fatal cert error.
                with self.assertRaises(JwtIssuerUnresolvableError) as ctx:
                    derive_issuer(self._cert(dns_names=names), 8881)
                self.assertIn("jwt_issuer", str(ctx.exception))

    def test_localhost_variants_skipped_usable_name_wins(self):
        # RFC 6761: the localhost domain and names under it are never
        # identities; the resolver's local aliases are filtered the same
        # way. Case and a trailing dot do not matter (RFC 4343).
        cert = self._cert(
            dns_names=[
                "localhost",
                "LocalHost.LocalDomain",
                "x.localhost",
                "localhost4.",
                "keylime.example.com",
            ]
        )
        self.assertEqual(derive_issuer(cert, 8881), "https://keylime.example.com:8881")

    def test_fqdn_preferred_over_short_hostname(self):
        # keylime's own CA sorts DNS SANs alphabetically, and a short
        # hostname is always a prefix of its FQDN, so the short name
        # sorts first. Multi-label names must win regardless of order.
        for names in (
            ("verifier", "verifier.example.com"),
            ("verifier.example.com", "verifier"),
        ):
            with self.subTest(names=names):
                cert = self._cert(dns_names=names)
                self.assertEqual(derive_issuer(cert, 8881), "https://verifier.example.com:8881")

    def test_short_hostname_used_when_no_fqdn(self):
        cert = self._cert(dns_names=["localhost", "keylime"])
        self.assertEqual(derive_issuer(cert, 8881), "https://keylime:8881")

    def test_first_non_localhost_dns_wins(self):
        cert = self._cert(dns_names=["localhost", "keylime.local"])
        self.assertEqual(derive_issuer(cert, 8881), "https://keylime.local:8881")

    def test_missing_san_extension_rejected(self):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuer-test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        with self.assertRaises(JwtIssuerUnresolvableError) as ctx:
            derive_issuer(cert, 8881)
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_malformed_san_extension_raises_signing_error(self):
        # A duplicate SAN extension must surface as JwtSigningError with
        # the jwt_issuer remediation, not as a raw cryptography
        # exception: direct callers of derive_issuer get the documented
        # error type. cast: the stub only needs the one attribute
        # derive_issuer reads, not a full Certificate.
        cert = cast(
            x509.Certificate,
            SimpleNamespace(
                extensions=SimpleNamespace(
                    get_extension_for_class=lambda _: (_ for _ in ()).throw(
                        x509.DuplicateExtension(
                            "duplicate subject alternative name extension", x509.ObjectIdentifier("2.5.29.17")
                        )
                    )
                )
            ),
        )
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(cert, 8881)
        self.assertIn("jwt_issuer", str(ctx.exception))
        # NOT the unresolvable subclass: a malformed extension is a
        # fatal certificate error, not the warn-and-start class.
        self.assertNotIsInstance(ctx.exception, JwtIssuerUnresolvableError)

    def test_empty_san_lists_rejected(self):
        # An SAN extension whose lists are all empty fails closed with the
        # jwt_issuer remediation. Newer cryptography refuses to build
        # SubjectAlternativeName([]), so the shape is exercised through a
        # stub -- version-independent, no library version is consulted.
        # cast: the stub only needs the attributes derive_issuer reads,
        # not a full Certificate.
        empty_san = SimpleNamespace(
            get_values_for_type=lambda _: [],
        )
        cert = cast(
            x509.Certificate,
            SimpleNamespace(
                extensions=SimpleNamespace(get_extension_for_class=lambda _: SimpleNamespace(value=empty_san))
            ),
        )
        with self.assertRaises(JwtIssuerUnresolvableError) as ctx:
            derive_issuer(cert, 8881)
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_unsupported_general_name_type_is_fatal_not_skipped(self):
        # A general name type the library cannot parse (x400Address,
        # EDIPartyName) fails the WHOLE extension parse, even when
        # usable DNS names exist: this is the fatal class (plain
        # JwtSigningError, the verifier refuses to start), unlike a
        # bad DNS entry which is skipped. Exercised through a stub
        # because cryptography refuses to build such a certificate.
        def _raise_unsupported(_cls):
            raise x509.UnsupportedGeneralNameType("x400Address is not supported", 3)

        cert = cast(
            x509.Certificate,
            SimpleNamespace(extensions=SimpleNamespace(get_extension_for_class=_raise_unsupported)),
        )
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(cert, 8881)
        self.assertNotIsInstance(ctx.exception, JwtIssuerUnresolvableError)
        self.assertIn("unreadable", str(ctx.exception))
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_ipv6_literal_dns_entry_skipped(self):
        # A DNS SAN carrying an IPv6 literal cannot build a valid URL
        # without brackets; the entry is skipped and the next usable name
        # wins (here: none, so the derivation fails closed).
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(dns_names=["2001:db8::1"]), 8881)
        self.assertEqual(
            derive_issuer(self._cert(dns_names=["2001:db8::1", "keylime.local"]), 8881),
            "https://keylime.local:8881",
        )

    def test_dns_ipv4_literal_skipped(self):
        # An IPv4 literal in a DNS SAN is an address, not a hostname: it
        # is skipped here and belongs to the IP tier's ordering below.
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(dns_names=["192.168.1.10"]), 8881)
        issuer = derive_issuer(self._cert(dns_names=["192.168.1.10", "keylime.example.com"]), 8881)
        self.assertEqual(issuer, "https://keylime.example.com:8881")

    def test_dns_inet_aton_lenient_loopback_spelling_skipped(self):
        # '127.1' and '2130706433' are not parseable by ipaddress but
        # inet_aton maps both to 127.0.0.1; they are loopback addresses
        # in disguise and must not become issuers from the DNS tier.
        for name in ("127.1", "2130706433"):
            with self.subTest(name=name):
                with self.assertRaises(JwtSigningError):
                    derive_issuer(self._cert(dns_names=[name]), 8881)
                issuer = derive_issuer(self._cert(dns_names=[name, "keylime.example.com"]), 8881)
                self.assertEqual(issuer, "https://keylime.example.com:8881")

    def test_dns_trailing_dot_ip_spelling_skipped(self):
        # '127.0.0.1.' carries a trailing root-zone dot that the address
        # check must not be confused by: it is a loopback address in a
        # DNS label, skipped like every other address spelling, and must
        # not win over real hostnames as a "multi-label" name.
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(dns_names=["127.0.0.1."]), 8881)
        issuer = derive_issuer(self._cert(dns_names=["127.0.0.1.", "keylime.example.com"]), 8881)
        self.assertEqual(issuer, "https://keylime.example.com:8881")

    def test_stock_resolver_aliases_filtered(self):
        # The compound spellings stock /etc/hosts files use on
        # RHEL/Fedora (localhost4.localdomain4, localhost6.localdomain6
        # and the .localdomain4/6 variants) are localhost-family
        # identities exactly like their short forms and must never
        # become issuers -- the filter's docstring claims to cover the
        # resolver's local aliases.
        for alias in (
            "localhost4.localdomain4",
            "localhost6.localdomain6",
            "localhost.localdomain4",
            "localhost.localdomain6",
            "localhost4.localdomain6",
            "localhost6.localdomain4",
        ):
            with self.subTest(alias=alias):
                with self.assertRaises(JwtSigningError):
                    derive_issuer(self._cert(dns_names=[alias]), 8881)

    def test_localhost_substring_in_real_name_still_usable(self):
        # Over-matching guard: a legitimate name merely CONTAINING the
        # substring localhost is not under the localhost domain and
        # must remain usable -- the filter matches the domain and the
        # alias set, never a substring.
        issuer = derive_issuer(self._cert(dns_names=["gateway-localhost.example.com"]), 8881)
        self.assertEqual(issuer, "https://gateway-localhost.example.com:8881")

    def test_dns_san_with_nul_byte_skipped_not_fatal(self):
        # A NUL byte is legal inside an IA5String dNSName and makes
        # inet_aton raise ValueError; the entry is skipped like any
        # other unusable SAN, never fatal for the whole derivation.
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(dns_names=["127.0.0.1\x00evil"]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))
        issuer = derive_issuer(self._cert(dns_names=["127.0.0.1\x00evil", "keylime.example.com"]), 8881)
        self.assertEqual(issuer, "https://keylime.example.com:8881")

    def test_wildcard_dns_san_cannot_become_issuer(self):
        # Wildcards are not valid hostname labels; a wildcard SAN never
        # becomes an issuer.
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(dns_names=["*.example.com"]), 8881)

    def test_empty_dns_san_skipped_not_fatal(self):
        # An empty DNS SAN cannot build a URL; it is SKIPPED (not fatal),
        # and with no other SAN the final error is the generic
        # no-usable-SAN message naming jwt_issuer.
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(dns_names=[""]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_whitespace_dns_san_skipped_not_fatal(self):
        # A whitespace-bearing DNS SAN is skipped, so a usable name in the
        # same certificate still wins.
        issuer = derive_issuer(self._cert(dns_names=["verifier .example.com", "keylime.example.com"]), 8881)
        self.assertEqual(issuer, "https://keylime.example.com:8881")

    def test_colon_bearing_dns_san_skipped(self):
        # A colon cannot appear in a DNS name and would corrupt the
        # https://host:port form; the entry is skipped.
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(dns_names=["host.example.com:9999"]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))

    def test_dns_san_with_pathlike_suffix_skipped_not_fatal(self):
        # 'verifier.example/path' passes the StringOrURI check but fails
        # the hostname rule. It is SKIPPED (not fatal) so the IP fallback
        # stays reachable. With no other SAN, the final error is the
        # generic no-usable-SAN message, not the per-SAN hostname message.
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(dns_names=["verifier.example/path"]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_dns_san_pathlike_skipped_ip_san_fallback_reached(self):
        # A bad DNS SAN must not block the IP fallback: the pathlike entry
        # is skipped, and the usable (non-loopback) IP SAN wins.
        issuer = derive_issuer(
            self._cert(dns_names=["verifier.example/path"], ip_addresses=["192.168.1.10"]),
            8881,
        )
        self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_fallback_ipv4(self):
        # IP SANs are the last resort, after URI and DNS. An IPv4 SAN
        # becomes https://<ip>:<port> directly.
        issuer = derive_issuer(self._cert(ip_addresses=["192.168.1.10"]), 8881)
        self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_non_loopback_preferred_over_loopback(self):
        # keylime's own CA emits sorted() IP lists, so 127.0.0.1 sorts
        # before any private service address: a loopback issuer must not
        # win while a usable non-loopback address is present, whatever
        # the order.
        for addresses in (
            ["127.0.0.1", "192.168.1.10"],
            ["192.168.1.10", "127.0.0.1"],
        ):
            with self.subTest(addresses=addresses):
                issuer = derive_issuer(self._cert(ip_addresses=addresses), 8881)
                self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_loopback_never_an_issuer(self):
        # A loopback IP is never an issuer, not even as a last resort:
        # an identity built on localhost is no identity, the same
        # reasoning as the localhost DNS filter. Every IPv6 spelling
        # that embeds a loopback IPv4 in its low 32 bits is classified
        # against the embedded address -- IPv4-mapped, the deprecated
        # IPv4-compatible form, and NAT64 -- so the rule holds on
        # interpreters where ipaddress does not delegate to it.
        for address in (
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:127.1.2.3",
            "64:ff9b::7f00:1",
            "64:ff9b::127.0.0.1",
        ):
            with self.subTest(address=address):
                with self.assertRaises(JwtSigningError) as ctx:
                    derive_issuer(self._cert(ip_addresses=[address]), 8881)
                self.assertIn("no usable Subject Alternative Name", str(ctx.exception))
                self.assertIn("jwt_issuer", str(ctx.exception))
        # With a usable address present, the loopback entries are
        # simply skipped.
        for addresses in (["127.0.0.1", "192.168.1.10"], ["192.168.1.10", "127.0.0.1"]):
            with self.subTest(addresses=addresses):
                issuer = derive_issuer(self._cert(ip_addresses=addresses), 8881)
                self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_embedded_unspecified_and_link_local_skipped(self):
        # The embedded-IPv4 classification covers the other two skipped
        # classes too, so mapped spellings of the null and on-link
        # identities are skipped on every interpreter, not only the
        # ones whose ipaddress delegates to ipv4_mapped.
        for address in ("::ffff:0.0.0.0", "::0.0.0.0", "::ffff:169.254.1.1", "64:ff9b::169.254.1.1"):
            with self.subTest(address=address):
                with self.assertRaises(JwtSigningError):
                    derive_issuer(self._cert(ip_addresses=[address]), 8881)
        # An embedded NON-skipped address still derives (bracketed IPv6 form).
        issuer = derive_issuer(self._cert(ip_addresses=["64:ff9b::192.168.1.10"]), 8881)
        self.assertEqual(issuer, "https://[64:ff9b::c0a8:10a]:8881")

    def test_ip_san_multicast_and_reserved_skipped(self):
        # Multicast addresses name groups, not hosts, and the reserved
        # ranges (broadcast included) cannot identify an individual
        # endpoint -- neither is an identity. Checked on the embedded
        # IPv4 form too, so a NAT64 spelling of a multicast address
        # is skipped the same way.
        for address in (
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "240.0.0.1",
            "ff02::1",
            "64:ff9b::224.0.0.1",
        ):
            with self.subTest(address=address):
                with self.assertRaises(JwtSigningError):
                    derive_issuer(self._cert(ip_addresses=[address]), 8881)
        # A usable unicast behind a skipped entry still wins.
        issuer = derive_issuer(self._cert(ip_addresses=["224.0.0.1", "192.168.1.10"]), 8881)
        self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_unspecified_skipped(self):
        # 0.0.0.0 / :: carry no identity at all.
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(ip_addresses=["0.0.0.0"]), 8881)
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(ip_addresses=["::"]), 8881)
        issuer = derive_issuer(self._cert(ip_addresses=["0.0.0.0", "192.168.1.10"]), 8881)
        self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_link_local_skipped(self):
        # Link-local addresses are on-link only; an fe80:: URL without a
        # zone ID is not even dereferenceable. Not identities.
        for address in ("169.254.1.1", "fe80::1"):
            with self.subTest(address=address):
                with self.assertRaises(JwtSigningError):
                    derive_issuer(self._cert(ip_addresses=[address]), 8881)
                issuer = derive_issuer(self._cert(ip_addresses=[address, "192.168.1.10"]), 8881)
                self.assertEqual(issuer, "https://192.168.1.10:8881")

    def test_ip_san_fallback_ipv6_bracketed(self):
        # IPv6 requires brackets in the URL authority (RFC 3986).
        issuer = derive_issuer(self._cert(ip_addresses=["2001:db8::1"]), 8881)
        self.assertEqual(issuer, "https://[2001:db8::1]:8881")

    def test_uri_san_wins_over_ip_san(self):
        issuer = derive_issuer(
            self._cert(uri_names=["https://explicit.example.com"], ip_addresses=["127.0.0.1"]),
            8881,
        )
        self.assertEqual(issuer, "https://explicit.example.com")

    def test_dns_san_wins_over_ip_san(self):
        issuer = derive_issuer(
            self._cert(dns_names=["verifier.example.com"], ip_addresses=["127.0.0.1"]),
            8881,
        )
        self.assertEqual(issuer, "https://verifier.example.com:8881")

    def test_dns_san_trailing_root_dot_accepted(self):
        # RFC 1035 absolute-FQDN spelling: one terminal dot after a valid
        # hostname. 'localhost.' is already filtered by the localhost
        # check's rstrip, so only the hostname regex needs the exception.
        # The dot itself is dropped from the issuer: RFC 7519 StringOrURI
        # comparison is exact, so the derived iss must carry the dotless
        # form relying parties use.
        issuer = derive_issuer(self._cert(dns_names=["verifier.example."]), 8881)
        self.assertEqual(issuer, "https://verifier.example:8881")

    def test_dns_san_trailing_dot_loses_to_fqdn_preference(self):
        # The dot does not change the tier logic: the FQDN preference
        # counts labels on the rstripped name, and the chosen name is
        # normalized either way.
        issuer = derive_issuer(self._cert(dns_names=["verifier.", "verifier.example.com"]), 8881)
        self.assertEqual(issuer, "https://verifier.example.com:8881")

    def test_dns_san_double_trailing_dot_rejected(self):
        # Only ONE terminal dot is the absolute spelling; two is malformed.
        with self.assertRaises(JwtSigningError):
            derive_issuer(self._cert(dns_names=["verifier.example.."]), 8881)

    def test_ip_san_network_object_skipped(self):
        # A network SAN (e.g. 192.0.2.0/24) is not an individual address
        # and cannot become a URL authority. It is skipped, not used.
        with self.assertRaises(JwtSigningError):
            derive_issuer(
                self._cert(ip_addresses=["192.0.2.0/24"]),
                8881,
            )

    def test_ip_san_network_skipped_individual_used(self):
        # A network SAN does not block the individual address after it.
        issuer = derive_issuer(
            self._cert(ip_addresses=["192.0.2.0/24", "192.0.2.1"]),
            8881,
        )
        self.assertEqual(issuer, "https://192.0.2.1:8881")

    def test_dns_san_hostname_label_rules(self):
        # RFC 1123 label rules: no leading/trailing hyphen, alphanumeric
        # and hyphen only, no empty labels. Valid names pass verbatim.
        for dns, valid in (
            ("verifier.example.com", True),
            ("a", True),
            ("a-b.example", True),
            ("-lead.example", False),
            ("trail-.example", False),
            ("double..dot", False),
            ("under_score.example", False),
        ):
            with self.subTest(dns=dns):
                if valid:
                    issuer = derive_issuer(self._cert(dns_names=[dns]), 8881)
                    self.assertEqual(issuer, f"https://{dns}:8881")
                else:
                    with self.assertRaises(JwtSigningError):
                        derive_issuer(self._cert(dns_names=[dns]), 8881)

    def test_localhost_matching_is_case_insensitive(self):
        # RFC 4343: DNS is case-insensitive; a trailing dot is the
        # absolute-domain spelling. Both must filter like localhost.
        cert = self._cert(dns_names=["LOCALHOST", "keylime.local"])
        self.assertEqual(derive_issuer(cert, 8881), "https://keylime.local:8881")
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(dns_names=["localhost."]), 8881)
        self.assertIn("jwt_issuer", str(ctx.exception))

    def test_uri_san_with_control_characters_skipped(self):
        # An invalid URI SAN is skipped (not fatal), so the DNS SAN or IP
        # fallback stays reachable.
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(uri_names=["spiffe://example.org/ver\x01ifier"]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))

    def test_uri_san_with_whitespace_skipped(self):
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(uri_names=["spiffe://example.org/ver ifier"]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))

    def test_uri_san_invalid_skipped_dns_san_used(self):
        # A bad URI SAN must not block the DNS SAN fallback.
        issuer = derive_issuer(
            self._cert(uri_names=["spiffe://example.org/ver ifier"], dns_names=["verifier.example.com"]),
            8881,
        )
        self.assertEqual(issuer, "https://verifier.example.com:8881")

    def test_uri_san_without_scheme_skipped(self):
        # RFC 5280 requires a URI SAN to have a scheme (colon-bearing).
        # Colon-free strings are valid for explicit jwt_issuer (RFC 7519
        # StringOrURI) but not as a URI SAN.
        with self.assertRaises(JwtSigningError) as ctx:
            derive_issuer(self._cert(uri_names=["relative"]), 8881)
        self.assertIn("no usable Subject Alternative Name", str(ctx.exception))

    def test_zero_config_ca_shaped_certificate(self):
        # The shape keylime's own CA produces (ca_impl_openssl
        # get_san_entries): sorted DNS names with the short hostname
        # before its FQDN, plus sorted IP addresses with 127.0.0.1
        # first. The FQDN must win over the short hostname, and the
        # loopback IP must not be reached at all.
        cert = self._cert(
            dns_names=["localhost", "verifier", "verifier.example.com"],
            ip_addresses=["127.0.0.1", "192.168.1.10"],
        )
        self.assertEqual(derive_issuer(cert, 8881), "https://verifier.example.com:8881")

    def test_signer_rejects_configured_issuer_with_control_characters(self):
        jwk = generate_signing_key("ES256")
        with self.assertRaises(JwtSigningError) as ctx:
            JwtSigner(jwk, issuer="https://verifier.example.com/\x1f")
        self.assertIn("StringOrURI", str(ctx.exception))

    def test_signer_rejects_configured_issuer_with_whitespace(self):
        jwk = generate_signing_key("ES256")
        with self.assertRaises(JwtSigningError) as ctx:
            JwtSigner(jwk, issuer="https://verifier .example.com")
        self.assertIn("StringOrURI", str(ctx.exception))

    def test_colon_bearing_issuer_must_be_valid_uri(self):
        # RFC 7519 StringOrURI: a value containing a colon must be a URI.
        # A scheme must start with a letter (RFC 3986), so '1:issuer' is
        # rejected on both the configured and the SAN path.
        for bad in ("1:issuer", ":issuer", "ht tp://v.example"):
            with self.subTest(issuer=bad):
                jwk = generate_signing_key("ES256")
                with self.assertRaises(JwtSigningError):
                    JwtSigner(jwk, issuer=bad)
        # valid URIs and colon-free strings pass
        for good in ("https://verifier.example.com", "urn:example:issuer", "issuer"):
            with self.subTest(issuer=good):
                jwk = generate_signing_key("ES256")
                signer = JwtSigner(jwk, issuer=good)
                self.assertEqual(signer.issuer, good)


class ValidateIssTest(unittest.TestCase):
    """The RFC 7519 StringOrURI gate every issuer path goes through."""

    def test_rejects_invalid_issuers(self):
        for bad in (
            "",  # empty
            "https:",  # bare scheme, empty scheme-specific part
            "https://host/%ZZ",  # invalid percent-encoding
            "https://[::1:8881",  # unbalanced bracket
            "https://host/p]ath[weird",  # brackets outside the authority's host
            "https://exаmple.com",  # Cyrillic homograph (non-ASCII)
            "https://evil.example\u202epath",  # bidi format character
            "https:\\evil.example",  # backslash: not an RFC 3986 character
            "https://user@evil@host",  # multiple '@' in the authority
            "https://a@b@[::1]:8881",  # the '@' count is checked even with a bracketed host
            "https://[::1]evil.com:8881",  # arbitrary text after the closing bracket
            "https://[::1]:8881/p]ath[weird",  # a second bracket pair in the path
            "https://example.com#f1#f2",  # a URI has at most one fragment separator
            "https://ex<ample>.com",  # characters outside the RFC 3986 set
            "https://host/a|b",  # characters outside the RFC 3986 set
            "https://host/path?a[]=1",  # brackets outside a bracketed host, incl. queries: deliberately stricter
            "https://[not-an-ip]:8881",  # the bracketed host must be an IP literal
            "https://[abc]:443",  # and must parse as IPv6, not just match the literal charset
            "https://[127.0.0.1]:443",  # brackets carry an IPv6 literal; a dotted quad belongs outside them
            "https://[::1%20]:443",  # a bare % is not the RFC 6874 zone delimiter; %20 is a space
            "https://[fe80::1%65th0]:443",  # %65 = 'e': a mistyped %eth0 slips past a bare-% anchor
            "https://[fe80::1%25]:443",  # the zone id must carry at least one character
            "https://host:abc",  # an unbracketed port must be empty or digits
            "https://host:443:80",  # a reg-name host carries no colons; a second one is invalid
            "https://user:pass@host:443:80",  # the colon count is read after the last '@'
            "https://user:pass@host:abc",  # the port is read after the last '@', not inside userinfo
            "mailto:[::1]",  # brackets require an authority component
            "issuer\x01",  # control characters are rejected in colon-free values too
            "1:issuer",  # scheme must start with a letter
            ":issuer",  # empty scheme
        ):
            with self.subTest(issuer=bad):
                with self.assertRaises(JwtSigningError):
                    validate_iss(bad)

    def test_accepts_valid_issuers(self):
        for good in (
            "https://verifier.example.com",
            "https://[::1]:8881",  # bracketed host with a port
            "https://[::1]:",  # bracketed host with an empty port (RFC 3986: port = *DIGIT)
            "https://host:",  # unbracketed empty port is grammar-valid too
            "https://user:pass@host",  # a colon inside userinfo is not a port
            "https://[fe80::1%25e0]:443",  # percent-encoded zone id: the pre-% part must parse
            "https://[fe80::1%25eth0]:443",  # real interface names are unreserved, not hex (RFC 6874)
            "https://[fe80::1%25enp0s3]:443",  # and so are longer ones
            "https://[2001:db8::1]:8881/v3",  # path after a bracketed authority
            "https://[2001:db8::1]/path",  # no port at all
            "https://[::1]?q=1",  # query after a bracketed authority
            "https://example.com/path%20name",  # valid percent-encoding
            "https://example.com/%2f",  # lowercase hex escapes are valid
            "file:///etc/keylime",  # empty authority is grammar-valid
            "https://user@example.com",  # single userinfo '@'
            "spiffe://cluster/ns/default/sa/verifier",
            "urn:example:issuer",
            "issuer",  # colon-free StringOrURI
        ):
            with self.subTest(issuer=good):
                validate_iss(good)


if __name__ == "__main__":
    unittest.main()
