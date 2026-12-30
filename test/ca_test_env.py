"""Shared `ca` configuration for the CA test modules.

ca_impl_openssl reads its certificate defaults via config.get("ca", ...). These
KEYLIME_CA_* environment overrides make the CA tests independent of any
system-installed ca.conf. Test modules apply them with mock.patch.dict(os.environ, ...).
"""

import ssl
import unittest

import cryptography

CA_TEST_ENV = {
    "KEYLIME_CA_CERT_KEY_ALGORITHM": "rsa",
    "KEYLIME_CA_CERT_KEY_CURVE": "secp256r1",
    "KEYLIME_CA_CERT_BITS": "2048",
    "KEYLIME_CA_CERT_COUNTRY": "US",
    "KEYLIME_CA_CERT_STATE": "MA",
    "KEYLIME_CA_CERT_LOCALITY": "Lexington",
    "KEYLIME_CA_CERT_ORGANIZATION": "Keylime",
    "KEYLIME_CA_CERT_ORG_UNIT": "53",
    "KEYLIME_CA_CERT_CA_NAME": "Keylime Certificate Authority",
    "KEYLIME_CA_CERT_CA_LIFETIME": "3650",
    "KEYLIME_CA_CERT_CRL_DIST": "http://localhost:38080/crl",
}

requires_mldsa65 = unittest.skipUnless(
    int(cryptography.__version__.split(".", maxsplit=1)[0]) >= 49 and ssl.OPENSSL_VERSION_INFO >= (3, 5),
    "needs python-cryptography 49 and OpenSSL 3.5",
)


def cert_key_env(algorithm, curve=""):
    return {"KEYLIME_CA_CERT_KEY_ALGORITHM": algorithm, "KEYLIME_CA_CERT_KEY_CURVE": curve}
