"""Shared `ca` configuration for the CA test modules.

ca_impl_openssl reads its certificate defaults via config.get("ca", ...). These
KEYLIME_CA_* environment overrides make the CA tests independent of any
system-installed ca.conf. Test modules apply them with mock.patch.dict(os.environ, ...).
"""

CA_TEST_ENV = {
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
