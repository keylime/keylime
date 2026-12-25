import contextlib
import http.server
import os
import ssl
import tempfile
import unittest
from test.ca_test_env import CA_TEST_ENV, cert_key_env, requires_mldsa65
from unittest.mock import MagicMock, patch

import tornado.web
from cryptography.hazmat.primitives.serialization import Encoding

from keylime import ca_util, config, json, web_util


class TestConfig(unittest.TestCase):
    @patch("keylime.web_util.config")
    def test_get_restful_params(self, _):
        """Tests if the parsing of the parameters works"""
        version_url = "/v1.0/quotes/integrity?nonce=1234567890ABCDEFHIJ&mask=0x408000&vmask=0x808000&partial=0"
        version_params = {
            "api_version": "1.0",
            "quotes": "integrity",
            "nonce": "1234567890ABCDEFHIJ",
            "mask": "0x408000",
            "vmask": "0x808000",
            "partial": "0",
        }
        self.assertEqual(web_util.get_restful_params(version_url), version_params)

        basic_url = "/version"
        basic_params = {"version": None, "api_version": "0"}
        self.assertEqual(web_util.get_restful_params(basic_url), basic_params)

    def test_json_response_tornado(self):
        """Tests JSON response output for Tornado"""
        mock_handler = MagicMock(spec=tornado.web.RequestHandler)
        test_data = {"key_1": "value", "key_2": 2}
        expected_output = json.dumps(
            {
                "code": 200,
                "status": "Success",
                "results": test_data,
            }
        ).encode("utf-8")
        res = web_util.echo_json_response(mock_handler, 200, "Success", test_data)
        self.assertTrue(res)
        mock_handler.set_status.assert_called_once_with(200)
        mock_handler.set_header.assert_called_once_with("Content-Type", "application/json")
        mock_handler.write.assert_called_once_with(expected_output)
        mock_handler.finish.assert_called_once()

    def test_json_response_http_server(self):
        """Tests JSON response output for Tornado"""
        mock_handler = MagicMock(spec=http.server.BaseHTTPRequestHandler)
        mock_handler.wfile = MagicMock()
        test_data = {"key_1": "value", "key_2": 2}
        expected_output = json.dumps(
            {
                "code": 200,
                "status": "Success",
                "results": test_data,
            }
        ).encode("utf-8")
        res = web_util.echo_json_response(mock_handler, 200, "Success", test_data)
        self.assertTrue(res)
        mock_handler.send_response.assert_called_once_with(200)
        mock_handler.send_header.assert_called_once_with("Content-Type", "application/json")
        mock_handler.end_headers.assert_called_once()
        mock_handler.wfile.write.assert_called_once_with(expected_output)


class TestGeneratedTlsDir(unittest.TestCase):
    def _check_mutual_tls(self, key_type, algorithm, curve=""):
        """Connect a client and a server that use the certificates generated for tls_dir = generate."""
        options = ("SERVER_CERT", "SERVER_KEY", "TRUSTED_CLIENT_CA", "CLIENT_CERT", "CLIENT_KEY", "TRUSTED_SERVER_CA")
        env = {
            **CA_TEST_ENV,
            **cert_key_env(algorithm, curve),
            **{f"KEYLIME_VERIFIER_{option}": "default" for option in options},
            "KEYLIME_CA_PASSWORD": "42",
            "KEYLIME_VERIFIER_TLS_DIR": "generate",
            "KEYLIME_VERIFIER_SERVER_KEY_PASSWORD": "server key password",
            "KEYLIME_VERIFIER_CLIENT_KEY_PASSWORD": "",
        }
        contexts = []
        with tempfile.TemporaryDirectory() as work_dir, patch.dict(os.environ, env), patch.object(
            config, "WORK_DIR", work_dir
        ):
            tls_dir = web_util.init_tls_dir("verifier")
            certs = [
                ca_util.load_cert_by_path(f"{tls_dir}/{name}.crt") for name in ("cacert", "server-cert", "client-cert")
            ]
            for is_client in (False, True):
                tls_options, verify = web_util.get_tls_options("verifier", is_client=is_client)
                contexts.append(web_util.generate_tls_context(*tls_options, verify, is_client))
        for cert in certs:
            self.assertEqual(type(cert.public_key()).__name__, key_type)
        self.assertEqual(contexts[0].verify_mode, ssl.CERT_REQUIRED)

        to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
        server = contexts[0].wrap_bio(to_server, to_client, server_side=True)
        client = contexts[1].wrap_bio(to_client, to_server)
        for peer in (client, server) * 3:
            with contextlib.suppress(ssl.SSLWantReadError):
                peer.do_handshake()
        client.write(b"ping")
        self.assertEqual(server.read(), b"ping")
        server.write(b"pong")
        self.assertEqual(client.read(), b"pong")
        for peer, cert in ((client, certs[1]), (server, certs[2])):
            self.assertEqual(peer.getpeercert(binary_form=True), cert.public_bytes(Encoding.DER))

    def test_mutual_tls(self):
        for key_type, algorithm, curve in (
            ("RSAPublicKey", "", ""),
            ("ECPublicKey", "ecdsa", "secp256r1"),
            ("ECPublicKey", "ecdsa", "secp384r1"),
            ("ECPublicKey", "ecdsa", "secp521r1"),
        ):
            with self.subTest(algorithm=algorithm, curve=curve):
                self._check_mutual_tls(key_type, algorithm, curve)

    @requires_mldsa65
    def test_mutual_tls_mldsa65(self):
        self._check_mutual_tls("MLDSA65PublicKey", "mldsa65")


if __name__ == "__main__":
    unittest.main()
