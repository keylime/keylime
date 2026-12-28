import socket
import threading
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, call, patch

import requests

from keylime import revocation_notifier


class TestWebhookRetries(unittest.TestCase):
    def setUp(self):
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.patches.enter_context(patch.object(revocation_notifier.config, "get", return_value="http://localhost"))
        self.patches.enter_context(
            patch.object(
                revocation_notifier.config,
                "getfloat",
                side_effect=lambda _component, option, **_kwargs: 0.1 if option == "request_timeout" else 2.0,
            )
        )
        self.patches.enter_context(patch.object(revocation_notifier.config, "getint", return_value=3))
        self.patches.enter_context(patch.object(revocation_notifier.config, "getboolean", return_value=True))
        self.patches.enter_context(
            patch.object(
                revocation_notifier.web_util,
                "get_tls_options",
                return_value=((None, None, None, None), False),
            )
        )
        self.patches.enter_context(
            patch.object(revocation_notifier.web_util, "generate_tls_context", return_value=None)
        )
        self.logger = self.patches.enter_context(patch.object(revocation_notifier, "logger"))
        self.manager = revocation_notifier.WebhookNotificationManager()
        self.client_patch = patch.object(revocation_notifier, "RequestsClient")
        self.client_factory = self.client_patch.start()
        self.addCleanup(self.client_patch.stop)
        self.client = self.client_factory.return_value.__enter__.return_value

    def notify_and_join(self):
        real_thread = threading.Thread
        workers = []

        def create_thread(*, target, **kwargs):
            worker = real_thread(target=target, **kwargs)
            workers.append(worker)
            return worker

        with patch.object(revocation_notifier, "threading", wraps=threading) as worker_threading:
            worker_threading.Thread.side_effect = create_thread
            with patch.object(revocation_notifier.time, "sleep") as sleep:
                self.manager.notify_webhook({"type": "revocation", "agent_id": "test-agent"})
                self.assertEqual(len(workers), 1)
                workers[0].join(timeout=5)
                self.assertFalse(workers[0].is_alive(), "webhook worker did not finish")

        self.assertEqual(self.manager._workers, set())  # pylint: disable=protected-access
        return sleep

    def test_transport_failure_then_success(self):
        for exception in (requests.ConnectionError, requests.Timeout, requests.ConnectTimeout, requests.ReadTimeout):
            with self.subTest(exception=exception.__name__):
                self.client.post.reset_mock()
                self.client.post.side_effect = [exception("temporary outage"), MagicMock(status_code=200)]
                sleep = self.notify_and_join()
                self.assertEqual(self.client.post.call_count, 2)
                sleep.assert_called_once_with(1.0)
                self.client.post.assert_called_with(
                    "", json={"type": "revocation", "agent_id": "test-agent"}, timeout=0.1
                )
        self.logger.error.assert_not_called()

    def test_transport_failures_exhaust_budget(self):
        self.client.post.side_effect = requests.ReadTimeout("receiver remains unavailable")
        sleep = self.notify_and_join()
        self.assertEqual(self.client.post.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(1.0), call(2.0)])
        self.logger.error.assert_called_once_with("Failed to send revocation notification after %d attempts", 3)

    def test_mixed_http_and_transport_failures(self):
        self.client.post.side_effect = [
            MagicMock(status_code=503),
            requests.ConnectionError("connection reset"),
            MagicMock(status_code=202),
        ]
        sleep = self.notify_and_join()
        self.assertEqual(self.client.post.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(1.0), call(2.0)])
        self.logger.error.assert_not_called()

    def test_http_failures_exhaust_budget(self):
        self.client.post.return_value.status_code = 503
        sleep = self.notify_and_join()
        self.assertEqual(self.client.post.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(1.0), call(2.0)])
        self.logger.error.assert_called_once_with("Failed to send revocation notification after %d attempts", 3)

    def test_success_does_not_retry(self):
        for status in (200, 202):
            with self.subTest(status=status):
                self.client.post.reset_mock()
                self.client.post.return_value.status_code = status
                sleep = self.notify_and_join()
                self.client.post.assert_called_once()
                sleep.assert_not_called()

    def test_shutdown_retries_transport_failure(self):
        self.manager._shutdown_event.set()  # pylint: disable=protected-access
        self.manager._retry_interval = 5.0  # pylint: disable=protected-access
        self.manager._exponential_backoff = False  # pylint: disable=protected-access
        self.client.post.side_effect = [requests.Timeout("temporary outage"), MagicMock(status_code=200)]
        sleep = self.notify_and_join()
        self.assertEqual(self.client.post.call_count, 2)
        sleep.assert_called_once_with(2.0)
        self.logger.error.assert_not_called()

    def test_shutdown_preserves_three_attempt_limit(self):
        self.manager._shutdown_event.set()  # pylint: disable=protected-access
        self.manager._max_retries = 10  # pylint: disable=protected-access
        self.client.post.side_effect = requests.ConnectionError("receiver remains unavailable")
        sleep = self.notify_and_join()
        self.assertEqual(self.client.post.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(1.0), call(2.0)])
        self.logger.warning.assert_any_call(
            "Failed to send revocation notification during shutdown after %d attempts", 3
        )
        self.logger.error.assert_not_called()

    def test_tls_error_is_not_retried(self):
        self.client.post.side_effect = requests.exceptions.SSLError("TLSV1_ALERT_UNKNOWN_CA")
        sleep = self.notify_and_join()
        self.client.post.assert_called_once()
        sleep.assert_not_called()
        self.logger.warning.assert_called_once_with(
            "Keylime does not recognize certificate from peer. Check if verifier 'trusted_server_ca' is configured correctly"
        )
        self.logger.error.assert_called_once()

    def test_unexpected_error_is_not_retried(self):
        self.client.post.side_effect = ValueError("invalid request")
        sleep = self.notify_and_join()
        self.client.post.assert_called_once()
        sleep.assert_not_called()
        self.logger.error.assert_called_once()

    def test_local_receiver_recovers_after_disconnect(self):
        self.client_patch.stop()
        received = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):  # pylint: disable=invalid-name
                received.append(self.rfile.read(int(self.headers["Content-Length"])))
                if len(received) == 1:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    self.close_connection = True
                    return
                self.send_response(202)
                self.end_headers()

            def log_message(self, format, *args):  # pylint: disable=redefined-builtin
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
            server_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
            server_thread.start()
            self.manager._webhook_url = f"http://127.0.0.1:{server.server_port}"  # pylint: disable=protected-access
            self.manager._request_timeout = 2.0  # pylint: disable=protected-access
            try:
                sleep = self.notify_and_join()
            finally:
                server.shutdown()
                server_thread.join(timeout=5)

        self.assertEqual(len(received), 2)
        self.assertEqual(received[0], received[1])
        sleep.assert_called_once_with(1.0)
        self.logger.error.assert_not_called()


if __name__ == "__main__":
    unittest.main()
