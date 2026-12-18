import unittest
from unittest.mock import MagicMock, patch

import config
from scope import ScopeError, check_url
from core.request_helper import send_request


class ScopeTests(unittest.TestCase):
    def test_out_of_scope_host_blocked(self):
        with self.assertRaises(ScopeError):
            check_url("https://example.invalid/path")

    def test_unsupported_scheme_blocked(self):
        with self.assertRaises(ScopeError):
            check_url("ftp://localhost/file")

    def test_dns_failure_fails_closed(self):
        with patch("scope.resolve_host", return_value=None):
            with self.assertRaisesRegex(ScopeError, "DNS resolution failed"):
                check_url("http://portswigger.net/", resolve_dns=True)

    def test_all_dns_ips_must_be_allowlisted(self):
        with patch.object(config, "ALLOWED_IPS", ["192.0.2.10"]), \
             patch("scope.ALLOWED_IPS", ["192.0.2.10"]), \
             patch("scope.resolve_host", return_value=["192.0.2.10", "192.0.2.11"]):
            with self.assertRaisesRegex(ScopeError, "outside ALLOWED_IPS"):
                check_url("https://portswigger.net/", resolve_dns=True)

    def test_initial_out_of_scope_url_never_calls_network(self):
        with patch("requests.Session.request") as request:
            response, elapsed, error = send_request("GET", "https://example.invalid/")
        self.assertIsNone(response)
        self.assertIn("blocked", error)
        request.assert_not_called()

    def test_https_downgrade_redirect_blocked(self):
        fake = MagicMock(status_code=302)
        fake.headers = {"Location": "http://localhost:3000/next"}
        with patch("scope.resolve_host", return_value=["127.0.0.1"]), \
             patch("requests.Session.request", return_value=fake) as request:
            response, _elapsed, error = send_request("GET", "https://localhost:3000/start")
        self.assertIs(response, fake)
        self.assertIn("downgrade", error)
        request.assert_called_once()

    def test_cross_origin_redirect_strips_sensitive_headers(self):
        first = MagicMock(status_code=302)
        first.headers = {"Location": "http://127.0.0.1:3000/next"}
        second = MagicMock(status_code=200)
        second.headers = {}
        with patch("scope.resolve_host", return_value=["127.0.0.1"]), \
             patch("requests.Session.request", side_effect=[first, second]) as request:
            response, _elapsed, error = send_request(
                "GET", "http://localhost:3000/start",
                headers={"Authorization": "Bearer test", "User-Agent": "unit-test"})
        self.assertIs(response, second)
        self.assertIsNone(error)
        second_call_headers = request.call_args_list[1].kwargs["headers"]
        self.assertNotIn("Authorization", second_call_headers)
        self.assertEqual(second_call_headers["User-Agent"], "unit-test")


if __name__ == "__main__":
    unittest.main()
