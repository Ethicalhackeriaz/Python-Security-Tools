import unittest
from email.message import Message
from unittest.mock import patch

from tools.url_header_audit import audit_url


class MockResponse:
    status = 200

    def __init__(self):
        self.headers = Message()
        self.headers["Content-Security-Policy"] = "default-src 'self'"
        self.headers["X-Frame-Options"] = "DENY"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class UrlHeaderAuditTests(unittest.TestCase):
    @patch("tools.url_header_audit.urllib.request.urlopen", return_value=MockResponse())
    def test_reports_present_and_missing_headers(self, urlopen):
        status, headers = audit_url("https://authorized.example")

        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Security-Policy"], "default-src 'self'")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIsNone(headers["Strict-Transport-Security"])
        urlopen.assert_called_once()


if __name__ == "__main__":
    unittest.main()
