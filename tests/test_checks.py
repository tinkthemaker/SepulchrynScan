"""Tests for sepulchrynscan/checks.py.

Network I/O is mocked so tests run without real targets.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

import pytest
import requests

from sepulchrynscan.checks import (
    _MAX_HTTP_BODY_BYTES,
    _MAX_REDIRECTS,
    _TARGET_SESSION,
    _check_tls,
    _fetch_headers,
    admin_panels,
    exposed_services,
    http_headers,
    run_all,
    tls_config,
)
from sepulchrynscan.models import FindingSource, Host, Service, Severity


class MockResponse:
    """Minimal stand-in for requests.Response."""

    def __init__(
        self,
        headers: dict[str, str],
        status_code: int = 200,
        body: str = "",
    ):
        self.headers = headers
        self.status_code = status_code
        self.encoding = "utf-8"
        self.body = body
        self.closed = False

    def iter_content(self, chunk_size: int):
        encoded = self.body.encode(self.encoding)
        for start in range(0, len(encoded), chunk_size):
            yield encoded[start : start + chunk_size]

    def close(self):
        self.closed = True


# ---------------------------------------------------------------------------
# _fetch_headers
# ---------------------------------------------------------------------------


class TestFetchHeaders:
    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_prefers_https(self, mock_get):
        response = MockResponse({"server": "nginx"})
        mock_get.return_value = response
        headers = _fetch_headers("127.0.0.1", 443)
        assert headers == {"server": "nginx"}
        assert mock_get.call_args[0][0] == "https://127.0.0.1:443/"
        assert mock_get.call_args.kwargs["allow_redirects"] is False
        assert mock_get.call_args.kwargs["stream"] is True
        assert response.closed is True

    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_falls_back_to_http(self, mock_get):
        mock_get.side_effect = [
            requests.ConnectionError("Connection refused"),
            MockResponse({"server": "apache"}),
        ]
        headers = _fetch_headers("127.0.0.1", 80)
        assert headers == {"server": "apache"}
        assert mock_get.call_count == 2

    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_returns_none_when_both_fail(self, mock_get):
        mock_get.side_effect = requests.ConnectionError("fail")
        assert _fetch_headers("127.0.0.1", 9999) is None

    def test_target_session_ignores_ambient_credentials_and_proxies(self):
        assert _TARGET_SESSION.trust_env is False


# ---------------------------------------------------------------------------
# http_headers
# ---------------------------------------------------------------------------


class TestHttpHeaders:
    @patch("sepulchrynscan.checks._fetch_headers")
    def test_finds_missing_headers(self, mock_fetch):
        mock_fetch.return_value = {"server": "nginx"}
        host = Host(ip="10.0.0.1", services=[Service(port=80, name="http")])
        findings = http_headers(host)

        assert len(findings) == 5
        titles = {f.title for f in findings}
        assert titles == {
            "Missing strict-transport-security header",
            "Missing content-security-policy header",
            "Missing x-frame-options header",
            "Missing x-content-type-options header",
            "Missing referrer-policy header",
        }
        # Severities
        assert any(f.severity == Severity.MEDIUM for f in findings)
        assert any(f.severity == Severity.LOW for f in findings)

    @patch("sepulchrynscan.checks._fetch_headers")
    def test_no_findings_when_all_present(self, mock_fetch):
        mock_fetch.return_value = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
        host = Host(ip="10.0.0.1", services=[Service(port=443, name="https")])
        assert http_headers(host) == []

    @patch("sepulchrynscan.checks._fetch_headers")
    def test_no_findings_when_service_not_http(self, mock_fetch):
        mock_fetch.return_value = None
        host = Host(ip="10.0.0.1", services=[Service(port=22, name="ssh")])
        assert http_headers(host) == []


# ---------------------------------------------------------------------------
# tls_config
# ---------------------------------------------------------------------------


class TestCheckTls:
    def _make_mock_ssock(self, version: str = "TLSv1.2", cert_der: bytes | None = None):
        ssock = MagicMock()
        ssock.version.return_value = version
        ssock.getpeercert.return_value = cert_der
        return ssock

    def _make_cert_der(self, not_after: datetime) -> bytes:
        """Build a minimal self-signed DER certificate for testing."""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509 import (
            CertificateBuilder,
            Name,
            NameAttribute,
            SubjectAlternativeName,
            DNSName,
        )
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = Name([NameAttribute(NameOID.COMMON_NAME, "test")])
        cert = (
            CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(1000)
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=365))
            .not_valid_after(not_after)
            .add_extension(SubjectAlternativeName([DNSName("test")]), critical=False)
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.DER)

    @patch("sepulchrynscan.checks.socket.create_connection")
    @patch("sepulchrynscan.checks.ssl.create_default_context")
    def test_flags_outdated_tls(self, mock_ctx_factory, mock_conn):
        ssock = self._make_mock_ssock(version="TLSv1.1")
        mock_ctx_factory.return_value.wrap_socket.return_value.__enter__ = (
            lambda *a: ssock
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__exit__ = (
            lambda *a: None
        )

        findings = _check_tls("10.0.0.1", 443)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert "TLSv1.1" in findings[0].description

    @patch("sepulchrynscan.checks.socket.create_connection")
    @patch("sepulchrynscan.checks.ssl.create_default_context")
    def test_flags_expired_cert(self, mock_ctx_factory, mock_conn):
        expired = datetime.now(timezone.utc) - timedelta(days=5)
        ssock = self._make_mock_ssock(
            version="TLSv1.2", cert_der=self._make_cert_der(expired)
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__enter__ = (
            lambda *a: ssock
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__exit__ = (
            lambda *a: None
        )

        findings = _check_tls("10.0.0.1", 443)
        assert any(f.severity == Severity.CRITICAL for f in findings)
        assert any("expired" in f.title.lower() for f in findings)

    @patch("sepulchrynscan.checks.socket.create_connection")
    @patch("sepulchrynscan.checks.ssl.create_default_context")
    def test_flags_cert_expiring_soon(self, mock_ctx_factory, mock_conn):
        soon = datetime.now(timezone.utc) + timedelta(days=15)
        ssock = self._make_mock_ssock(
            version="TLSv1.2", cert_der=self._make_cert_der(soon)
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__enter__ = (
            lambda *a: ssock
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__exit__ = (
            lambda *a: None
        )

        findings = _check_tls("10.0.0.1", 443)
        assert any(f.severity == Severity.MEDIUM for f in findings)
        assert any("expiring soon" in f.title.lower() for f in findings)

    @patch("sepulchrynscan.checks.socket.create_connection")
    @patch("sepulchrynscan.checks.ssl.create_default_context")
    def test_no_findings_for_good_tls(self, mock_ctx_factory, mock_conn):
        future = datetime.now(timezone.utc) + timedelta(days=90)
        ssock = self._make_mock_ssock(
            version="TLSv1.2", cert_der=self._make_cert_der(future)
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__enter__ = (
            lambda *a: ssock
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__exit__ = (
            lambda *a: None
        )

        findings = _check_tls("10.0.0.1", 443)
        assert findings == []

    @patch("sepulchrynscan.checks.socket.create_connection")
    def test_returns_empty_on_connection_failure(self, mock_conn):
        mock_conn.side_effect = OSError("Connection refused")
        assert _check_tls("10.0.0.1", 443) == []

    @patch("sepulchrynscan.checks.socket.create_connection")
    @patch("sepulchrynscan.checks.ssl.create_default_context")
    def test_flags_weak_cipher_negotiated(self, mock_ctx_factory, mock_conn):
        ssock = self._make_mock_ssock(version="TLSv1.2")
        ssock.cipher.return_value = ("ECDHE-RSA-RC4-SHA", "TLSv1/SSLv3", 128)
        future = datetime.now(timezone.utc) + timedelta(days=90)
        ssock.getpeercert.return_value = self._make_cert_der(future)
        mock_ctx_factory.return_value.wrap_socket.return_value.__enter__ = (
            lambda *a: ssock
        )
        mock_ctx_factory.return_value.wrap_socket.return_value.__exit__ = (
            lambda *a: None
        )

        findings = _check_tls("10.0.0.1", 443)
        assert any("Weak TLS cipher" in f.title for f in findings)
        assert any(f.severity == Severity.HIGH for f in findings)


class TestTlsConfig:
    @patch("sepulchrynscan.checks._check_tls")
    def test_only_checks_tls_named_services(self, mock_check):
        mock_check.return_value = [
            MagicMock(severity=Severity.HIGH),
        ]
        host = Host(
            ip="10.0.0.1",
            services=[
                Service(port=443, name="https"),
                Service(port=80, name="http"),
                Service(port=22, name="ssh"),
            ],
        )
        tls_config(host)
        assert mock_check.call_count == 1
        assert mock_check.call_args[0] == ("10.0.0.1", 443)


# ---------------------------------------------------------------------------
# exposed_services
# ---------------------------------------------------------------------------


class TestExposedServices:
    def test_flags_known_dangerous_services(self):
        host = Host(
            ip="10.0.0.1",
            services=[
                Service(port=23, name="telnet"),
                Service(port=3389, name="ms-wbt-server"),
                Service(port=8080, name="http-proxy"),
            ],
        )
        findings = exposed_services(host)
        assert len(findings) == 2
        severities = {f.severity for f in findings}
        assert severities == {Severity.CRITICAL, Severity.HIGH}

    def test_no_findings_for_safe_services(self):
        host = Host(
            ip="10.0.0.1",
            services=[
                Service(port=80, name="http"),
                Service(port=443, name="https"),
                Service(port=22, name="ssh"),
            ],
        )
        assert exposed_services(host) == []


# ---------------------------------------------------------------------------
# run_all
# ---------------------------------------------------------------------------


class TestAdminPanels:
    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_flags_admin_panel_on_non_standard_port(self, mock_get):
        response = MockResponse(
            {"content-type": "text/html"},
            status_code=200,
            body=(
                "<html><body><form><input name='password'>"
                "<input name='username'>login</form></body></html>"
            ),
        )
        mock_get.return_value = response
        host = Host(ip="10.0.0.1", services=[Service(port=9000, name="http")])
        findings = admin_panels(host)
        assert len(findings) == 1
        assert findings[0].source == FindingSource.ADMIN_PANEL
        assert mock_get.call_args.kwargs["allow_redirects"] is False
        assert mock_get.call_args.kwargs["stream"] is True
        assert response.closed is True

    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_ignores_standard_ports(self, mock_get):
        host = Host(
            ip="10.0.0.1",
            services=[
                Service(port=80, name="http"),
                Service(port=443, name="https"),
                Service(port=8080, name="http-proxy"),
            ],
        )
        assert admin_panels(host) == []
        mock_get.assert_not_called()

    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_ignores_non_admin_response(self, mock_get):
        mock_get.return_value = MockResponse(
            {"content-type": "text/html"},
            status_code=200,
            body="<html><body>hello world</body></html>",
        )
        host = Host(ip="10.0.0.1", services=[Service(port=9000, name="http")])
        assert admin_panels(host) == []

    @pytest.mark.parametrize("location", ["/admin/", "http://10.0.0.1:9000/admin/"])
    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_follows_redirect_within_scanned_service(self, mock_get, location):
        def respond(url, **_):
            if url == "http://10.0.0.1:9000/admin":
                return MockResponse({"location": location}, status_code=301)
            if url == "http://10.0.0.1:9000/admin/":
                return MockResponse({}, body="login username password")
            raise requests.ConnectionError("refused")

        mock_get.side_effect = respond
        host = Host(ip="10.0.0.1", services=[Service(port=9000, name="http")])

        assert len(admin_panels(host)) == 1

    @pytest.mark.parametrize(
        "location",
        [
            "http://10.0.0.2:9000/admin/",
            "http://10.0.0.1:9001/admin/",
            "http://10.0.0.1:9000@evil.example/",
            "//evil.example/admin/",
            "http://10.0.0.1:bad/",
            "file:///etc/passwd",
        ],
    )
    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_never_follows_redirect_out_of_scope(self, mock_get, location):
        mock_get.return_value = MockResponse(
            {"location": location}, status_code=302, body="login username password"
        )
        host = Host(ip="10.0.0.1", services=[Service(port=9000, name="http")])

        assert admin_panels(host) == []
        for call in mock_get.call_args_list:
            assert urlsplit(call.args[0]).netloc == "10.0.0.1:9000"

    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_redirect_loop_is_bounded(self, mock_get):
        mock_get.return_value = MockResponse({"location": "/"}, status_code=302)
        _fetch_headers("10.0.0.1", 9000)
        assert mock_get.call_count == _MAX_REDIRECTS + 1

    @patch("sepulchrynscan.checks._TARGET_SESSION.get")
    def test_ignores_admin_markers_beyond_body_limit(self, mock_get):
        mock_get.return_value = MockResponse(
            {"content-type": "text/html"},
            status_code=200,
            body="x" * _MAX_HTTP_BODY_BYTES + " login username",
        )
        host = Host(ip="10.0.0.1", services=[Service(port=9000, name="http")])

        assert admin_panels(host) == []


class TestRunAll:
    @patch("sepulchrynscan.checks.http_headers")
    @patch("sepulchrynscan.checks.tls_config")
    @patch("sepulchrynscan.checks.exposed_services")
    @patch("sepulchrynscan.checks.admin_panels")
    def test_aggregates_all_findings(self, mock_admin, mock_exp, mock_tls, mock_http):
        mock_http.return_value = [MagicMock(source=FindingSource.HTTP_HEADERS)]
        mock_tls.return_value = [MagicMock(source=FindingSource.TLS)]
        mock_exp.return_value = [MagicMock(source=FindingSource.EXPOSED_SERVICE)]
        mock_admin.return_value = [MagicMock(source=FindingSource.ADMIN_PANEL)]

        hosts = [Host(ip="10.0.0.1", services=[])]
        findings = run_all(hosts)

        assert len(findings) == 4
        mock_http.assert_called_once_with(hosts[0])
        mock_tls.assert_called_once_with(hosts[0])
        mock_exp.assert_called_once_with(hosts[0])
        mock_admin.assert_called_once_with(hosts[0])
