from __future__ import annotations

import email.message
import inspect
import io
import socket
import unittest
import urllib.error
import urllib.request
from unittest import mock

from provemark import net


class TrackingResponse(io.BytesIO):
    def __init__(self, body: bytes = b"", status: int = 200):
        super().__init__(body)
        self.status = status
        self.code = status
        self.read_sizes: list[int] = []

    def read(self, size: int = -1) -> bytes:
        self.read_sizes.append(size)
        return super().read(size)


class NetworkSecurityTests(unittest.TestCase):
    def setUp(self):
        self.getaddrinfo = mock.patch(
            "provemark.net.socket.getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
            ],
        ).start()
        self.build_opener = mock.patch(
            "provemark.net.urllib.request.build_opener"
        ).start()
        self.opener = self.build_opener.return_value
        self.response = TrackingResponse(b"ok")
        self.opener.open.return_value.__enter__.return_value = self.response
        self.urlopen = mock.patch("urllib.request.urlopen").start()
        self.sleep = mock.patch("provemark.net.time.sleep").start()

    def tearDown(self):
        mock.patch.stopall()

    def set_response(self, body: bytes = b"ok", status: int = 200) -> TrackingResponse:
        response = TrackingResponse(body, status)
        self.opener.open.return_value.__enter__.return_value = response
        return response

    def raise_http_error(self, code: int, url: str = "https://pypi.org/resource") -> None:
        headers = email.message.Message()
        if 300 <= code < 400:
            headers["Location"] = "http://127.0.0.1/internal"

        def side_effect(*args, **kwargs):
            raise urllib.error.HTTPError(
                url, code, "test HTTP error", headers, io.BytesIO(b"error")
            )

        self.opener.open.side_effect = side_effect

    def test_frozen_constants_and_signatures(self):
        expected_hosts = {
            "api.deps.dev",
            "pypi.org",
            "registry.npmjs.org",
            "crates.io",
            "repo.packagist.org",
            "rubygems.org",
            "hex.pm",
            "cran.r-project.org",
            "hackage.haskell.org",
            "repo1.maven.org",
            "api.nuget.org",
            "api.osv.dev",
            "raw.githubusercontent.com",
            "www.apache.org",
            "www.mozilla.org",
        }
        self.assertIsInstance(net.ALLOWED_HOSTS, frozenset)
        self.assertEqual(set(net.ALLOWED_HOSTS), expected_hosts)
        self.assertEqual(net.DEFAULT_MAX_RESPONSE_BYTES, 8 * 1024 * 1024)
        self.assertTrue(issubclass(net.UnsafeURLError, net.NetworkError))

        fetch_parameters = inspect.signature(net.fetch).parameters
        self.assertEqual(
            list(fetch_parameters),
            [
                "url",
                "timeout",
                "retries",
                "headers",
                "payload",
                "max_bytes",
                "allowed_hosts",
            ],
        )
        self.assertEqual(
            fetch_parameters["url"].kind, inspect.Parameter.POSITIONAL_OR_KEYWORD
        )
        for name in list(fetch_parameters)[1:]:
            self.assertEqual(fetch_parameters[name].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(fetch_parameters["retries"].default, 0)
        self.assertEqual(fetch_parameters["max_bytes"].default, 8 * 1024 * 1024)
        self.assertNotIn("offline", fetch_parameters)

        json_parameters = inspect.signature(net.http_json).parameters
        self.assertEqual(json_parameters["payload"].kind, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        self.assertIn("max_bytes", json_parameters)
        self.assertIn("allowed_hosts", json_parameters)
        self.assertEqual(json_parameters["max_bytes"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(json_parameters["allowed_hosts"].kind, inspect.Parameter.KEYWORD_ONLY)

        text_parameters = inspect.signature(net.http_text).parameters
        self.assertIn("max_bytes", text_parameters)
        self.assertIn("allowed_hosts", text_parameters)
        self.assertEqual(text_parameters["max_bytes"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(text_parameters["allowed_hosts"].kind, inspect.Parameter.KEYWORD_ONLY)

    def test_unsafe_schemes_make_no_outbound_request(self):
        urls = [
            "file:///etc/passwd",
            "gopher://evil.example/_payload",
            "ftp://evil.example/resource",
            "data:text/plain,content",
        ]
        for url in urls:
            with self.subTest(url=url):
                with self.assertRaises(net.NetworkError):
                    net.fetch(url)
        self.getaddrinfo.assert_not_called()
        self.build_opener.assert_not_called()
        self.urlopen.assert_not_called()

    def test_non_allowlisted_host_makes_no_dns_or_outbound_request(self):
        for url in (
            "https://evil.example/resource",
            "https://pypi.org.evil.example/resource",
            "https://notpypi.org/resource",
        ):
            with self.subTest(url=url):
                with self.assertRaises(net.UnsafeURLError):
                    net.validate_url(url)
        self.getaddrinfo.assert_not_called()
        self.build_opener.assert_not_called()
        self.urlopen.assert_not_called()

    def test_ip_literals_and_localhost_are_rejected(self):
        urls = [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.8/admin",
            "http://172.16.4.2/admin",
            "http://192.168.1.8/admin",
            "http://100.64.0.8/",
            "http://192.0.0.8/",
            "http://198.18.0.8/",
            "http://[::1]/",
            "http://[fd00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost/admin",
            "http://service.localhost/admin",
            "http://localhost./admin",
        ]
        for url in urls:
            with self.subTest(url=url):
                self.getaddrinfo.reset_mock()
                with self.assertRaises(net.UnsafeURLError):
                    net.fetch(url)
                self.getaddrinfo.assert_not_called()
                self.opener.open.assert_not_called()
        self.urlopen.assert_not_called()

    def test_every_dns_result_must_be_public(self):
        private_addresses = [
            "127.0.0.1",
            "169.254.169.254",
            "10.1.2.3",
            "192.168.1.10",
            "100.64.0.1",
            "192.0.0.1",
            "198.18.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ]
        for address in private_addresses:
            with self.subTest(address=address):
                family = socket.AF_INET6 if ":" in address else socket.AF_INET
                self.getaddrinfo.return_value = [
                    (family, socket.SOCK_STREAM, 6, "", (address, 443, 0, 0))
                ]
                with self.assertRaises(net.UnsafeURLError):
                    net.validate_url("https://pypi.org/")

        self.getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443)),
        ]
        with self.assertRaises(net.UnsafeURLError):
            net.validate_url("https://pypi.org/")
        self.build_opener.assert_not_called()

    def test_dns_failure_is_network_error(self):
        self.getaddrinfo.side_effect = socket.gaierror("DNS unavailable")
        with self.assertRaises(net.NetworkError):
            net.fetch("https://pypi.org/")
        self.build_opener.assert_not_called()

    def test_allowlisted_hosts_pass_dns_validation(self):
        for host in sorted(net.ALLOWED_HOSTS):
            url = f"https://{host}/path"
            with self.subTest(host=host):
                self.assertEqual(net.validate_url(url), url)
        self.assertEqual(self.getaddrinfo.call_count, len(net.ALLOWED_HOSTS))

    def test_trusted_append_must_be_a_dns_name_and_expands_defaults(self):
        url = "https://trusted.example/path"
        self.assertEqual(
            net.validate_url(url, allowed_hosts=["trusted.example"]), url
        )
        self.assertEqual(
            net.validate_url(
                "https://pypi.org/path", allowed_hosts={"another.example"}
            ),
            "https://pypi.org/path",
        )
        invalid_values = [
            "127.0.0.1",
            "::1",
            "localhost",
            "evil.localhost",
            "bad_host.example",
            "https://trusted.example",
        ]
        for value in invalid_values:
            with self.subTest(value=value):
                with self.assertRaises(net.UnsafeURLError):
                    net.validate_url(
                        "https://pypi.org/", allowed_hosts=[value]
                    )

    def test_userinfo_and_non_standard_ports_are_rejected(self):
        urls = [
            "https://user:password@pypi.org/path",
            "https://user@pypi.org/path",
            "https://pypi.org:8080/path",
            "http://pypi.org:8081/path",
            "https://pypi.org:not-a-port/path",
        ]
        for url in urls:
            with self.subTest(url=url):
                with self.assertRaises(net.UnsafeURLError):
                    net.validate_url(url)
        self.getaddrinfo.assert_not_called()
        for url in ("https://pypi.org:443/path", "http://pypi.org:80/path"):
            with self.subTest(url=url):
                self.assertEqual(net.validate_url(url), url)

    def test_fetch_posts_json_and_disables_proxies(self):
        self.set_response(b'{"ok": true}')
        result = net.fetch(
            "https://pypi.org/path",
            timeout=3.5,
            headers={"X-Test": "yes"},
            payload={"name": "demo"},
        )
        self.assertEqual(result, b'{"ok": true}')
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.data, b'{"name": "demo"}')
        header_names = {name.lower(): value for name, value in request.header_items()}
        self.assertEqual(header_names["content-type"], "application/json")
        self.assertEqual(header_names["x-test"], "yes")
        self.assertEqual(self.opener.open.call_args.kwargs["timeout"], 3.5)

        proxy_handler = next(
            argument
            for argument in self.build_opener.call_args.args
            if isinstance(argument, urllib.request.ProxyHandler)
        )
        self.assertEqual(proxy_handler.proxies, {})
        self.assertTrue(
            any(
                isinstance(argument, net._NoRedirectHandler)
                for argument in self.build_opener.call_args.args
            )
        )

    def test_response_limit_is_streamed_and_enforced(self):
        response = self.set_response(b"12345")
        with self.assertRaises(net.NetworkError):
            net.fetch("https://pypi.org/large", max_bytes=4)
        self.assertLessEqual(max(response.read_sizes), 5)

        self.set_response(b"12345")
        self.assertEqual(
            net.fetch("https://pypi.org/exact", max_bytes=5), b"12345"
        )

    def test_400_and_404_keep_existing_wrapper_semantics(self):
        for code in (400, 404):
            with self.subTest(code=code, function="http_json"):
                self.opener.open.reset_mock()
                self.raise_http_error(code)
                self.assertIsNone(
                    net.http_json("https://pypi.org/missing", retries=3)
                )
                self.assertEqual(self.opener.open.call_count, 1)

            with self.subTest(code=code, function="http_text"):
                self.opener.open.reset_mock()
                self.raise_http_error(code)
                self.assertEqual(net.http_text("https://pypi.org/missing"), "")
                self.assertEqual(self.opener.open.call_count, 1)

    def test_other_http_errors_retry_then_raise_network_error(self):
        self.raise_http_error(500)
        with self.assertRaises(net.NetworkError):
            net.fetch("https://pypi.org/error", retries=1)
        self.assertEqual(self.opener.open.call_count, 2)
        self.assertEqual(self.sleep.call_count, 1)

    def test_every_redirect_status_is_rejected_without_a_second_request(self):
        for status in range(300, 309):
            with self.subTest(status=status):
                self.opener.open.reset_mock()
                self.opener.open.side_effect = None
                self.set_response(b"redirect-body", status=status)
                with self.assertRaises(net.NetworkError):
                    net.fetch("https://pypi.org/redirect")
                self.assertEqual(self.opener.open.call_count, 1)

        self.opener.open.reset_mock()
        self.raise_http_error(302)
        with self.assertRaises(net.UnsafeURLError):
            net.fetch("https://pypi.org/redirect", retries=3)
        self.assertEqual(self.opener.open.call_count, 1)

        handler = net._NoRedirectHandler()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(handler_code=code):
                with self.assertRaises(net.UnsafeURLError):
                    handler.redirect_request(
                        None, None, code, "redirect", {}, "http://127.0.0.1/internal"
                    )

    def test_http_json_and_http_text_call_fetch_once(self):
        url = "https://pypi.org/resource"
        headers = {"X-Test": "yes"}
        allowed_hosts = {"trusted.example"}
        expected_json_headers = {
            "User-Agent": net.USER_AGENT,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Test": "yes",
        }
        with mock.patch.object(
            net, "fetch", return_value=b'{"ok": true}'
        ) as fetch:
            result = net.http_json(
                url,
                {"name": "demo"},
                timeout=5.0,
                retries=2,
                headers=headers,
                max_bytes=1024,
                allowed_hosts=allowed_hosts,
            )
        self.assertEqual(result, {"ok": True})
        fetch.assert_called_once_with(
            url,
            timeout=5.0,
            retries=2,
            headers=expected_json_headers,
            payload={"name": "demo"},
            max_bytes=1024,
            allowed_hosts=allowed_hosts,
        )

        with mock.patch.object(net, "fetch", return_value=b"license text") as fetch:
            result = net.http_text(
                url,
                timeout=6.0,
                retries=3,
                max_bytes=2048,
                allowed_hosts=allowed_hosts,
            )
        self.assertEqual(result, "license text")
        fetch.assert_called_once_with(
            url,
            timeout=6.0,
            retries=3,
            max_bytes=2048,
            allowed_hosts=allowed_hosts,
        )

    def test_json_decoding_failures_become_network_errors(self):
        self.set_response(b"not-json")
        with self.assertRaises(net.NetworkError):
            net.http_json("https://pypi.org/invalid")


if __name__ == "__main__":
    unittest.main()
