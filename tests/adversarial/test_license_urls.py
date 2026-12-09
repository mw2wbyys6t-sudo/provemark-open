from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest import mock

from provemark import net
from provemark.models import Package
from provemark.scanners import license as license_scanner


MIT_TEXT = (
    "MIT License\n\nCopyright (c) 2026 Example\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy "
    "of this software and associated documentation files (the \"Software\"), to deal "
    "in the Software without restriction, including without limitation the rights "
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell "
    "copies of the Software, and to permit persons to whom the Software is "
    "furnished to do so, subject to the following conditions:\n\n"
    "The above copyright notice and this permission notice shall be included in all "
    "copies or substantial portions of the Software.\n\n"
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR "
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, "
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE "
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER "
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, "
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE "
    "SOFTWARE.\n"
)


class FakeCache:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def get(self, key: str, ttl: int):
        return self.values.get(key)

    def set(self, key: str, value: str) -> None:
        self.values[key] = value


class FakeContext:
    def __init__(self, allowed_hosts=None) -> None:
        self.config = SimpleNamespace(
            timeout=7.0,
            network_allowed_hosts=(
                ["packages.example"] if allowed_hosts is None else allowed_hosts
            ),
            network_enabled=True,
        )
        self.cache = FakeCache()
        self.notes: list[str] = []
        self.network_failed = False
        self.network_used = False
        self.license_resolved: dict[str, str] = {}
        self.offline = False

    def note(self, message: str) -> None:
        self.notes.append(message)


def make_package(ecosystem: str, ref: str, version: str = "1.0.0") -> Package:
    return Package(
        name=ref,
        ecosystem=ecosystem,
        version=version,
        manifest="packages.lock.json",
    )


def nuspec(license_url: str) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<package><metadata><licenseUrl>'
        f"{license_url}"
        "</licenseUrl></metadata></package>"
    )


class LicenseURLSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.http_json = mock.patch.object(license_scanner, "http_json").start()
        self.http_text = mock.patch.object(license_scanner, "http_text").start()
        self.http_json.return_value = {}
        self.http_text.return_value = ""

    def tearDown(self) -> None:
        mock.patch.stopall()

    def test_packagist_parent_segments_skip_without_request(self) -> None:
        values = [
            "vendor/../../../etc/passwd",
            "vendor/..",
            "vendor/%2e%2e/internal",
            "vendor/package?next=evil",
            "vendor/package#fragment",
        ]
        for ref in values:
            with self.subTest(ref=ref):
                ctx = FakeContext()
                package = make_package("Packagist", ref)
                self.http_json.reset_mock()
                self.assertEqual(license_scanner._packagist_license(ctx, package), "")
                self.http_json.assert_not_called()
                self.assertTrue(ctx.notes)
                self.assertNotIn(ref, "\n".join(ctx.notes))

        ctx = FakeContext()
        package = make_package("Packagist", "vendor/package", "../../1.0.0")
        self.http_json.reset_mock()
        self.assertEqual(license_scanner._packagist_license(ctx, package), "")
        self.http_json.assert_not_called()
        self.assertTrue(ctx.notes)

    def test_maven_parent_segments_skip_without_request(self) -> None:
        values = [
            "com/example/../../internal:artifact",
            "com.example:../../internal",
            "com.example:artifact:extra",
            "com/example/../../internal",
        ]
        for ref in values:
            with self.subTest(ref=ref):
                ctx = FakeContext()
                package = make_package("Maven", ref)
                self.http_text.reset_mock()
                self.assertEqual(license_scanner._maven_license(ctx, package), "")
                self.http_text.assert_not_called()
                self.assertTrue(ctx.notes)

        ctx = FakeContext()
        package = make_package("Maven", "com.example:artifact", "../../1.0.0")
        self.http_text.reset_mock()
        self.assertEqual(license_scanner._maven_license(ctx, package), "")
        self.http_text.assert_not_called()
        self.assertTrue(ctx.notes)

    def test_nuget_parent_segments_skip_without_request(self) -> None:
        for ref in ["pk/../../x", "pk\\..\\x", "pk%2e%2e", "pk?next=evil"]:
            with self.subTest(ref=ref):
                ctx = FakeContext()
                package = make_package("NuGet", ref)
                self.http_text.reset_mock()
                self.assertEqual(license_scanner._nuget_license(ctx, package), "")
                self.http_text.assert_not_called()
                self.assertTrue(ctx.notes)

        ctx = FakeContext()
        package = make_package("NuGet", "Package.Name", "../../1.0.0")
        self.http_text.reset_mock()
        self.assertEqual(license_scanner._nuget_license(ctx, package), "")
        self.http_text.assert_not_called()
        self.assertTrue(ctx.notes)

    def test_raw_github_parent_query_and_fragment_are_rejected(self) -> None:
        targets = [
            "../../evil",
            "https://github.com/acme/project/blob/main/../../etc/passwd",
            "https://github.com/acme/project/blob/main/LICENSE?next=evil.example",
            "https://github.com/acme/project/blob/main/LICENSE#fragment",
            "https://github.com/../evil/project/blob/main/LICENSE",
            "https://github.com/acme/../../evil/blob/main/LICENSE",
            "https://github.com/acme/project/blob/main/%2e%2e/LICENSE",
            "file:///etc/passwd",
            "gopher://evil.example/_payload",
        ]
        for target in targets:
            with self.subTest(target=target):
                converted = license_scanner._raw_license_url(target)
                self.assertEqual(converted, "")

        ctx = FakeContext()
        package = make_package("NuGet", "Package.Name")
        self.http_text.side_effect = [
            nuspec("https://github.com/acme/project/blob/main/../../etc/passwd"),
            MIT_TEXT,
        ]
        self.assertEqual(license_scanner._nuget_license(ctx, package), "")
        self.assertEqual(self.http_text.call_count, 1)
        self.assertTrue(ctx.notes)

    def test_normal_registry_urls_use_segment_encoding(self) -> None:
        cases = [
            (
                make_package("npm", "@scope/name", "1.0.0+build"),
                license_scanner._npm_license,
                self.http_json,
                "https://registry.npmjs.org/%40scope/name/1.0.0%2Bbuild",
            ),
            (
                make_package("Maven", "com.example:artifact", "1.0.0+build"),
                license_scanner._maven_license,
                self.http_text,
                "https://repo1.maven.org/maven2/com/example/artifact/"
                "1.0.0%2Bbuild/artifact-1.0.0%2Bbuild.pom",
            ),
            (
                make_package("NuGet", "Package.Name", "1.0.0+build"),
                license_scanner._nuget_license,
                self.http_text,
                "https://api.nuget.org/v3-flatcontainer/package.name/"
                "1.0.0%2Bbuild/package.name.nuspec",
            ),
            (
                make_package("Packagist", "vendor/package", "1.0.0"),
                license_scanner._packagist_license,
                self.http_json,
                "https://repo.packagist.org/p2/vendor/package.json",
            ),
        ]
        for package, fetcher, request_mock, expected_url in cases:
            with self.subTest(expected_url=expected_url):
                ctx = FakeContext()
                request_mock.reset_mock()
                self.http_json.return_value = {}
                self.http_text.return_value = ""
                fetcher(ctx, package)
                request_mock.assert_called_once()
                self.assertEqual(request_mock.call_args.args[0], expected_url)
                self.assertEqual(
                    request_mock.call_args.kwargs["allowed_hosts"],
                    ["packages.example"],
                )
                self.assertEqual(request_mock.call_args.kwargs["timeout"], 7.0)

    def test_nuget_link_local_license_url_makes_no_second_request(self) -> None:
        target = (
            "http://169.254.169.254/latest/meta-data/"
            "iam/security-credentials/"
        )
        with mock.patch("provemark.net.socket.getaddrinfo") as getaddrinfo:
            with self.assertRaises(net.UnsafeURLError):
                net.validate_url(target, allowed_hosts=[])
            getaddrinfo.assert_not_called()

        ctx = FakeContext(allowed_hosts=[])
        package = make_package("NuGet", "Package.Name")
        self.http_text.side_effect = [nuspec(target), MIT_TEXT]
        self.assertEqual(license_scanner._nuget_license(ctx, package), "")
        self.assertEqual(self.http_text.call_count, 1)
        self.assertTrue(ctx.notes)
        for call in self.http_text.call_args_list:
            self.assertEqual(call.kwargs["allowed_hosts"], [])
            self.assertEqual(call.kwargs["timeout"], 7.0)

    def test_nuget_unknown_external_host_is_skipped(self) -> None:
        ctx = FakeContext(allowed_hosts=[])
        package = make_package("NuGet", "Package.Name")
        self.http_text.side_effect = [nuspec("https://evil.example/license"), MIT_TEXT]
        self.assertEqual(license_scanner._nuget_license(ctx, package), "")
        self.assertEqual(self.http_text.call_count, 1)
        self.assertTrue(ctx.notes)
        self.assertNotIn("evil.example", "\n".join(ctx.notes))

    def test_nuget_external_network_error_is_not_raised(self) -> None:
        ctx = FakeContext(allowed_hosts=["license.example"])
        package = make_package("NuGet", "Package.Name")
        self.http_text.side_effect = [
            nuspec("https://license.example/LICENSE"),
            net.NetworkError("blocked"),
        ]
        self.assertEqual(license_scanner._nuget_license(ctx, package), "")
        self.assertEqual(self.http_text.call_count, 2)
        self.assertTrue(ctx.notes)
        self.assertEqual(
            self.http_text.call_args_list[1].kwargs["allowed_hosts"],
            ["license.example"],
        )

    def test_nuget_non_http_schemes_make_no_second_request(self) -> None:
        for target in [
            "file:///etc/passwd",
            "gopher://evil.example/_payload",
            "ftp://evil.example/license",
        ]:
            with self.subTest(target=target):
                ctx = FakeContext()
                package = make_package("NuGet", "Package.Name")
                self.http_text.reset_mock()
                self.http_text.side_effect = [nuspec(target), MIT_TEXT]
                self.assertEqual(license_scanner._nuget_license(ctx, package), "")
                self.assertEqual(self.http_text.call_count, 1)
                self.assertTrue(ctx.notes)

    def test_nuget_known_and_normal_license_urls_still_work(self) -> None:
        known = [
            ("https://licenses.nuget.org/MIT", "MIT"),
            ("https://opensource.org/licenses/MIT", "MIT"),
        ]
        for target, expected in known:
            with self.subTest(target=target):
                ctx = FakeContext(allowed_hosts=[])
                package = make_package("NuGet", "Package.Name")
                self.http_text.reset_mock()
                self.http_text.side_effect = [nuspec(target)]
                self.assertEqual(license_scanner._nuget_license(ctx, package), expected)
                self.assertEqual(self.http_text.call_count, 1)

        ctx = FakeContext(allowed_hosts=[])
        package = make_package("NuGet", "Package.Name")
        self.http_text.reset_mock()
        self.http_text.side_effect = [
            nuspec("https://github.com/acme/project/blob/main/LICENSE"),
            MIT_TEXT,
        ]
        self.assertEqual(license_scanner._nuget_license(ctx, package), "MIT")
        self.assertEqual(self.http_text.call_count, 2)
        self.assertEqual(
            self.http_text.call_args_list[1].args[0],
            "https://raw.githubusercontent.com/acme/project/main/LICENSE",
        )
        self.assertEqual(
            self.http_text.call_args_list[1].kwargs["allowed_hosts"], []
        )

    def test_every_registry_request_receives_allowed_hosts_and_timeout(self) -> None:
        cases = [
            ("PyPI", "requests", "2.31.0", license_scanner._pypi_license, self.http_json, {}),
            ("npm", "@scope/name", "1.0.0", license_scanner._npm_license, self.http_json, {}),
            (
                "crates.io",
                "serde",
                "1.0.0",
                license_scanner._crates_license,
                self.http_json,
                {},
            ),
            (
                "Packagist",
                "vendor/package",
                "1.0.0",
                license_scanner._packagist_license,
                self.http_json,
                {},
            ),
            (
                "RubyGems",
                "rack",
                "3.0.0",
                license_scanner._rubygems_license,
                self.http_json,
                [],
            ),
            ("Hex", "phoenix", "1.7.0", license_scanner._hex_license, self.http_json, {}),
            ("CRAN", "ggplot2", "3.5.0", license_scanner._cran_license, self.http_text, ""),
            (
                "Hackage",
                "aeson",
                "2.2.0",
                license_scanner._hackage_license,
                self.http_text,
                "",
            ),
            (
                "Maven",
                "com.example:artifact",
                "1.0.0",
                license_scanner._maven_license,
                self.http_text,
                "",
            ),
            (
                "NuGet",
                "Package.Name",
                "1.0.0",
                license_scanner._nuget_license,
                self.http_text,
                "",
            ),
        ]
        for ecosystem, ref, version, fetcher, request_mock, payload in cases:
            with self.subTest(ecosystem=ecosystem):
                ctx = FakeContext()
                package = make_package(ecosystem, ref, version)
                self.http_json.reset_mock()
                self.http_text.reset_mock()
                self.http_json.return_value = payload
                self.http_text.return_value = payload
                fetcher(ctx, package)
                request_mock.assert_called_once()
                self.assertEqual(
                    request_mock.call_args.kwargs["allowed_hosts"],
                    ["packages.example"],
                )
                self.assertEqual(request_mock.call_args.kwargs["timeout"], 7.0)

        ctx = FakeContext()
        package = make_package("PyPI", "requests", "2.31.0")
        self.http_json.reset_mock()
        self.http_json.return_value = {"licenses": ["MIT"]}
        self.assertEqual(license_scanner._package_license(ctx, package), "MIT")
        self.http_json.assert_called_once()
        self.assertEqual(
            self.http_json.call_args.kwargs["allowed_hosts"], ["packages.example"]
        )
        self.assertEqual(self.http_json.call_args.kwargs["timeout"], 7.0)

    def test_offline_and_disabled_network_make_no_requests(self) -> None:
        for offline, network_enabled in [(True, True), (False, False)]:
            with self.subTest(offline=offline, network_enabled=network_enabled):
                ctx = FakeContext(allowed_hosts=[])
                ctx.offline = offline
                ctx.config.network_enabled = network_enabled
                ctx.deps = SimpleNamespace(
                    packages=[make_package("PyPI", "requests", "2.31.0")]
                )
                license_scanner.resolve_licenses(ctx)
                self.http_json.assert_not_called()
                self.http_text.assert_not_called()

    def test_deps_dev_parent_segments_and_credentials_skip(self) -> None:
        cases = [
            ("Go", "github.com/acme/../../evil", "1.2.3"),
            ("Maven", "com/example/../../internal", "1.0.0"),
            ("Maven", "com.example:artifact:extra", "1.0.0"),
            ("Maven", "com.example:artifact", "../../1.0.0"),
            (
                "Packagist",
                "https://user:super-secret@evil.example/../../etc/passwd",
                "1.0.0",
            ),
        ]
        for ecosystem, ref, version in cases:
            with self.subTest(ecosystem=ecosystem, ref=ref):
                ctx = FakeContext()
                package = make_package(ecosystem, ref, version)
                self.http_json.reset_mock()
                self.http_text.reset_mock()
                self.assertEqual(
                    license_scanner._package_license(ctx, package), ""
                )
                self.http_json.assert_not_called()
                self.http_text.assert_not_called()
                self.assertTrue(ctx.notes)
                notes = "\n".join(ctx.notes)
                self.assertNotIn("super-secret", notes)
                self.assertNotIn("evil.example", notes)
                self.assertNotIn("http://", notes)
                self.assertNotIn("https://", notes)


if __name__ == "__main__":
    unittest.main()
