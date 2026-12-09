from __future__ import annotations

import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from provemark.cache import Cache
from provemark import history

SKIP_NOT_POSIX = "owner-only 权限位只在 POSIX 上可断言（Windows 的 st_mode 不承载 0o077）"


class CacheIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.directory = Path(self.tmp.name) / "cache"
        self.directory.mkdir()
        self.path = self.directory / "cache.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_non_numeric_timestamp_is_a_cache_miss_not_a_crash(self) -> None:
        self.path.write_text(
            json.dumps({"osv:query:x": {"ts": "not-a-number", "value": []}}),
            encoding="utf-8",
        )
        cache = Cache(self.directory)
        self.assertIsNone(cache.get("osv:query:x", 3600))

    def test_forged_legacy_empty_vulnerability_list_is_not_trusted(self) -> None:
        self.path.write_text(
            json.dumps({"osv:query:x": {"ts": time.time(), "value": []}}),
            encoding="utf-8",
        )
        cache = Cache(self.directory)
        self.assertIsNone(cache.get("osv:query:x", 3600))

    def test_tampered_signed_value_is_rejected(self) -> None:
        cache = Cache(self.directory)
        cache.set("osv:query:x", ["OSV-1"])
        cache.save()
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        payload["osv:query:x"]["value"] = []
        self.path.write_text(json.dumps(payload), encoding="utf-8")

        reloaded = Cache(self.directory)
        self.assertIsNone(reloaded.get("osv:query:x", 3600))

    def test_expected_type_rejects_schema_confusion(self) -> None:
        cache = Cache(self.directory)
        cache.set("osv:query:x", "not-a-list")
        self.assertIsNone(cache.get("osv:query:x", 3600, expected_type=list))

    @unittest.skipIf(os.name != "posix", SKIP_NOT_POSIX)
    def test_cache_and_signing_key_are_owner_only(self) -> None:
        cache = Cache(self.directory)
        cache.set("lic:x", "MIT")
        cache.save()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode) & 0o077, 0)
        key_path = self.directory / ".cache-key"
        if key_path.exists():
            self.assertEqual(stat.S_IMODE(key_path.stat().st_mode) & 0o077, 0)

    def test_osv_cache_keys_are_repository_and_source_bound(self) -> None:
        from provemark.scanners.vuln import _cache_key

        first = _cache_key("/repo/one", "query", "pkg:pypi:requests@2.19.1")
        second = _cache_key("/repo/two", "query", "pkg:pypi:requests@2.19.1")
        self.assertNotEqual(first, second)
        self.assertIn("api.osv.dev", first)
        self.assertIn("2.19.1", first)

    @unittest.skipIf(os.name != "posix", SKIP_NOT_POSIX)
    def test_history_file_is_owner_only(self) -> None:
        path = self.directory / "history.jsonl"
        record = {
            "v": 1,
            "ts": "2026-01-01T00:00:00Z",
            "root": "/private/repo",
            "score": 100,
            "counts": {},
            "findings": [],
        }
        history.append_record(record, path=path)
        self.assertTrue(path.exists())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
