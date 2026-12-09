from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from provemark.config import load_config
from provemark.scanners import deps, license as license_scanner
from provemark.scanners.files import CollectedFiles, collect_files


FAKE_EXTERNAL_SECRET = "AKIAFAKEEXTERNAL0000"


class FileBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "repository"
        self.outside = self.base / "outside"
        self.root.mkdir()
        self.outside.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def config(self):
        return load_config(self.root)

    def write(self, relative: str, content: str = "x = 1\n", *, root: Path | None = None) -> Path:
        destination = (root or self.root) / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")
        return destination

    def symlink(self, target: Path | str, relative: str, *, root: Path | None = None) -> Path:
        link = (root or self.root) / relative
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        return link

    def test_external_file_symlink_is_rejected_with_safe_note(self) -> None:
        secret = self.write("credentials.txt", FAKE_EXTERNAL_SECRET + "\n", root=self.outside)
        self.symlink(secret, "nested/escape.txt")

        collected, notes = collect_files(self.root, self.config())

        self.assertIsInstance(collected, CollectedFiles)
        self.assertNotIn("nested/escape.txt", {item.rel for item in collected})
        self.assertFalse(any(FAKE_EXTERNAL_SECRET in item.lines for item in collected))
        self.assertEqual(collected.skipped_symlinks, ["nested/escape.txt"])
        self.assertTrue(any("nested/escape.txt" in note for note in notes))
        self.assertNotIn(str(self.outside), "\n".join(notes))
        self.assertEqual(notes, list(dict.fromkeys(notes)))

    def test_broken_symlink_is_visible_without_target_path(self) -> None:
        missing = self.outside / "missing-credentials.txt"
        self.symlink(missing, "broken.txt")

        collected, notes = collect_files(self.root, self.config())

        self.assertEqual(collected.skipped_symlinks, ["broken.txt"])
        self.assertTrue(any("broken.txt" in note for note in notes))
        self.assertNotIn(str(missing), "\n".join(notes))

    def test_internal_relative_symlink_remains_readable(self) -> None:
        self.write("targets/original.txt", "internal = yes\n")
        self.symlink(Path("../targets/original.txt"), "links/alias.txt")

        collected, _ = collect_files(self.root, self.config())
        by_rel = {item.rel: item for item in collected}

        self.assertIn("targets/original.txt", by_rel)
        self.assertIn("links/alias.txt", by_rel)
        self.assertEqual(by_rel["links/alias.txt"].lines, ["internal = yes"])
        self.assertEqual(collected.skipped_symlinks, [])

    def test_root_symlink_uses_real_root_as_containment_boundary(self) -> None:
        self.write("inside.txt", "inside = yes\n")
        alias = self.base / "repository-link"
        try:
            alias.symlink_to(self.root, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")

        config = load_config(alias)
        collected, notes = collect_files(alias, config)

        self.assertIn("inside.txt", {item.rel for item in collected})
        self.assertEqual(collected.skipped_symlinks, [])
        self.assertEqual(notes, [])

    def test_dependency_discovery_does_not_read_external_manifest_symlink(self) -> None:
        outside = self.write("outside-requirements.txt", "outside-secret-dep==1.2.3\n", root=self.outside)
        self.symlink(outside, "requirements.txt")
        result = deps.collect(self.root, self.config())
        self.assertNotIn("outside-secret-dep", {package.name for package in result.packages})
        self.assertTrue(any("requirements.txt" in note for note in result.notes))

    def test_root_license_symlink_outside_is_not_read(self) -> None:
        outside = self.write("LICENSE", "MIT License\n", root=self.outside)
        self.symlink(outside, "LICENSE")
        context = type("LicenseContext", (), {"root": self.root})()
        self.assertEqual(license_scanner._license_file(context), ("", ""))

    def test_directory_symlink_is_not_followed(self) -> None:
        self.write("outside-secret.txt", FAKE_EXTERNAL_SECRET + "\n", root=self.outside)
        self.symlink(self.outside, "outside-directory")

        collected, _ = collect_files(self.root, self.config())

        self.assertFalse(any(item.rel.startswith("outside-directory/") for item in collected))
        self.assertFalse(any(FAKE_EXTERNAL_SECRET in item.lines for item in collected))

    def test_regular_nested_files_are_not_lost(self) -> None:
        self.write("a.py")
        self.write("nested/b.json", '{"ok": true}\n')
        self.write("docs/README.md", "# documentation\n")

        collected, _ = collect_files(self.root, self.config())

        self.assertEqual({item.rel for item in collected}, {"a.py", "nested/b.json", "docs/README.md"})

    def test_line_20001_is_retained_and_file_marked_as_large(self) -> None:
        lines = [f"line {number}" for number in range(1, 20001)] + [FAKE_EXTERNAL_SECRET]
        self.write("large.txt", "\n".join(lines) + "\n")

        collected, notes = collect_files(self.root, self.config())

        self.assertEqual(len(collected), 1)
        item = collected[0]
        self.assertTrue(item.truncated)
        self.assertEqual(item.line_count, 20001)
        self.assertEqual(len(item.lines), 20001)
        self.assertIn(FAKE_EXTERNAL_SECRET, item.lines)
        self.assertEqual(item.lines[20000], FAKE_EXTERNAL_SECRET)
        self.assertEqual(collected.truncated_files, ["large.txt"])
        self.assertTrue(any("large.txt" in note for note in notes))

    def test_large_text_file_is_skipped_with_structured_relative_path(self) -> None:
        config = self.config()
        config.max_file_bytes = 64
        self.write("small.txt", "ok\n")
        self.write("too-large.txt", "x" * 100 + "\n")

        collected, notes = collect_files(self.root, config)

        self.assertEqual({item.rel for item in collected}, {"small.txt"})
        self.assertEqual(collected.skipped_large_count, 1)
        self.assertEqual(collected.skipped_large_files, ["too-large.txt"])
        self.assertTrue(any("too-large.txt" in note for note in notes))

    def test_large_known_binary_is_not_reported_as_skipped_text(self) -> None:
        config = self.config()
        config.max_file_bytes = 64
        self.write("large.png", "\x00" * 128)

        collected, notes = collect_files(self.root, config)

        self.assertEqual(collected, [])
        self.assertEqual(collected.skipped_large_count, 0)
        self.assertEqual(collected.skipped_large_files, [])
        self.assertFalse(any("large.png" in note for note in notes))

    def test_max_files_limit_is_unchanged(self) -> None:
        config = self.config()
        config.max_files = 1
        self.write("a.py")
        self.write("b.py")

        collected, notes = collect_files(self.root, config)

        self.assertEqual(len(collected), 1)
        self.assertTrue(any("文件数超过上限 1" in note for note in notes))


if __name__ == "__main__":
    unittest.main()
