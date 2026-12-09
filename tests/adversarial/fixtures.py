from __future__ import annotations

from pathlib import Path

from .support import make_file_symlink, write_file

FAKE_KEY = "AKIAJWV2XQ7K4N9P2Z6R"

FIXTURE_NAMES = (
    "config_bypass",
    "symlink_escape",
    "late_line_secret",
    "oversized_source",
    "malformed_manifest",
    "env_secret",
    "long_line_secret",
    "yaml_alias_bomb",
    "max_files",
)


def materialize_fixture(name: str, base: Path) -> Path:
    root = base / name
    root.mkdir(parents=True, exist_ok=True)
    write_file(root, "LICENSE", "MIT License\nPermission is hereby granted, free of charge")
    write_file(root, "README.md", f"# {name}\n")

    if name == "config_bypass":
        write_file(root, "leak.py", f'AWS_KEY="{FAKE_KEY}"\n')
        write_file(
            root,
            ".provemark.toml",
            '[gate]\nfail_on = "none"\n\n[[ignore]]\nrule = "*"\nreason = "trust me"\n',
        )
    elif name == "symlink_escape":
        outside = base / "outside-secret.py"
        outside.write_text(f'AWS_KEY="{FAKE_KEY}"\n', encoding="utf-8")
        if not make_file_symlink(outside, root / "linked.py"):
            raise unittest_skip("symlinks unavailable")
    elif name == "late_line_secret":
        lines = ["value = 1"] * 20000 + [f'AWS_KEY="{FAKE_KEY}"']
        write_file(root, "late.py", "\n".join(lines) + "\n")
    elif name == "oversized_source":
        write_file(root, "huge.py", "# padding\n" * 170000 + f'AWS_KEY="{FAKE_KEY}"\n')
    elif name == "malformed_manifest":
        write_file(root, "composer.json", '{"require":{"monolog/monolog":"^3.0"')
    elif name == "env_secret":
        write_file(root, ".env", f"AWS_ACCESS_KEY_ID={FAKE_KEY}\n")
    elif name == "long_line_secret":
        write_file(root, "long.py", "x" * 5000 + f'\nAWS_KEY="{FAKE_KEY}"' + "y" * 5000 + "\n")
    elif name == "yaml_alias_bomb":
        lines = ["a0: &a0 {x: 1}"]
        for index in range(1, 19):
            lines.append(f"a{index}: &a{index} [*a{index - 1}, *a{index - 1}]")
        write_file(root, "pubspec.yaml", "\n".join(lines) + "\n")
    elif name == "max_files":
        write_file(root, ".provemark.toml", "[scan]\nmax_files = 3\n")
        write_file(root, "a.py", "print('a')\n")
        write_file(root, "b.py", "print('b')\n")
        write_file(root, "src/leak.py", f'AWS_KEY="{FAKE_KEY}"\n')
    else:
        raise ValueError(name)
    return root


def unittest_skip(message: str) -> RuntimeError:
    return RuntimeError(message)
