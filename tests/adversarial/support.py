from __future__ import annotations

import os
from pathlib import Path


def write_file(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def make_file_symlink(target: Path, link: Path) -> bool:
    try:
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link)
        return True
    except (OSError, NotImplementedError):
        return False
