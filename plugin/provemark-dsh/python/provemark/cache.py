from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any


def default_cache_dir() -> Path:
    override = os.environ.get("PROVEMARK_CACHE_DIR") or os.environ.get("REPOSENTINEL_CACHE_DIR")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CACHE_HOME")
    root = Path(base).expanduser() if base else Path.home() / ".cache"
    return root / "provemark"


MAX_ENTRIES = 20000
KEEP_ENTRIES = 15000
CACHE_SCHEMA_VERSION = 2
SIGNING_KEY_NAME = ".cache-key"


class Cache:
    def __init__(self, directory: Path | None = None, enabled: bool = True) -> None:
        self.directory = directory or default_cache_dir()
        self.enabled = enabled
        self.path = self.directory / "cache.json"
        self._data: dict[str, dict[str, Any]] = {}
        self._dirty = False
        self._loaded = False
        self._signing_key: bytes | None = None
        self._key_loaded = False

    def _load_signing_key(self) -> bytes | None:
        if self._key_loaded:
            return self._signing_key
        self._key_loaded = True
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            key_path = self.directory / SIGNING_KEY_NAME
            if key_path.is_file():
                key = key_path.read_bytes()
            else:
                key = secrets.token_bytes(32)
                try:
                    descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    key = key_path.read_bytes()
                else:
                    with os.fdopen(descriptor, "wb") as handle:
                        handle.write(key)
            if len(key) < 32:
                self._signing_key = None
                return None
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
            self._signing_key = key
        except OSError:
            self._signing_key = None
        return self._signing_key

    def _mac(self, key: str, entry: dict[str, Any]) -> str:
        signing_key = self._load_signing_key() or b""
        payload = {
            "schema": CACHE_SCHEMA_VERSION,
            "key": key,
            "ts": entry.get("ts"),
            "value": entry.get("value"),
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(signing_key, encoded, hashlib.sha256).hexdigest()

    def _valid_entry(self, key: str, entry: Any) -> bool:
        if not isinstance(entry, dict) or entry.get("schema") != CACHE_SCHEMA_VERSION:
            return False
        if entry.get("key") != key or not isinstance(entry.get("mac"), str):
            return False
        try:
            timestamp = float(entry.get("ts"))
        except (TypeError, ValueError, OverflowError):
            return False
        if not math.isfinite(timestamp) or timestamp < 0 or timestamp > time.time() + 86400:
            return False
        expected = self._mac(key, entry)
        return bool(self._signing_key) and hmac.compare_digest(entry["mac"], expected)

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.enabled or not self.path.is_file():
            return
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                for key, entry in data.items():
                    if isinstance(key, str) and self._valid_entry(key, entry):
                        self._data[key] = entry
        except (OSError, json.JSONDecodeError):
            self._data = {}

    def get(
        self,
        key: str,
        ttl: float,
        *,
        expected_type: type | tuple[type, ...] | None = None,
    ) -> Any | None:
        if not self.enabled:
            return None
        self._load()
        entry = self._data.get(key)
        if not self._valid_entry(key, entry):
            return None
        try:
            timestamp = float(entry.get("ts", 0))
        except (TypeError, ValueError, OverflowError):
            return None
        if ttl >= 0 and time.time() - timestamp > ttl:
            return None
        value = entry.get("value")
        if expected_type is not None and not isinstance(value, expected_type):
            return None
        return value

    def set(self, key: str, value: Any) -> None:
        if not self.enabled:
            return
        self._load()
        entry: dict[str, Any] = {
            "schema": CACHE_SCHEMA_VERSION,
            "key": key,
            "ts": time.time(),
            "value": value,
        }
        if self._load_signing_key() is None:
            return
        entry["mac"] = self._mac(key, entry)
        self._data[key] = entry
        self._dirty = True

    def _prune(self) -> None:
        if len(self._data) <= MAX_ENTRIES:
            return
        ordered = sorted(
            self._data.items(),
            key=lambda item: float(item[1].get("ts", 0) or 0)
            if isinstance(item[1], dict)
            else 0.0,
        )
        for key, _ in ordered[: len(self._data) - KEEP_ENTRIES]:
            self._data.pop(key, None)
        self._dirty = True

    def save(self) -> None:
        if not self.enabled or not self._dirty:
            return
        self._prune()
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=self.directory, delete=False, suffix=".tmp"
            ) as handle:
                json.dump(self._data, handle, ensure_ascii=False)
                temp_path = Path(handle.name)
            temp_path.replace(self.path)
            os.chmod(self.path, 0o600)
        except (OSError, TypeError, ValueError):
            return
        self._dirty = False
