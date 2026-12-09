from __future__ import annotations

import hashlib
import fcntl
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


_MEMORY_CACHE: dict[tuple[str, str, str], str] = {}
_INITIALIZED_CACHES: set[tuple[Path | None, str]] = set()
_INITIALIZATION_GUARD = threading.Lock()
_SINGLE_FLIGHT_LOCKS_GUARD = threading.Lock()
_SINGLE_FLIGHT_LOCKS: dict[tuple[str, str, str], threading.Lock] = {}


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))


def digest(namespace: str, key: Any) -> str:
    payload = canonical_json({"namespace": namespace, "key": key})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@contextmanager
def single_flight(namespace: str, key: Any) -> Iterator[None]:
    identity = (namespace, key) if isinstance(key, str) else (namespace, canonical_json(key))
    cache_key = digest(*identity)
    with _SINGLE_FLIGHT_LOCKS_GUARD:
        lock = _SINGLE_FLIGHT_LOCKS.setdefault((identity[0], cache_key, identity[1]), threading.Lock())
    with lock:
        yield


class JsonCache:
    def __init__(self, path: Path | None, *, namespace: str) -> None:
        self.path = path
        self.namespace = namespace
        if path is not None:
            identity = (path, namespace)
            with _INITIALIZATION_GUARD:
                if identity not in _INITIALIZED_CACHES:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    connection = self._connect()
                    try:
                        connection.execute("PRAGMA journal_mode = WAL")
                        connection.execute(
                            """
                            CREATE TABLE IF NOT EXISTS json_cache (
                                namespace TEXT NOT NULL,
                                cache_key TEXT NOT NULL,
                                value TEXT NOT NULL,
                                created_at TEXT NOT NULL,
                                PRIMARY KEY (namespace, cache_key)
                            )
                            """
                        )
                        connection.commit()
                    finally:
                        connection.close()
                    _INITIALIZED_CACHES.add(identity)

    def get(self, key: Any) -> Any | None:
        cache_key = digest(self.namespace, key)
        if self.path is None:
            encoded = _MEMORY_CACHE.get((self.namespace, cache_key, canonical_json(key)))
            return json.loads(encoded) if encoded is not None else None
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT value FROM json_cache WHERE namespace = ? AND cache_key = ?",
                    (self.namespace, cache_key),
                ).fetchone()
            return json.loads(row[0]) if row is not None else None
        except (OSError, sqlite3.Error, json.JSONDecodeError):
            return None

    def set(self, key: Any, value: Any) -> None:
        cache_key = digest(self.namespace, key)
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
        if self.path is None:
            _MEMORY_CACHE[(self.namespace, cache_key, canonical_json(key))] = encoded
            return
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT OR REPLACE INTO json_cache (namespace, cache_key, value, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (self.namespace, cache_key, encoded, datetime.now(timezone.utc).isoformat()),
                )
        except (OSError, sqlite3.Error):
            return

    @contextmanager
    def locked(self, key: Any) -> Iterator[None]:
        if self.path is None:
            with single_flight(self.namespace, key):
                yield
            return
        cache_key = digest(self.namespace, key)
        lock_path = self.path.parent / ".locks" / cache_key[:2] / f"{cache_key}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.execute("PRAGMA busy_timeout = 30000")
        return connection
