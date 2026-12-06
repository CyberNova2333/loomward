# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of Agent Decisions Dashboard and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
"""Serialize in-process and cross-process ledger mutations for one database."""
import os
import threading
from functools import wraps
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

_locks = {}
_registry_lock = threading.Lock()


class _CrossProcessLedgerLock:
    """Re-entrant thread lock layered over a per-database OS advisory file lock."""

    def __init__(self, lock_path):
        self._lock_path = lock_path
        self._thread_lock = threading.RLock()
        self._held = {}

    def __enter__(self):
        self._thread_lock.acquire()
        tid = threading.get_ident()
        existing = self._held.get(tid)
        if existing is not None:
            existing[0] += 1
            return self
        fd = None
        try:
            lock_dir = os.path.dirname(self._lock_path)
            if lock_dir:
                os.makedirs(lock_dir, mode=0o700, exist_ok=True)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self._lock_path, flags, 0o600)
            if os.name == "posix":
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            elif msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            self._held[tid] = [1, fd]
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._thread_lock.release()
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        tid = threading.get_ident()
        try:
            entry = self._held.get(tid)
            if entry is not None:
                entry[0] -= 1
                if entry[0] <= 0:
                    self._held.pop(tid, None)
                    fd = entry[1]
                    try:
                        if fcntl is not None:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        elif msvcrt is not None:
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    finally:
                        os.close(fd)
        finally:
            self._thread_lock.release()


def ledger_lock(database_path):
    raw = str(database_path)
    if raw == ":memory:" or raw.startswith("file::memory:"):
        key = raw
        with _registry_lock:
            return _locks.setdefault(key, threading.RLock())
    resolved = Path(raw).resolve()
    key = os.path.normcase(str(resolved))
    with _registry_lock:
        lock = _locks.get(key)
        if lock is None:
            lock = _CrossProcessLedgerLock(f"{resolved}.lock")
            _locks[key] = lock
        return lock


def serialized(method):
    @wraps(method)
    def wrapped(self, *args, **kwargs):
        with ledger_lock(self.config.database_path):
            return method(self, *args, **kwargs)
    return wrapped
