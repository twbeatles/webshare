"""Single-instance guard: exclusive lock on the shared folder.

Two processes sharing one folder would each load the JSON state files
(trash metadata, share links, permissions, audit log) and overwrite each
other last-writer-wins ??the in-process locks cannot help across
processes (PROJECT_AUDIT ISSUE-005). The startup entry points hold this
lock for the whole process lifetime; a second process refuses to start.

Limitations: the lock is taken for the folder configured at startup. A
later in-app folder change does not migrate the lock.
"""

from __future__ import annotations

import atexit
import os
import sys
import threading
from typing import IO

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

LOCK_FILENAME = ".webshare_instance.lock"

_registry_guard = threading.Lock()
_held: dict[str, IO[bytes]] = {}
_atexit_registered = False


class InstanceLockError(RuntimeError):
    """Another process already holds the shared-folder lock."""


def _lock_key(folder: str) -> str:
    return os.path.normcase(os.path.abspath(folder or "."))


def _lock_path(folder: str) -> str:
    return os.path.join(os.path.abspath(folder or "."), LOCK_FILENAME)


def _register_atexit_once() -> None:
    global _atexit_registered
    if not _atexit_registered:
        _atexit_registered = True
        atexit.register(release_all)


def acquire_shared_folder_lock(folder: str):
    """Hold an exclusive, non-blocking OS lock for ``folder``.

    Idempotent within this process; raises :class:`InstanceLockError` when
    another process holds it. The lock file lives in the shared folder but
    is hidden from the web UI by the ``.webshare*`` protected-path rule.
    """
    key = _lock_key(folder)
    with _registry_guard:
        existing = _held.get(key)
        if existing is not None:
            return existing

        path = _lock_path(folder)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        # Low-level fd is required for OS locking; pathlib cannot do this.
        handle = open(path, "a+b")
        try:
            if sys.platform == "win32":
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise InstanceLockError(
                f"怨듭쑀 ?대뜑媛 ?대? ?ㅻⅨ WebShare ?꾨줈?몄뒪?먯꽌 ?ъ슜 以묒엯?덈떎: {folder}"
            ) from exc
        try:
            handle.seek(0)
            handle.truncate(0)
            handle.write(str(os.getpid()).encode("ascii"))
            handle.flush()
        except OSError:
            pass
        _held[key] = handle
        _register_atexit_once()
        return handle


def release_shared_folder_lock(folder: str) -> bool:
    """Release this process's lock for ``folder``. Returns False if none held."""
    key = _lock_key(folder)
    with _registry_guard:
        handle = _held.pop(key, None)
    if handle is None:
        return False
    try:
        if sys.platform == "win32":
            try:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
        else:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
    finally:
        handle.close()
    return True


def release_all() -> None:
    """Release every lock held by this process (atexit + tests)."""
    with _registry_guard:
        handles = list(_held.values())
        _held.clear()
    for handle in handles:
        try:
            if sys.platform == "win32":
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            try:
                handle.close()
            except OSError:
                pass
