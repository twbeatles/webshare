#!/usr/bin/env python3
"""
WebShare Docker Entrypoint
"""

import atexit
import os
import threading

from webshare_app.core.config import conf
from webshare_app.core.log_manager import logger
from webshare_app.server import (
    ensure_runtime_initialized,
    get_server_bind_info,
    get_server_startup_error,
    start_periodic_cleanup,
    start_server,
    stop_periodic_cleanup,
    stop_server,
)
from webshare_app.utils.helpers import cleanup_upload_temp_dirs


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def main():
    folder = os.getenv("WEBSHARE_FOLDER", "/data")
    host = os.getenv("WEBSHARE_HOST", "0.0.0.0")
    port = _env_int("WEBSHARE_PORT", 5000)
    admin_password = os.getenv("WEBSHARE_ADMIN_PASSWORD", "")
    guest_password = os.getenv("WEBSHARE_GUEST_PASSWORD", "")
    secret_key = os.getenv("WEBSHARE_SECRET_KEY", "")

    conf.set("folder", folder)
    conf.set("display_host", host)
    conf.set("port", port)
    if admin_password:
        conf.set("admin_pw", admin_password)
    if guest_password:
        conf.set("guest_pw", guest_password)
    from webshare_app.security.deployment_guard import default_public_bind_refusal

    refusal = default_public_bind_refusal(host)
    if refusal:
        logger.add(f"Docker 시작 거부: {refusal}", "ERROR")
        raise SystemExit(f"[ERROR] {refusal}")
    if secret_key:
        conf.set("secret_key", secret_key)
    elif host == "0.0.0.0":
        from webshare_app.security.auth import verify_password

        if verify_password(str(conf.get("admin_pw")), "1234") or verify_password(
            str(conf.get("guest_pw")), "0000"
        ):
            logger.add(
                "Docker is bound to 0.0.0.0 with a default password. Set WEBSHARE_ADMIN_PASSWORD/WEBSHARE_GUEST_PASSWORD.",
                "WARN",
            )

    # 단일 인스턴스 가드 (PROJECT_AUDIT ISSUE-005).
    from webshare_app.core.instance_lock import (
        InstanceLockError,
        acquire_shared_folder_lock,
    )

    try:
        acquire_shared_folder_lock(folder)
    except InstanceLockError as exc:
        logger.add(f"Docker 시작 거부: {exc}", "ERROR")
        raise SystemExit(f"[ERROR] {exc}") from exc

    cleanup_upload_temp_dirs(folder)
    ensure_runtime_initialized()

    # Build search index in background.
    try:
        from webshare_app.features.search_indexer import indexer

        indexer.start_watcher(conf.get("folder"))
        threading.Thread(
            target=indexer.build_index,
            args=(conf.get("folder"),),
            daemon=True,
        ).start()
    except Exception as exc:
        logger.add(f"Docker indexer start failed: {exc}", "WARN")

    start_periodic_cleanup()
    atexit.register(stop_periodic_cleanup)
    try:
        from webshare_app.features.search_indexer import indexer

        atexit.register(indexer.stop_watcher)
    except Exception:
        pass

    # Go-first supervisor path, same rule as native runs (ISSUE-001): the Go
    # core serves when its binary resolves (/app/webshare-core in the image),
    # otherwise the Python backend thread takes over automatically.
    # WEBSHARE_SERVER_BACKEND=python forces the Python backend (needed for
    # Python-only features such as cloud sync or HLS transcoding).
    if not start_server(wait_ready=True, timeout=30.0):
        logger.add(
            f"Docker server start failed: {get_server_startup_error()}", "ERROR"
        )
        raise SystemExit(1)

    info = get_server_bind_info()
    logger.add(
        f"Docker server start: {info.get('proto', 'http')}://"
        f"{info.get('host', host)}:{info.get('port', port)} "
        f"(backend={info.get('backend', '?')})"
    )

    # Park the entrypoint: the server lives in a supervised child/thread.
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        stop_server()


if __name__ == "__main__":
    main()
