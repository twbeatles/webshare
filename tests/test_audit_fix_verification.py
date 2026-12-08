"""Regression tests for the PROJECT_AUDIT fix batch.

Covers ISSUE-001 (restore race), ISSUE-002 (case-insensitive permission
bypass), ISSUE-003 (media quota settlement), GAP-02 (chunk hashes),
GAP-03 (share type-swap denial), GAP-04 (default+public refusal) and
ISSUE-004 (HLS error codes). Hermetic: never touches user files.
"""

import hashlib
import io
import os
import threading
from datetime import datetime
from pathlib import Path

import pytest

from config import (
    DOWNLOAD_TRACKER,
    conf,
    download_tracker_lock,
)


def _fs_is_case_insensitive(tmp_path: Path) -> bool:
    probe = tmp_path / "CsProbeFile"
    probe.write_text("x", encoding="utf-8")
    try:
        return (tmp_path / "csprobefile").exists()
    finally:
        probe.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# ISSUE-001: concurrent restores of the same original name must diverge.
# ---------------------------------------------------------------------------


def test_concurrent_restore_same_name_diverges(app):
    import time

    from webshare_app.features.trash import (
        _load_trash_metadata,
        move_to_trash,
        restore_from_trash,
    )

    root = Path(conf.get("folder"))
    target = root / "victim.txt"
    target.write_text("VERSION-ONE", encoding="utf-8")
    ok1, trash1 = move_to_trash(str(target))
    assert ok1, trash1
    # Small sleep: modern trash names embed timestamp+uuid; distinct anyway.
    time.sleep(0.02)
    target.write_text("VERSION-TWO", encoding="utf-8")
    ok2, trash2 = move_to_trash(str(target))
    assert ok2, trash2
    assert trash1 != trash2
    assert len(_load_trash_metadata()["entries"]) == 2

    barrier = threading.Barrier(2)
    results = {}

    def worker(slot, name):
        barrier.wait()
        results[slot] = restore_from_trash(name)

    threads = [
        threading.Thread(target=worker, args=(0, trash1)),
        threading.Thread(target=worker, args=(1, trash2)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert all(ok for ok, _ in results.values()), results
    paths = sorted(path for _, path in results.values())
    # Both versions survive on distinct paths (no silent overwrite).
    assert paths[0] != paths[1]
    contents = sorted(Path(path).read_text(encoding="utf-8") for path in paths)
    assert contents == ["VERSION-ONE", "VERSION-TWO"]
    assert _load_trash_metadata()["entries"] == {}


# ---------------------------------------------------------------------------
# ISSUE-002: permission rules apply regardless of path case on CI filesystems.
# ---------------------------------------------------------------------------


def test_permission_case_variants_denied_on_ci_fs(app, tmp_path):
    if not _fs_is_case_insensitive(tmp_path):
        pytest.skip("filesystem is case-sensitive; canonical keys are identity")

    from webshare_app.security.permissions import (
        check_permission,
        set_folder_permission,
    )

    set_folder_permission("Secret", "read", ["admin"])

    assert check_permission("Secret", "guest", "read") is False
    assert check_permission("SECRET", "guest", "read") is False
    assert check_permission("sEcReT/deep/file.txt", "guest", "read") is False
    assert check_permission("SECRET", "admin", "read") is True


# ---------------------------------------------------------------------------
# ISSUE-003: range streams settle to delivered bytes (no early 429).
# ---------------------------------------------------------------------------


def test_media_range_requests_do_not_burn_full_file_quota(app, client, login, tmp_path):
    del tmp_path
    login("admin")
    root = Path(conf.get("folder"))
    payload = os.urandom(3 * 1024 * 1024)
    (root / "movie.bin").write_bytes(payload)
    conf.set("daily_bandwidth_limit_mb", 5)
    try:
        statuses = []
        for _ in range(6):
            resp = client.get("/stream/movie.bin", headers={"Range": "bytes=0-99"})
            statuses.append(resp.status_code)
            assert resp.data == payload[:100]
        # Unfixed code reserves the full 3MB per request: the 2nd request
        # already exceeds the 5MB budget (3+3>5) and returns 429.
        assert statuses == [206] * 6, statuses

        today = datetime.now().strftime("%Y-%m-%d")
        with download_tracker_lock:
            total = sum(
                int(entry.get("bytes", 0) or 0)
                for entry in DOWNLOAD_TRACKER.values()
                if entry.get("date") == today
            )
        assert total <= 6 * 100 + 1024, total
    finally:
        conf.set("daily_bandwidth_limit_mb", 0)


# ---------------------------------------------------------------------------
# ISSUE-004: HLS segment errors are distinguished (not blanket 404).
# ---------------------------------------------------------------------------


def test_hls_segment_error_codes(app, client, login, monkeypatch):
    from webshare_app.features import transcoder

    login("admin")
    root = Path(conf.get("folder"))
    (root / "clip.mp4").write_bytes(b"fake-video")

    def _busy(_path):
        raise transcoder.TranscodeBusyError("busy")

    monkeypatch.setattr(transcoder, "get_transcoder", _busy)
    resp = client.get("/stream/hls/clip.mp4/segment_000.ts")
    assert resp.status_code == 503

    def _broken(_path):
        raise RuntimeError("ffmpeg gone")

    monkeypatch.setattr(transcoder, "get_transcoder", _broken)
    resp = client.get("/stream/hls/clip.mp4/segment_000.ts")
    assert resp.status_code == 500


# ---------------------------------------------------------------------------
# GAP-02: optional per-chunk SHA-256 verification.
# ---------------------------------------------------------------------------


def _upload_session(client, token, payload: bytes, chunk_hashes=None):
    headers = {"X-CSRF-Token": token}
    body = {"filename": "hashed.bin", "total_size": len(payload), "path": ""}
    if chunk_hashes is not None:
        body["chunk_hashes"] = chunk_hashes
    body["csrf_token"] = token
    init = client.post("/upload/chunk/init", json=body, headers=headers)
    assert init.status_code == 200, init.get_json()
    return init.get_json()["session_id"]


def _upload_chunk(client, token, session_id, index: int, data: bytes):
    headers = {"X-CSRF-Token": token}
    return client.post(
        f"/upload/chunk/{session_id}",
        data={"index": str(index), "chunk": (io.BytesIO(data), "c.bin")},
        headers=headers,
        content_type="multipart/form-data",
    )


def test_chunk_hash_mismatch_rejects_chunk_but_keeps_session(
    app, client, login, csrf_headers
):
    token = login("admin")
    headers = csrf_headers(token)
    payload = b"A" * 64
    good = hashlib.sha256(payload).hexdigest()
    session_id = _upload_session(client, token, payload, [good])

    bad = bytearray(payload)
    bad[0] = ord("B")
    resp = _upload_chunk(client, token, session_id, 0, bytes(bad))
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "chunk hash mismatch"

    # The session survives: retry with the correct bytes and complete.
    resp = _upload_chunk(client, token, session_id, 0, payload)
    assert resp.status_code == 200, resp.get_json()
    done = client.post(
        f"/upload/chunk/{session_id}/complete",
        json={"csrf_token": token},
        headers=headers,
    )
    assert done.status_code == 200, done.get_json()
    root = Path(conf.get("folder"))
    assert (root / "hashed.bin").read_bytes() == payload


def test_chunk_hash_tamper_detected_at_finalize(app, client, login, csrf_headers):
    from config import upload_session_lock
    from webshare_app.services.upload_service import UPLOAD_SESSIONS

    token = login("admin")
    payload = b"C" * 64
    good = hashlib.sha256(payload).hexdigest()
    session_id = _upload_session(client, token, payload, [good])
    resp = _upload_chunk(client, token, session_id, 0, payload)
    assert resp.status_code == 200, resp.get_json()

    # Tamper with the stored chunk after receipt (disk bit-rot simulation).
    with upload_session_lock:
        entry = UPLOAD_SESSIONS[session_id]["chunks"][0]
        chunk_path = entry["path"]
    with open(chunk_path, "r+b") as handle:
        handle.seek(0)
        handle.write(b"X")

    done = client.post(
        f"/upload/chunk/{session_id}/complete",
        json={"csrf_token": token},
        headers=csrf_headers(token),
    )
    assert done.status_code == 400
    assert done.get_json()["error"] == "chunk hash mismatch"


def test_chunk_init_rejects_malformed_hashes(app, client, login, csrf_headers):
    token = login("admin")
    headers = csrf_headers(token)
    body = {
        "filename": "x.bin",
        "total_size": 10,
        "path": "",
        "chunk_hashes": ["not-a-hash"],
        "csrf_token": token,
    }
    resp = client.post("/upload/chunk/init", json=body, headers=headers)
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# GAP-03: share links refuse when the target type changed after creation.
# ---------------------------------------------------------------------------


def test_share_link_type_swap_is_refused(app, client, login, csrf_headers):
    token = login("admin")
    headers = csrf_headers(token)
    root = Path(conf.get("folder"))
    (root / "swap.txt").write_text("data", encoding="utf-8")

    created = client.post(
        "/share/create",
        json={"path": "swap.txt", "hours": 1, "csrf_token": token},
        headers=headers,
    )
    assert created.status_code == 200, created.get_json()
    share_token = created.get_json()["token"]

    # Swap the file for a directory of the same name.
    (root / "swap.txt").unlink()
    (root / "swap.txt").mkdir()

    resp = client.get(f"/share/{share_token}")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# GAP-04: default credentials on a public bind refuse to start.
# ---------------------------------------------------------------------------


def test_default_public_bind_refusal(monkeypatch):
    from webshare_app.security import deployment_guard

    monkeypatch.delenv(deployment_guard.ALLOW_DEFAULT_PUBLIC_ENV, raising=False)
    monkeypatch.setitem(deployment_guard.conf.config, "admin_pw", "1234")
    monkeypatch.setitem(deployment_guard.conf.config, "guest_pw", "0000")

    assert deployment_guard.default_public_bind_refusal("0.0.0.0") != ""
    assert deployment_guard.default_public_bind_refusal("127.0.0.1") == ""

    monkeypatch.setitem(deployment_guard.conf.config, "admin_pw", "changed!")
    # 게스트 기본값이 남아 있으면 여전히 거부된다.
    assert deployment_guard.default_public_bind_refusal("0.0.0.0") != ""
    monkeypatch.setitem(deployment_guard.conf.config, "guest_pw", "changed!")
    assert deployment_guard.default_public_bind_refusal("0.0.0.0") == ""

    monkeypatch.setitem(deployment_guard.conf.config, "admin_pw", "1234")
    monkeypatch.setenv(deployment_guard.ALLOW_DEFAULT_PUBLIC_ENV, "1")
    assert deployment_guard.default_public_bind_refusal("0.0.0.0") == ""
