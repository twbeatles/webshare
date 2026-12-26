"""Focused regression tests for PROJECT_AUDIT fixes (2026-12 session).

Each test pins the exact behavior an ISSUE changed. Conventions follow
tests/conftest.py (``client`` / ``login`` / ``csrf_headers`` fixtures).
"""

from __future__ import annotations

import pytest

from config import STATS


def _boom(*args, **kwargs):
    raise RuntimeError("boom")


def test_unhandled_html_error_does_not_leak_active_connections(
    client, login, monkeypatch
):
    """ISSUE-006: an unhandled error on a non-JSON path must not leak the counter."""
    from webshare_app.routes import main_routes

    login("admin")
    monkeypatch.setattr(main_routes, "list_directory_page", _boom)
    before = STATS["active_connections"]
    with pytest.raises(RuntimeError):
        client.get("/browse/")
    assert STATS["active_connections"] == before


def test_chunk_finalize_reports_committed_file_on_post_commit_failure(
    app, client, login, csrf_headers, monkeypatch
):
    """ISSUE-007: 500 after a successful commit must say the file was committed."""
    import io
    from pathlib import Path

    import webshare_app.routes.upload_routes.chunk_finalize as finalize_mod
    from config import conf

    token = login("admin")
    headers = csrf_headers(token)
    payload = b"D" * 4096
    init = client.post(
        "/upload/chunk/init",
        json={
            "filename": "post_commit.bin",
            "total_size": len(payload),
            "path": "",
            "chunk_size": len(payload),
            "total_chunks": 1,
            "csrf_token": token,
        },
        headers=headers,
    )
    assert init.status_code == 200, init.get_json()
    sid = init.get_json()["session_id"]
    chunk = client.post(
        f"/upload/chunk/{sid}",
        data={"index": "0", "chunk": (io.BytesIO(payload), "chunk.bin")},
        content_type="multipart/form-data",
        headers=headers,
    )
    assert chunk.status_code == 200, chunk.get_json()

    real_finish = finalize_mod._finish_upload_session_success
    calls = {"n": 0}

    def flaky_finish(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return real_finish(*args, **kwargs)

    monkeypatch.setattr(
        finalize_mod, "_finish_upload_session_success", flaky_finish
    )
    failed = client.post(
        f"/upload/chunk/{sid}/complete",
        json={"csrf_token": token},
        headers=headers,
    )
    assert failed.status_code == 500
    body = failed.get_json()
    assert body.get("committed") is True
    committed_path = Path(conf.get("folder")) / body["filename"]
    assert committed_path.is_file()
    assert committed_path.read_bytes() == payload

    # The committed session converges on retry (idempotent success).
    retry = client.post(
        f"/upload/chunk/{sid}/complete",
        json={"csrf_token": token},
        headers=headers,
    )
    assert retry.status_code == 200
    assert retry.get_json()["filename"] == body["filename"]


def _make_symlink_zip_bytes(link_target: str) -> bytes:
    """Zip with a symlink member plus a file reached through that link."""
    import io
    import stat
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        link = zipfile.ZipInfo("evillink")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(link, link_target)
        zf.writestr("evillink/pwned.txt", b"pwned")
    return buf.getvalue()


def _make_benign_zip_bytes() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"aaa")
        zf.writestr("sub/b.txt", b"bbb")
    return buf.getvalue()


def test_unzip_rejects_symlink_members(app, client, login, csrf_headers):
    """ISSUE-002: symlink entries must be refused before extraction."""
    from pathlib import Path

    from config import conf

    token = login("admin")
    headers = csrf_headers(token)
    shared = Path(conf.get("folder"))
    (shared / "evil.zip").write_bytes(_make_symlink_zip_bytes(str(shared)))
    escaped = shared / "pwned.txt"

    resp = client.post("/unzip/evil.zip", headers=headers)
    assert resp.status_code == 400, resp.get_json()
    assert not escaped.exists()
    assert not (shared / "evil").exists()


def _run_frozen_smoke(monkeypatch, binary_path):
    """Run main.run_smoke_check as a frozen bundle with a stubbed Go lookup."""
    import sys
    from pathlib import Path

    import main as main_module
    from webshare_app.server import go_process

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(Path(".").resolve()), raising=False)
    monkeypatch.setattr(go_process, "find_binary", lambda: binary_path)
    return main_module.run_smoke_check()


def test_frozen_smoke_fails_without_go_binary(app, monkeypatch):
    """ISSUE-003: a frozen bundle without the Go core must fail smoke."""
    assert _run_frozen_smoke(monkeypatch, None) == 1


def test_frozen_smoke_passes_with_go_binary(app, monkeypatch):
    """ISSUE-003 guard: the Go check must not break a complete bundle."""
    assert _run_frozen_smoke(monkeypatch, "C:\\fake\\webshare-core.exe") == 0


def test_instance_lock_idempotent_in_process(tmp_path):
    """ISSUE-005: re-acquiring in the same process returns the same handle."""
    from webshare_app.core import instance_lock

    try:
        first = instance_lock.acquire_shared_folder_lock(str(tmp_path))
        second = instance_lock.acquire_shared_folder_lock(str(tmp_path))
        assert first is second
        assert (tmp_path / ".webshare_instance.lock").is_file()
    finally:
        instance_lock.release_all()


def test_instance_lock_second_process_refused(tmp_path):
    """ISSUE-005: another process holding the folder is refused, then admitted."""
    import subprocess
    import sys
    from pathlib import Path

    from webshare_app.core import instance_lock

    repo_root = Path(__file__).resolve().parents[1]
    probe = (
        "import sys\n"
        f"sys.path.insert(0, {str(repo_root)!r})\n"
        "from webshare_app.core.instance_lock import ("
        "InstanceLockError, acquire_shared_folder_lock)\n"
        "try:\n"
        "    acquire_shared_folder_lock(sys.argv[1])\n"
        "except InstanceLockError:\n"
        "    raise SystemExit(3)\n"
    )
    held = instance_lock.acquire_shared_folder_lock(str(tmp_path))
    assert held is not None
    try:
        refused = subprocess.run(
            [sys.executable, "-c", probe, str(tmp_path)],
            capture_output=True,
            timeout=60,
        )
        assert refused.returncode == 3, refused.stderr
    finally:
        instance_lock.release_shared_folder_lock(str(tmp_path))
    admitted = subprocess.run(
        [sys.executable, "-c", probe, str(tmp_path)],
        capture_output=True,
        timeout=60,
    )
    assert admitted.returncode == 0, admitted.stderr


def test_unzip_still_extracts_benign_archives(app, client, login, csrf_headers):
    """ISSUE-002 guard: the symlink hardening must not break normal unzip."""
    from pathlib import Path

    from config import conf

    token = login("admin")
    headers = csrf_headers(token)
    shared = Path(conf.get("folder"))
    (shared / "good.zip").write_bytes(_make_benign_zip_bytes())

    resp = client.post("/unzip/good.zip", headers=headers)
    assert resp.status_code == 200, resp.get_json()
    assert (shared / "good" / "a.txt").read_bytes() == b"aaa"
    assert (shared / "good" / "sub" / "b.txt").read_bytes() == b"bbb"
