"""Go backend subprocess launcher (migration plan Phase 2).

Responsibilities:
- locate the ``webshare-core`` binary (dev tree / PyInstaller bundle / PATH)
- spawn ``webshare-core serve`` with a per-run random control token
- poll health/readiness, capture logs, graceful shutdown, crash detection

The control token is passed via ``WEBSHARE_CONTROL_TOKEN`` env only:
never written to config, never logged, never returned by any API.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Optional

CONTROL_TOKEN_ENV = "WEBSHARE_CONTROL_TOKEN"
BACKEND_ENV = "WEBSHARE_SERVER_BACKEND"
BINARY_ENV = "WEBSHARE_CORE_BIN"


def _urlopen_probe(target, timeout: float):
    """Loopback-only probe opener tolerating the supervisor TLS pair.

    The Go child serves the self-signed certificate minted by
    ``webshare_app/server/tls_cert.py``; verification is skipped only for
    loopback destinations, never for LAN/public hosts.
    """
    import ssl

    url = target.full_url if hasattr(target, "full_url") else str(target)
    context = None
    if url.startswith("https://127.0.0.1:") or url.startswith("https://localhost:"):
        context = ssl._create_unverified_context()
    return urllib.request.urlopen(target, timeout=timeout, context=context)


# ISSUE-003: hint appended to startup_error when the Go child dies while
# the port stays occupied — the signature of a stale orphan from a crashed
# GUI run still holding the socket.
ORPHAN_PORT_HINT = (
    "포트 {port}이(가) 이미 사용 중입니다. 비정상 종료된 WebShare Go 프로세스(고아)가 "
    "포트를 점유하고 있을 수 있습니다. 작업 관리자에서 'webshare-core' 프로세스를 "
    "종료한 뒤 다시 시작하세요."
)

_BINARY_NAMES = ("webshare-core.exe", "webshare-core")


def backend_name() -> str:
    """Active backend: ``go`` (default since Milestone J) or ``python``."""
    return os.environ.get(BACKEND_ENV, "go").strip().lower() or "go"


def generate_control_token() -> str:
    """Fresh 256-bit random control token for one Go process run."""
    return secrets.token_hex(32)


def find_binary() -> Optional[str]:
    """Locate the Go core binary; ``None`` when not installed yet."""
    override = os.environ.get(BINARY_ENV)
    if override:
        p = Path(override)
        if p.is_file():
            return str(p)
        return None

    candidates: list[Path] = []
    # PyInstaller bundle layout (webshare-core.exe shipped next to the app).
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        for name in _BINARY_NAMES:
            candidates.append(Path(meipass) / name)
    # Portable / installed layout: next to the running executable or repo root.
    here = (
        Path(sys.executable if getattr(sys, "frozen", False) else __file__)
        .resolve()
        .parent
    )
    for base in (here, here.parent, Path.cwd(), Path.cwd() / "go-core"):
        for name in _BINARY_NAMES:
            candidates.append(base / name)
    for c in candidates:
        if c.is_file():
            return str(c)
    for name in _BINARY_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return None


def port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """True when something answers TCP on (host, port) right now."""
    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(1.0)
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def orphan_hint_for(port: int) -> str:
    """Stale-orphan diagnostic for a failed start on ``port`` (ISSUE-003).

    Returns the user-facing hint when the port is still occupied, else "".
    Callers must only consult this after the child they just spawned is
    dead — an occupied port then means someone else (a leftover orphan)
    holds the socket.
    """
    if port_in_use(port):
        return ORPHAN_PORT_HINT.format(port=port)
    return ""


def prepare_web_ui_args() -> list[str]:
    """Render the full web UI for the Go child and return its CLI args.

    The Jinja templates are rendered into ``<config dir>/go_ui`` on every
    start, so the Go backend always serves the current UI (ISSUE-003). On
    failure the child falls back to its minimal pages.
    """
    try:
        from webshare_app.core.app_paths import get_app_config_dir

        from .go_ui import asset_root, render_go_ui

        ui_dir = os.path.join(get_app_config_dir(), "go_ui")
        render_go_ui(ui_dir)
        static_dir = str(asset_root() / "static")
        return ["--ui-dir", ui_dir, "--static-dir", static_dir]
    except Exception as exc:
        try:
            from utils.log_manager import logger

            logger.add(f"Go 웹 UI 렌더링 실패 (기본 페이지로 대체): {exc}", "WARN")
        except Exception:
            pass
        return []


class GoServerProcess:
    """Manages one ``webshare-core serve`` child process."""

    def __init__(self) -> None:
        self.proc: Optional[subprocess.Popen] = None
        self.startup_error = ""
        self.control_token = ""
        self.base_url = ""
        self._tls_active = False
        # Actual bind address passed to the child (ISSUE-001). base_url
        # above always stays loopback: readiness/control probes must work
        # even when the child binds 0.0.0.0 or a LAN IP.
        self.bound_host = ""
        self.bound_port = 0
        self._log_lock = threading.Lock()
        self._log_tail: list[str] = []

    # -- lifecycle -----------------------------------------------------

    def start(
        self,
        host: str = "127.0.0.1",
        port: int = 5000,
        config_path: Optional[str] = None,
        timeout: float = 15.0,
        tls_cert: str = "",
        tls_key: str = "",
    ) -> bool:
        if self.is_alive():
            self.startup_error = "Go 서버가 이미 실행 중입니다."
            return False
        binary = find_binary()
        if not binary:
            self.startup_error = (
                "webshare-core 바이너리를 찾을 수 없습니다. "
                f"{BINARY_ENV} 경로를 지정하거나 go-core를 빌드하세요."
            )
            return False
        self.control_token = generate_control_token()
        env = dict(os.environ)
        env[CONTROL_TOKEN_ENV] = self.control_token
        cmd = [
            binary,
            "serve",
            "--host",
            host,
            "--port",
            str(port),
            "--parent-pid",
            str(os.getpid()),
        ]
        if config_path:
            cmd += ["--config", config_path]
        if tls_cert and tls_key:
            cmd += ["--tls-cert", tls_cert, "--tls-key", tls_key]
            self._tls_active = True
        else:
            self._tls_active = False
        cmd += prepare_web_ui_args()
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
            )
        except OSError as exc:
            self.startup_error = f"Go 서버 시작 실패: {exc}"
            self.proc = None
            return False
        threading.Thread(target=self._drain_output, daemon=True).start()
        # Loopback probe URL on purpose: the child may bind 0.0.0.0/LAN
        # (ISSUE-001) and the loopback route still answers. Control plane
        # (/readyz, /_control/shutdown) additionally requires loopback.
        scheme = "https" if self._tls_active else "http"
        self.base_url = f"{scheme}://127.0.0.1:{port}"
        if not self._wait_ready(timeout=timeout):
            self.startup_error = self.startup_error or (
                f"Go 서버 준비 대기 시간이 초과되었습니다. ({timeout}초)"
            )
            # ISSUE-003: the child is dead but the port still answers —
            # a stale orphan from a crashed run is holding the socket.
            # (Skipped when our own child is still alive-but-unready: the
            # port is then legitimately ours.)
            child_dead = self.proc is not None and self.proc.poll() is not None
            self._terminate()
            if child_dead:
                hint = orphan_hint_for(port)
                if hint and hint not in self.startup_error:
                    self.startup_error = f"{self.startup_error} {hint}"
            return False
        self.bound_host = host
        self.bound_port = port
        self.startup_error = ""
        return True

    def bind_address(self) -> tuple[str, int]:
        """Actual (host, port) the child was asked to bind (ISSUE-001)."""
        return (self.bound_host, self.bound_port)

    def reload_config(self, timeout: float = 5.0) -> Optional[list[str]]:
        """Ask the running child to re-read the config file (ISSUE-007).

        Returns the settings that still need a restart (folder, host, port,
        HTTPS), or ``None`` when the child is not running or the reload
        failed.
        """
        if not self.is_alive() or not self.control_token:
            return None
        try:
            req = urllib.request.Request(
                self.base_url + "/_control/reload",
                data=b"",
                method="POST",
                headers={"X-Control-Token": self.control_token},
            )
            with _urlopen_probe(req, timeout) as resp:
                if resp.status != 200:
                    return None
                payload = json.loads(resp.read().decode("utf-8") or "{}")
        except Exception:
            return None
        restart = payload.get("restart_required") if isinstance(payload, dict) else None
        return [str(item) for item in restart] if isinstance(restart, list) else []

    def shutdown(self, timeout: float = 10.0) -> bool:
        proc = self.proc
        if proc is None or proc.poll() is not None:
            self.proc = None
            return False
        # Graceful path: loopback-only control endpoint with the run token.
        try:
            req = urllib.request.Request(
                self.base_url + "/_control/shutdown",
                data=b"",
                method="POST",
                headers={"X-Control-Token": self.control_token},
            )
            with _urlopen_probe(req, 5) as resp:
                if resp.status != 200:
                    raise OSError(f"shutdown status {resp.status}")
            proc.wait(timeout=timeout)
        except Exception:
            self._terminate()
        finally:
            self.proc = None
            self.control_token = ""
            self.bound_host = ""
            self.bound_port = 0
        return True

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def crashed(self) -> bool:
        """True when the child exited on its own (startup error holds the code)."""
        proc = self.proc
        if proc is None:
            return False
        code = proc.poll()
        if code is None:
            return False
        if not self.startup_error:
            self.startup_error = f"Go 서버가 비정상 종료되었습니다. (exit={code})"
        return True

    # -- diagnostics ---------------------------------------------------

    def recent_logs(self, limit: int = 50) -> list[str]:
        with self._log_lock:
            return list(self._log_tail[-limit:])

    # -- internals -----------------------------------------------------

    def _drain_output(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                with self._log_lock:
                    self._log_tail.append(line.rstrip("\n"))
                    del self._log_tail[:-200]
        except Exception:
            pass

    def _wait_ready(self, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.1, timeout)
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                code = self.proc.poll()
                self.startup_error = f"Go 서버가 시작 중 종료되었습니다. (exit={code})"
                return False
            try:
                with _urlopen_probe(self.base_url + "/readyz", timeout=2) as resp:
                    if resp.status == 200:
                        return True
            except Exception:
                pass
            time.sleep(0.2)
        return False

    def _terminate(self) -> None:
        proc, self.proc = self.proc, None
        self.bound_host = ""
        self.bound_port = 0
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        finally:
            self.control_token = ""
