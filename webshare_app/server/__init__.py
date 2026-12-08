"""Server public API compatibility surface."""

from werkzeug.serving import make_server

from webshare_app.app.factory import create_app
from webshare_app.app.wsgi import build_composed_wsgi_app

from . import bootstrap as _bootstrap
from .bootstrap import ensure_runtime_initialized, is_runtime_initialized
from .cleanup import start_periodic_cleanup, stop_periodic_cleanup
from .thread import ServerThread

server_thread = None
_server_startup_error = ""
_runtime_initialized = _bootstrap._runtime_initialized
_go_process = None


def _use_go_backend():
    from .go_process import backend_name

    return backend_name() == "go"


def _go_singleton():
    global _go_process
    if _go_process is None:
        from .go_process import GoServerProcess

        _go_process = GoServerProcess()
    return _go_process


def _start_python_thread(use_https, wait_ready, timeout):
    """Start the legacy Python backend thread (fallback path)."""
    global server_thread, _server_startup_error
    from utils.log_manager import logger

    if server_thread and server_thread.is_alive():
        logger.add("서버가 이미 실행 중입니다", "WARN")
        _server_startup_error = "서버가 이미 실행 중입니다."
        return False

    server_thread = ServerThread(use_https)
    server_thread.start()
    if wait_ready:
        ready = server_thread.wait_until_ready(timeout=timeout)
        if not ready:
            _server_startup_error = (
                server_thread.startup_error
                or f"서버 준비 대기 시간이 초과되었습니다. ({timeout}초)"
            )
            if not server_thread.is_alive():
                server_thread = None
            return False
    _server_startup_error = ""
    return True


# GAP-01: the Go core serves TLS when the supervisor hands it a certificate
# pair. Without one, serving plain HTTP while session cookies carry the
# Secure flag would silently break logins — refuse instead of degrading.
GO_HTTPS_BLOCKED = (
    "Go 백엔드 HTTPS에 필요한 인증서를 준비할 수 없습니다. "
    "설정에서 HTTPS를 끄거나 WEBSHARE_SERVER_BACKEND=python 으로 실행하세요."
)


def _go_tls_pair(wants_https: bool) -> tuple[str, str]:
    """Return (cert, key) for the Go child, or ("", "") for plain HTTP."""
    if not wants_https:
        return "", ""
    from .tls_cert import ensure_self_signed_cert

    return ensure_self_signed_cert()


def start_server(use_https=False, wait_ready=False, timeout=5.0):
    """Start the background server (Go subprocess or python thread).

    GUI-facing semantics are identical for both backends. Backend selection
    is ``WEBSHARE_SERVER_BACKEND`` (``go`` default since Milestone J,
    ``python`` legacy fallback); no caller branches on the backend.
    When Go fails to start, the Python backend starts instead (§58 rollback:
    no config/data/frontend conversion needed).
    The Go backend binds ``conf.display_host`` (ISSUE-001) and serves TLS
    with the supervisor-managed certificate when ``use_https`` is set
    (GAP-01); without a certificate the combination is refused loudly.
    """
    global server_thread, _server_startup_error
    from config import conf
    from utils.log_manager import logger
    from webshare_app.security.deployment_guard import default_public_bind_refusal

    refusal = default_public_bind_refusal()
    if refusal:
        logger.add(f"서버 시작 거부: {refusal}", "ERROR")
        _server_startup_error = refusal
        return False

    if _use_go_backend():
        wants_https = bool(use_https or conf.get("use_https", False))
        tls_cert, tls_key = "", ""
        if wants_https:
            try:
                tls_cert, tls_key = _go_tls_pair(True)
            except Exception as exc:
                logger.add(f"Go 백엔드 시작 거부: {exc}", "ERROR")
                _server_startup_error = str(exc) or GO_HTTPS_BLOCKED
                return False
        display_host = str(conf.get("display_host", "0.0.0.0") or "0.0.0.0")
        go = _go_singleton()
        ok = go.start(
            host=display_host,
            port=int(conf.get("port", 5000)),
            timeout=timeout if wait_ready else 15.0,
            tls_cert=tls_cert,
            tls_key=tls_key,
        )
        if ok:
            _server_startup_error = ""
            return True
        logger.add(f"Go 백엔드 시작 실패, Python으로 폴백: {go.startup_error}", "ERROR")
        return _start_python_thread(use_https, wait_ready, timeout)
    return _start_python_thread(use_https, wait_ready, timeout)


def stop_server(timeout=2.0):
    """Stop the background server (either backend)."""
    global server_thread, _server_startup_error
    if _use_go_backend() or _go_process is not None:
        ok = _go_singleton().shutdown(timeout=timeout if timeout else 10.0)
        _server_startup_error = ""
        return ok
    if server_thread and server_thread.is_alive():
        server_thread.shutdown()
        server_thread.join(timeout=timeout)
        server_thread = None
        _server_startup_error = ""
        return True
    return False


def is_server_running():
    """Return whether the background server is alive (either backend)."""
    if _go_process is not None:
        return _go_singleton().is_alive()
    return server_thread is not None and server_thread.is_alive()


def get_server_bind_info():
    """Return the actual bound address of the running server.

    ``{"backend", "host", "port", "proto"}``. For the Go backend the host
    is the real ``--host`` value passed at spawn (ISSUE-001), so the GUI
    shows where the socket actually listens instead of echoing config.
    Empty host means no server is running.
    """
    from config import conf

    try:
        go = _go_singleton()
    except (AttributeError, ImportError, OSError, RuntimeError):
        go = None
    if go is not None and go.is_alive():
        host = go.bound_host or str(conf.get("display_host", "0.0.0.0"))
        port = go.bound_port or int(conf.get("port", 5000))
        proto = "https" if getattr(go, "_tls_active", False) else "http"
        return {"backend": "go", "host": host, "port": port, "proto": proto}
    if server_thread is not None and server_thread.is_alive():
        return {
            "backend": "python",
            "host": server_thread.bound_host
            or str(conf.get("display_host", "0.0.0.0")),
            "port": int(getattr(server_thread, "port", conf.get("port", 5000))),
            "proto": getattr(server_thread, "bound_proto", "http") or "http",
        }
    return {"backend": "", "host": "", "port": 0, "proto": "http"}


def apply_config_changes():
    """Apply saved settings to the running server (ISSUE-007).

    Returns ``{"running", "applied", "restart_required"}``. The Python
    backend reads ``conf`` live, so only the bind address/HTTPS need a
    restart; the Go child is asked to re-read the config file and reports
    what it could not apply. ``applied`` is False when that request failed,
    in which case a restart is the only way to apply the change.
    """
    from config import conf

    if _go_process is not None and _go_singleton().is_alive():
        restart = _go_singleton().reload_config()
        if restart is None:
            return {"running": True, "applied": False, "restart_required": []}
        return {"running": True, "applied": True, "restart_required": restart}
    if server_thread is not None and server_thread.is_alive():
        restart = []
        if str(conf.get("display_host", "0.0.0.0") or "0.0.0.0") != (
            server_thread.bound_host or ""
        ):
            restart.append("display_host")
        if int(conf.get("port", 5000)) != int(getattr(server_thread, "port", 0) or 0):
            restart.append("port")
        wants_https = bool(conf.get("use_https", False))
        if wants_https != (getattr(server_thread, "bound_proto", "http") == "https"):
            restart.append("use_https")
        return {"running": True, "applied": True, "restart_required": restart}
    return {"running": False, "applied": True, "restart_required": []}


def get_server_startup_error():
    """Return the latest server startup error (either backend)."""
    if _go_process is not None and not _server_startup_error:
        return _go_singleton().startup_error
    return _server_startup_error or (
        server_thread.startup_error if server_thread else ""
    )


__all__ = [
    "create_app",
    "build_composed_wsgi_app",
    "ensure_runtime_initialized",
    "is_runtime_initialized",
    "start_periodic_cleanup",
    "stop_periodic_cleanup",
    "ServerThread",
    "start_server",
    "stop_server",
    "is_server_running",
    "get_server_bind_info",
    "get_server_startup_error",
    "apply_config_changes",
    "GO_HTTPS_BLOCKED",
    "make_server",
    "server_thread",
]
