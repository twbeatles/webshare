"""정적 파일 주소에 내용 해시를 붙이는 도우미.

서비스 워커와 브라우저가 ``/static/`` 파일을 오래 캐시하므로, 내용이 바뀌면
주소도 바뀌어야 업데이트 직후 옛 스크립트와 새 화면이 섞이지 않는다.
Flask 화면과 Go 셸 렌더러, 서비스 워커가 같은 함수를 쓴다.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

# 앱 화면이 쓰는 파일. 서비스 워커가 미리 캐시한다.
APP_ASSETS = (
    "css/app.css",
    "js/app-core.js",
    "js/app-modals.js",
    "js/app-list.js",
    "js/app-viewer.js",
    "js/app-upload.js",
    "js/app-admin.js",
    "js/app-bootstrap.js",
)

_cache: dict[str, tuple[int, int, str]] = {}


def static_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path.cwd())) / "static"
    return Path(__file__).resolve().parents[2] / "static"


def asset_version(path: str) -> str:
    """파일 내용의 짧은 해시. 파일이 없으면 빈 문자열."""
    file = static_dir() / path
    try:
        stat = file.stat()
        cached = _cache.get(path)
        if cached and cached[:2] == (stat.st_mtime_ns, stat.st_size):
            return cached[2]
        digest = hashlib.sha256(file.read_bytes()).hexdigest()[:10]
    except OSError:
        return ""
    _cache[path] = (stat.st_mtime_ns, stat.st_size, digest)
    return digest


def asset_url(path: str) -> str:
    version = asset_version(path)
    return f"/static/{path}?v={version}" if version else f"/static/{path}"


def bundle_version() -> str:
    """앱 파일 전체를 대표하는 해시 (서비스 워커 캐시 이름에 쓴다)."""
    joined = "".join(asset_version(path) for path in APP_ASSETS)
    return hashlib.sha256(joined.encode()).hexdigest()[:10]
