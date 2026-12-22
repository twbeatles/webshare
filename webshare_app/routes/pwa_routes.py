"""
WebShare Pro - PWA routes.
"""

from flask import Blueprint, jsonify, make_response

pwa_bp = Blueprint("pwa", __name__, url_prefix="/")


MANIFEST = {
    "name": "WebShare Pro",
    "short_name": "WebShare",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#f8fafc",
    "theme_color": "#4f46e5",
    "icons": [
        {
            "src": "/static/logo.png",
            "sizes": "1024x1024",
            "type": "image/png",
        }
    ],
    "scope": "/",
    "orientation": "any",
}


@pwa_bp.route("/manifest.json")
def manifest():
    return jsonify(MANIFEST)


@pwa_bp.route("/sw.js")
def service_worker():
    response = make_response(service_worker_script())
    response.headers["Content-Type"] = "application/javascript"
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


def service_worker_script() -> str:
    """Service worker source (shared with the Go UI shell renderer)."""
    from config import APP_VERSION
    from webshare_app.core.static_assets import APP_ASSETS, asset_url, bundle_version

    cache_version = f"webshare-v{APP_VERSION}-{bundle_version()}"
    app_assets = ",\n            ".join(f"'{asset_url(path)}'" for path in APP_ASSETS)
    return f"""
const CACHE_NAME = '{cache_version}';
const OFFLINE_URL = '/offline.html';

self.addEventListener('install', (event) => {{
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => cache.addAll([
            OFFLINE_URL,
            '/static/logo.png',
            {app_assets},
            '/static/vendor/fontawesome/css/all.min.css',
            '/static/vendor/fontawesome/webfonts/fa-solid-900.woff2',
            '/static/vendor/fontawesome/webfonts/fa-regular-400.woff2',
            '/static/vendor/fontawesome/webfonts/fa-brands-400.woff2',
            '/static/vendor/marked/marked.min.js',
            '/static/vendor/dompurify/purify.min.js',
            '/static/vendor/hls/hls.min.js',
            '/static/vendor/highlight/highlight.min.js',
            '/static/vendor/highlight/github-dark.min.css'
        ]))
    );
    self.skipWaiting();
}});

self.addEventListener('activate', (event) => {{
    event.waitUntil(
        caches.keys().then((cacheNames) => Promise.all(
            cacheNames.map((cacheName) => cacheName !== CACHE_NAME ? caches.delete(cacheName) : undefined)
        ))
    );
    self.clients.claim();
}});

self.addEventListener('fetch', (event) => {{
    const url = new URL(event.request.url);

    if (url.pathname.startsWith('/api/')) {{
        event.respondWith(fetch(event.request));
    }} else if (event.request.mode === 'navigate') {{
        event.respondWith(fetch(event.request).catch(() => caches.match(OFFLINE_URL)));
    }} else if (url.pathname.startsWith('/static/') || url.hostname.includes('cdnjs') || url.hostname.includes('jsdelivr')) {{
        event.respondWith(
            caches.match(event.request).then((response) => (
                response || fetch(event.request).then((networkResponse) => {{
                    // 오류 응답을 캐시하면 다음 업데이트까지 깨진 화면이 남는다
                    if (!networkResponse.ok) return networkResponse;
                    const copy = networkResponse.clone();
                    event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy)));
                    return networkResponse;
                }})
            ))
        );
    }} else {{
        event.respondWith(fetch(event.request).catch(() => caches.match(event.request)));
    }}
}});
"""


OFFLINE_HTML = """<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>오프라인 - WebShare Pro</title>
  <style>
    body { margin: 0; font-family: system-ui, sans-serif; line-height: 1.6; background: #f8fafc; color: #0f172a; display: grid; min-height: 100dvh; place-items: center; }
    main { max-width: 28rem; padding: 2rem; text-align: center; }
    h1 { font-size: 1.25rem; }
    button { min-height: 44px; padding: 0 1.25rem; border: 0; border-radius: 8px; background: #4f46e5; color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
    @media (prefers-color-scheme: dark) { body { background: #0f172a; color: #f1f5f9; } }
  </style>
</head>
<body><main><h1>서버에 연결할 수 없습니다</h1><p>이 기기의 네트워크와 WebShare 서버가 켜져 있는지 확인하세요.</p><button type="button" onclick="location.reload()">다시 시도</button></main></body>
</html>"""


@pwa_bp.route("/offline.html")
def offline_page():
    response = make_response(OFFLINE_HTML)
    response.headers["Content-Type"] = "text/html; charset=utf-8"
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response
