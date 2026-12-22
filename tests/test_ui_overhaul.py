"""UI 개편 계약: 화면, 스크립트, 번역, 정적 파일이 서로 어긋나지 않는지 검사한다."""

import re
from pathlib import Path

import pytest

from webshare_app.core.i18n.translations_en import EN
from webshare_app.core.i18n.translations_ko import KO
from webshare_app.core.static_assets import APP_ASSETS, asset_url, asset_version

ROOT = Path(__file__).resolve().parents[1]
CSS = (ROOT / "static/css/app.css").read_text(encoding="utf-8")
SCRIPTS = {
    path.name: path.read_text(encoding="utf-8")
    for path in sorted((ROOT / "static/js").glob("app-*.js"))
}
TEMPLATES = {
    path.relative_to(ROOT / "templates").as_posix(): path.read_text(encoding="utf-8")
    for path in sorted((ROOT / "templates").rglob("*.html"))
}
ALL_JS = "\n".join(SCRIPTS.values())
ALL_HTML = "\n".join(TEMPLATES.values())


def _tr_keys():
    """tr() 첫 인자의 문자열. 조건식(tr(a ? "x" : "y"))의 결과 키도 잡는다."""
    keys = set()
    for match in re.finditer(r"\btr\(", ALL_JS):
        depth, end = 1, match.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(ALL_JS[end], 0)
            end += 1
        first = re.split(r",\s*\{", ALL_JS[match.end() : end - 1])[0]
        first = re.sub(r"===\s*[\"'][^\"']*[\"']", "", first)
        keys |= set(re.findall(r"[\"']([a-z][a-z0-9_]*)[\"']", first))
    return keys


def test_translation_keys_used_by_ui_exist_in_both_languages():
    used = _tr_keys()
    assert len(used) > 150
    for source in TEMPLATES.values():
        used |= set(re.findall(r"\bt\.([a-z_0-9]+)", source))
        used |= set(re.findall(r"\bt\['([a-z_0-9]+)'\]", source))
    assert set(KO) == set(EN)
    assert sorted(used - set(KO)) == []


def test_translation_placeholders_match():
    for key in KO:
        ko, en = (set(re.findall(r"\{(\w+)\}", d[key])) for d in (KO, EN))
        assert ko == en, key


def test_templates_do_not_use_dict_method_names_as_translation_keys():
    # Jinja의 t.copy는 번역이 아니라 dict.copy 메서드를 출력한다
    assert (
        re.findall(r"\bt\.(copy|items|keys|values|get|pop|update|clear)\b", ALL_HTML)
        == []
    )


def test_dark_tokens_match_between_media_query_and_manual_theme():
    media = re.search(
        r"@media \(prefers-color-scheme: dark\) \{\s*:root[^{]*\{(.*?)\}", CSS, re.S
    )
    manual = re.search(r":root\[data-theme=\"dark\"\] \{(.*?)\}", CSS, re.S)
    assert media and manual
    tokens = [
        dict(re.findall(r"(--[\w-]+):\s*([^;]+);", block.group(1)))
        for block in (media, manual)
    ]
    assert tokens[0] and tokens[0] == tokens[1]


def test_element_ids_used_by_scripts_exist():
    ids = set(re.findall(r"getElementById\(\"([\w-]+)\"\)", ALL_JS))
    ids |= set(
        re.findall(r"(?:openModal|closeModal|setHtml|loadInto)\(\"([\w-]+)\"", ALL_JS)
    )
    declared = set(re.findall(r"\bid=\"([\w-]+)\"", ALL_HTML))
    declared |= set(re.findall(r"call dialog\('(\w+)'", ALL_HTML))
    declared |= set(re.findall(r"\bid=\"([\w-]+)\"", ALL_JS))
    declared |= set(re.findall(r"\.id = \"([\w-]+)\"", ALL_JS))
    assert len(ids) > 60
    assert sorted(ids - declared) == []


def test_inline_handlers_call_defined_functions():
    defined = set(re.findall(r"^(?:async )?function (\w+)", ALL_JS, re.M))
    handlers = re.findall(r"on(?:click|submit)=\"([^\"{]+)\"", ALL_HTML)
    handlers += re.findall(r"(?:icon|menu)_btn\([^\n]*\"([^\"]+)\"\)", ALL_HTML)
    called = set()
    for handler in handlers:
        called |= set(re.findall(r"(?<![.\w])(\w+)\(", handler))
    assert called and sorted(called - defined) == []


def test_icons_exist_in_bundled_font_awesome():
    fa = (ROOT / "static/vendor/fontawesome/css/all.min.css").read_text(
        encoding="utf-8"
    )
    icons = set(re.findall(r"fa-(?:solid|brands|regular) fa-([a-z0-9-]+)", ALL_HTML))
    icons |= set(re.findall(r"\bicon\(\"([a-z0-9-]+)\"", ALL_JS))
    icons |= set(re.findall(r"(?:icon_btn|menu_btn)\('([a-z0-9-]+)'", ALL_HTML))
    icons |= set(re.findall(r"(?:batch|ctx)\('[\w-]+', '([a-z0-9-]+)'", ALL_HTML))
    icons |= set(re.findall(r"call dialog\('\w+', [^,]+, '([a-z0-9-]+)'", ALL_HTML))
    assert len(icons) > 40
    missing = [
        name for name in sorted(icons) if not re.search(rf"\.fa-{name}[:,{{]", fa)
    ]
    assert missing == []


def test_asset_urls_change_with_content(tmp_path, monkeypatch):
    assert set(APP_ASSETS) == {"css/app.css"} | {f"js/{name}" for name in SCRIPTS}
    assert re.fullmatch(
        r"/static/css/app\.css\?v=[0-9a-f]{10}", asset_url("css/app.css")
    )
    assert asset_url("nope.js") == "/static/nope.js"

    from webshare_app.core import static_assets

    monkeypatch.setattr(static_assets, "static_dir", lambda: tmp_path)
    (tmp_path / "t.js").write_text("a", encoding="utf-8")
    first = asset_version("t.js")
    (tmp_path / "t.js").write_text("ab", encoding="utf-8")
    assert asset_version("t.js") != first


def test_service_worker_precaches_exact_page_urls(client, login):
    login("admin")
    page = client.get("/browse/").get_data(as_text=True)
    worker = client.get("/sw.js").get_data(as_text=True)
    urls = re.findall(r"/static/(?:css|js)/app[\w.-]+\?v=[0-9a-f]+", page)
    assert len(urls) == len(APP_ASSETS)
    for url in urls:
        assert f"'{url}'" in worker


def test_login_page_loads_only_what_it_needs(client):
    page = client.get("/").get_data(as_text=True)
    assert "app-core.js" in page
    assert "app-list.js" not in page
    assert '<label for="password">' in page


@pytest.mark.parametrize("role", ["admin", "guest"])
def test_admin_tools_are_only_sent_to_admin(client, login, role):
    login(role)
    page = client.get("/browse/").get_data(as_text=True)
    assert ("app-admin.js" in page) == (role == "admin")
    assert ('id="permissionsModal"' in page) == (role == "admin")


def test_every_dialog_is_labelled():
    for source in TEMPLATES.values():
        for tag in re.findall(r"<dialog[^>]*>", source):
            assert "aria-labelledby=" in tag


def test_chunk_upload_accepts_folder_that_does_not_exist_yet(tmp_path):
    # 폴더 업로드는 아직 없는 하위 폴더로 들어온다
    from webshare_app.services.upload_service import (
        release_upload_disk_space,
        reserve_upload_disk_space,
    )

    ok, message, reservation = reserve_upload_disk_space(
        str(tmp_path / "new" / "sub"), 1024
    )
    assert ok, message
    release_upload_disk_space(reservation)
