/* 대화상자 기반(열기/닫기, 확인, 입력)과 파일 관련 대화상자 */
"use strict";

/* ---------- 열기 / 닫기 ---------- */
function openModal(id) {
    const dialog = document.getElementById(id);
    if (dialog && !dialog.open) {
        dialog.showModal();
        placeToastRegion();
    }
}

function closeModal(id) {
    const dialog = document.getElementById(id);
    if (dialog?.open) dialog.close();
}

/* 저장하지 않은 변경 확인(cancel 이벤트)을 거치는 닫기 */
function requestClose(dialog) {
    // requestClose()는 closedby="none"에서 동작이 갈리므로 cancel을 직접 거친다
    if (dialog.dispatchEvent(new Event("cancel", { cancelable: true }))) dialog.close();
}

document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-close-dialog]");
    if (button) requestClose(button.closest("dialog"));
});

// close는 버블링되지 않으므로 캡처 단계에서 받는다
document.addEventListener("close", (event) => {
    if (event.target instanceof HTMLDialogElement) placeToastRegion();
}, true);

/* closedby 미지원 브라우저(Safari)용 바깥 클릭 닫기: 누름과 뗌이 모두 바깥이어야 한다 */
if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (event, dialog) => {
        const r = dialog.getBoundingClientRect();
        return event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom;
    };
    let pressed = null;
    document.addEventListener("pointerdown", (event) => {
        const dialog = event.target.closest?.('dialog[closedby="any"]');
        pressed = dialog && outside(event, dialog) ? dialog : null;
    });
    document.addEventListener("pointerup", (event) => {
        if (pressed && outside(event, pressed)) pressed.close();
        pressed = null;
    });
}

/* ---------- 확인 / 입력 ---------- */
let dialogSeq = 0;

function buildDialog(title, bodyHtml, footHtml) {
    const dialog = document.createElement("dialog");
    const titleId = `wsDialog${(dialogSeq += 1)}`;
    dialog.className = "ws-dialog";
    dialog.setAttribute("aria-labelledby", titleId);
    setHtml(dialog, html`<div class="dialog-head"><h1 class="dialog-title" id="${titleId}"><span>${title}</span></h1></div>
        <form method="dialog" novalidate style="display:contents">
            <div class="dialog-body">${bodyHtml}</div>
            <div class="dialog-foot">${footHtml}</div>
        </form>`);
    dialog.addEventListener("close", () => dialog.remove());
    document.body.appendChild(dialog);
    return dialog;
}

/* 확인 대화상자. 되돌리기 어려운 작업은 danger: 취소에 초점을 둔다. */
function confirmDialog({ title, message, items, confirmText, danger = false, hideCancel = false }) {
    return new Promise((resolve) => {
        const list = (items || []).slice(0, 5);
        const rest = (items || []).length - list.length;
        const dialog = buildDialog(
            title,
            html`${message ? html`<p class="wrap-anywhere">${message}</p>` : ""}${list.length ? html`<ul class="muted wrap-anywhere" style="margin:0;padding-left:20px">${list.map((name) => html`<li>${name}</li>`)}${rest > 0 ? html`<li>${tr("and_more", { count: rest })}</li>` : ""}</ul>` : ""}`,
            html`${hideCancel ? "" : html`<button type="submit" value="cancel" class="btn btn-outline">${tr("cancel")}</button>`}<button type="submit" value="ok" class="btn ${danger ? "btn-danger" : ""}">${confirmText || tr("confirm")}</button>`,
        );
        dialog.querySelector(danger ? '[value="cancel"]' : '[value="ok"]').setAttribute("autofocus", "");
        dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok"));
        dialog.showModal();
        placeToastRegion();
    });
}

/* 입력 대화상자. submit이 오류를 던지면 닫지 않고 그 자리에 이유를 보여준다. */
function formDialog({ title, message, fields, confirmText, submit }) {
    return new Promise((resolve) => {
        const prefix = `wsField${dialogSeq + 1}_`;
        const dialog = buildDialog(
            title,
            html`${message ? html`<p class="muted wrap-anywhere">${message}</p>` : ""}${fields.map((f) => html`<div class="field">
                <label for="${prefix + f.name}">${f.label}</label>
                <input class="input" id="${prefix + f.name}" name="${f.name}" type="${f.type || "text"}" value="${f.value || ""}" placeholder="${f.placeholder || ""}" autocomplete="${f.autocomplete || "off"}" ${f.hint ? html`aria-describedby="${prefix + f.name}Hint"` : ""}>
                ${f.hint ? html`<span class="muted" id="${prefix + f.name}Hint">${f.hint}</span>` : ""}
            </div>`)}<p class="field-error" role="alert" id="${prefix}error"></p>`,
            html`<button type="button" class="btn btn-outline" data-close-dialog>${tr("cancel")}</button><button type="submit" class="btn">${confirmText || tr("confirm")}</button>`,
        );
        const inputs = [...dialog.querySelectorAll("input")];
        const errorBox = dialog.querySelector(".field-error");
        let result = null;

        const fail = (input, text) => {
            errorBox.textContent = text;
            input.setAttribute("aria-invalid", "true");
            input.focus();
        };
        dialog.addEventListener("input", (event) => {
            event.target.removeAttribute("aria-invalid");
            errorBox.textContent = "";
        });
        dialog.querySelector("form").addEventListener("submit", async (event) => {
            event.preventDefault();
            const values = {};
            for (const [i, field] of fields.entries()) {
                values[field.name] = field.type === "password" ? inputs[i].value : inputs[i].value.trim();
                if (field.required && !values[field.name]) return fail(inputs[i], tr("required_field", { field: field.label }));
                const problem = field.validate?.(values[field.name]);
                if (problem) return fail(inputs[i], problem);
            }
            try {
                await withBusy(dialog.querySelector('[type="submit"]'), async () => submit?.(values));
            } catch (error) {
                if (error.handled) return undefined;
                return fail(inputs[0], error.message);
            }
            result = values;
            dialog.close();
            return undefined;
        });
        dialog.addEventListener("close", () => resolve(result));
        dialog.showModal();
        placeToastRegion();

        const first = inputs[0];
        first.focus();
        const stem = fields[0].selectStem ? first.value.lastIndexOf(".") : -1;
        first.setSelectionRange?.(0, stem > 0 ? stem : first.value.length);
    });
}

/* 서버의 이름 규칙과 같은 문자만 미리 걸러 이유를 바로 알려준다 */
function validateFileName(name) {
    if (/[\\/:*?"<>|]/.test(name)) return tr("invalid_name_chars");
    if (name === "." || name === ".." || name.startsWith(".")) return tr("invalid_name_dot");
    return "";
}

function rowButton(iconName, label, attrs, extra = "") {
    const pairs = Object.entries(attrs).map(([key, value]) => html` data-${key}="${value}"`);
    return html`<button type="button" class="btn-icon ${extra}" aria-label="${label}" title="${label}"${pairs}>${icon(iconName)}</button>`;
}

/* ---------- 최근 파일 ---------- */
function loadRecentFiles() {
    return loadInto("recentList", () => api("/recent_files"), (d) => {
        if (!d.files?.length) return emptyRows(tr("no_recent"));
        return html`<ul class="rows">${d.files.map((f) => {
            const isDir = f.type === "folder";
            return html`<li class="row-item">${icon(isDir ? "folder" : "file", isDir ? "t-folder" : "t-file")}<div class="row-main"><a class="row-title" href="${isDir ? "/browse/" : "/download/"}${encodePath(f.path)}">${f.name}</a><div class="row-sub"><span>${fmtDate(f.accessed)}</span></div></div></li>`;
        })}</ul>`;
    });
}

/* ---------- 북마크(기존 즐겨찾기 폴더 포함) ---------- */
async function addBookmark(path, name) {
    await api("/bookmarks", { method: "POST", json: { path, name } });
    showToast(tr("bookmark_added"), "success");
}

function loadBookmarks() {
    const section = (items, kind) => items.map((b) => html`<li class="row-item">${icon(kind === "favorite" ? "folder" : "star", "t-folder")}<div class="row-main"><a class="row-title" href="/browse/${encodePath(b.path)}">${b.name}</a><div class="row-sub"><span class="wrap-anywhere">/${b.path}</span></div></div><div class="row-actions">${rowButton("xmark", tr("remove_named", { name: b.name }), { action: `remove-${kind}`, path: b.path }, "danger")}</div></li>`);
    return loadInto("bookmarkList", async () => {
        const [marks, favorites] = await Promise.all([api("/bookmarks"), api("/api/favorites")]);
        return { marks: marks.bookmarks || [], favorites: favorites.favorites || [] };
    }, ({ marks, favorites }) => {
        if (!marks.length && !favorites.length) return emptyRows(tr("no_bookmarks_hint"));
        return html`${marks.length ? html`<ul class="rows">${section(marks, "bookmark")}</ul>` : ""}${favorites.length ? html`<div><h2 class="section-title">${tr("favorites")}</h2><ul class="rows">${section(favorites, "favorite")}</ul></div>` : ""}`;
    });
}

/* ---------- 휴지통(관리자) ---------- */
function loadTrash() {
    return loadInto("trashList", () => api("/trash/list"), (d) => {
        const items = (d.items || []).slice().sort((a, b) => String(b.deleted_at).localeCompare(String(a.deleted_at)));
        const emptyBtn = document.getElementById("emptyTrashBtn");
        if (emptyBtn) emptyBtn.disabled = !items.length;
        if (!items.length) return emptyRows(tr("trash_empty"));
        return html`<ul class="rows">${items.map((item) => html`<li class="row-item">${icon(item.is_dir ? "folder" : "file", item.is_dir ? "t-folder" : "t-file")}<div class="row-main"><span class="row-title">${item.original_name}</span><div class="row-sub">${item.original_path ? html`<span class="wrap-anywhere">/${item.original_path}</span>` : ""}<span>${tr("deleted_on", { date: fmtDate(item.deleted_at) })}</span></div></div><div class="row-actions"><button type="button" class="btn btn-outline btn-sm" data-action="restore-trash" data-name="${item.name}" aria-label="${tr("restore_named", { name: item.original_name })}">${icon("rotate-left")}${tr("restore")}</button></div></li>`)}</ul>`;
    });
}

async function emptyTrash() {
    const ok = await confirmDialog({
        title: tr("confirm_empty_trash"),
        message: tr("confirm_empty_trash_desc"),
        confirmText: tr("delete_permanently"),
        danger: true,
    });
    if (!ok) return;
    await api("/trash/empty", { method: "POST" });
    showToast(tr("trash_emptied"), "success");
    loadTrash();
}

/* ---------- 공유 링크(관리자) ---------- */
let currentSharePath = "";

function isLocalOrigin() {
    return /^(localhost|127\.|\[::1\])/.test(location.hostname);
}

function shareExpiryText(expires) {
    return tr("expires_on", { date: fmtDate(expires) });
}

function openShareModal(path) {
    currentSharePath = path;
    document.getElementById("shareForm").reset();
    document.getElementById("shareForm").hidden = false;
    document.getElementById("generatedLink").hidden = true;
    document.getElementById("createShareBtn").hidden = false;
    document.getElementById("sharePathDisplay").textContent = `/${path}`;
    openModal("createShareModal");
}

async function createShareLink() {
    await withBusy(document.getElementById("createShareBtn"), async () => {
        const d = await api("/share/create", {
            method: "POST",
            json: {
                path: currentSharePath,
                hours: Number(document.getElementById("shareHours").value),
                password: document.getElementById("sharePassword").value,
                max_downloads: Number(document.getElementById("shareMaxDownloads").value) || 0,
            },
        });
        document.getElementById("shareLinkInput").value = location.origin + d.link;
        const facts = [shareExpiryText(d.expires)];
        if (d.has_password) facts.push(tr("share_has_password"));
        if (d.max_downloads) facts.push(tr("share_max_uses", { count: d.max_downloads }));
        document.getElementById("shareFacts").textContent = facts.join(" · ");
        document.getElementById("shareLocalWarning").hidden = !isLocalOrigin();
        document.getElementById("nativeShareBtn").hidden = typeof navigator.share !== "function";
        document.getElementById("shareForm").hidden = true;
        document.getElementById("createShareBtn").hidden = true;
        document.getElementById("generatedLink").hidden = false;
        document.getElementById("copyShareBtn").focus();
    });
}

async function copyShareLink() {
    const input = document.getElementById("shareLinkInput");
    const ok = await copyText(input.value, input);
    showToast(ok ? tr("link_copied") : tr("copy_failed"), ok ? "success" : "warning");
}

function nativeShare() {
    navigator.share({ title: baseName(currentSharePath), url: document.getElementById("shareLinkInput").value }).catch(() => {});
}

function loadShareLinks() {
    return loadInto("shareList", () => api("/share/list"), (d) => {
        if (!d.links?.length) return emptyRows(tr("no_share_links_hint"));
        return html`${isLocalOrigin() ? html`<p class="notice warning">${icon("triangle-exclamation")}<span>${tr("share_local_warning")}</span></p>` : ""}<ul class="rows">${d.links.map((link) => {
            const uses = link.max_downloads ? tr("share_uses_of", { count: link.download_count || 0, max: link.max_downloads }) : tr("share_uses", { count: link.download_count || 0 });
            return html`<li class="row-item">${icon(link.is_dir ? "folder" : "file", link.is_dir ? "t-folder" : "t-file")}<div class="row-main"><span class="row-title" title="/${link.path}">/${link.path}</span><div class="row-sub"><span>${shareExpiryText(link.expires)}</span><span>${uses}</span>${link.has_password ? html`<span class="badge">${icon("lock")}${tr("password")}</span>` : ""}</div></div><div class="row-actions">${rowButton("copy", tr("copy_link"), { action: "copy-share", token: link.token })}${rowButton("trash", tr("revoke_link"), { action: "delete-share", token: link.token, path: link.path }, "danger")}</div></li>`;
        })}</ul>`;
    });
}

/* ---------- 공유 클립보드(텍스트) ---------- */
async function loadClipboard() {
    const field = document.getElementById("clipText");
    field.disabled = true;
    try {
        field.value = (await api("/clipboard")).content || "";
    } finally {
        field.disabled = false;
    }
}

async function saveClipboard(button) {
    await withBusy(button, () => api("/clipboard", { method: "POST", json: { content: document.getElementById("clipText").value } }));
    showToast(tr("clipboard_saved"), "success");
    closeModal("clipModal");
}

async function copyClipboardText() {
    const field = document.getElementById("clipText");
    const ok = await copyText(field.value, field);
    showToast(ok ? tr("copied") : tr("copy_failed"), ok ? "success" : "warning");
}

/* ---------- 상세 정보 ---------- */
function showFileInfo(path) {
    document.getElementById("fileInfoContent").replaceChildren();
    openModal("fileInfoModal");
    return loadInto("fileInfoContent", () => api(`/file_info/${encodePath(path)}`), (d) => {
        const rows = [
            [tr("file_name"), d.name],
            [tr("file_path"), `/${d.path}`],
            [tr("file_type"), d.is_dir ? tr("folder") : d.mime_type || tr("file")],
            [tr("modified_date"), fmtDate(d.modified)],
            [tr("created_date"), fmtDate(d.created)],
        ];
        if (d.is_dir) rows.push([tr("contents"), tr("folder_contents", { files: d.file_count || 0, folders: d.folder_count || 0 })]);
        else rows.splice(3, 0, [tr("file_size"), `${fmtBytes(d.size)} (${Number(d.size || 0).toLocaleString()} B)`]);
        return html`<dl class="kv">${rows.map(([key, value]) => html`<dt>${key}</dt><dd>${value}</dd>`)}${d.md5 ? html`<dt>MD5</dt><dd><code>${d.md5}</code></dd>` : ""}</dl>`;
    });
}

/* ---------- 태그 / 메모 ---------- */
let currentTagPath = "";
let currentMemoPath = "";

function openTagModal(path, name) {
    currentTagPath = path;
    document.getElementById("tagTargetPath").textContent = name;
    document.getElementById("tagInput").value = "";
    document.getElementById("existingTags").replaceChildren();
    openModal("tagModal");
    return loadExistingTags();
}

function loadExistingTags() {
    return loadInto("existingTags", () => api(`/api/tags?path=${encodeURIComponent(currentTagPath)}`), (d) => {
        if (!d.tags?.length) return html`<p class="muted">${tr("no_tags")}</p>`;
        return html`<div class="tag-list">${d.tags.map((t) => html`<span class="tag"><span class="tag-dot" style="background:${/^#[0-9a-f]{6}$/i.test(t.color) ? t.color : "#64748b"}"></span>${t.tag}${rowButton("xmark", tr("remove_named", { name: t.tag }), { action: "remove-tag", tag: t.tag })}</span>`)}</div>`;
    });
}

async function addTag() {
    const input = document.getElementById("tagInput");
    const tag = input.value.trim();
    if (!tag) {
        input.focus();
        return;
    }
    await api("/api/tags", { method: "POST", json: { path: currentTagPath, tag, color: document.getElementById("tagColor").value } });
    input.value = "";
    input.focus();
    await loadExistingTags();
}

async function openMemoModal(path, name) {
    currentMemoPath = path;
    document.getElementById("memoTargetPath").textContent = name;
    const field = document.getElementById("memoText");
    const updated = document.getElementById("memoUpdated");
    field.value = "";
    updated.textContent = "";
    document.getElementById("deleteMemoBtn").hidden = true;
    openModal("memoModal");
    const d = await api(`/api/memo/${encodePath(path)}`);
    field.value = d.memo || "";
    document.getElementById("deleteMemoBtn").hidden = !d.memo;
    if (d.updated) updated.textContent = tr("last_updated", { date: fmtDate(d.updated) });
}

async function saveMemo(button) {
    await withBusy(button, () => api(`/api/memo/${encodePath(currentMemoPath)}`, { method: "POST", json: { memo: document.getElementById("memoText").value } }));
    showToast(tr("memo_saved"), "success");
    closeModal("memoModal");
}

async function deleteMemo() {
    if (!(await confirmDialog({ title: tr("confirm_delete_memo"), confirmText: tr("delete"), danger: true }))) return;
    await api(`/api/memo/${encodePath(currentMemoPath)}`, { method: "DELETE" });
    showToast(tr("memo_deleted"), "success");
    closeModal("memoModal");
}

/* ---------- 이전 버전(관리자) ---------- */
let currentVersionPath = "";

function openVersionsModal(path, name) {
    currentVersionPath = path;
    document.getElementById("versionTargetPath").textContent = name;
    document.getElementById("versionList").replaceChildren();
    openModal("versionsModal");
    return loadVersions();
}

function loadVersions() {
    // 서버 타임스탬프 형식: YYYYMMDD_HHMMSS
    const stamp = (s) => String(s).replace(/^(\d{4})(\d\d)(\d\d)_(\d\d)(\d\d)(\d\d)$/, "$1-$2-$3 $4:$5:$6");
    return loadInto("versionList", () => api(`/versions/${encodePath(currentVersionPath)}`), (d) => {
        if (!d.versions?.length) return emptyRows(tr("no_versions"));
        return html`<ul class="rows">${d.versions.map((v) => html`<li class="row-item">${icon("clock-rotate-left")}<div class="row-main"><span class="row-title">${stamp(v.timestamp)}</span><div class="row-sub"><span>${fmtBytes(v.size)}</span></div></div><div class="row-actions"><button type="button" class="btn btn-outline btn-sm" data-action="restore-version" data-name="${v.name}" data-label="${stamp(v.timestamp)}">${tr("restore")}</button></div></li>`)}</ul>`;
    });
}

/* ---------- 암호화 / 복호화(관리자, Python 백엔드) ---------- */
async function cryptFile(item, mode) {
    const encrypt = mode === "encrypt";
    let result = null;
    const values = await formDialog({
        title: tr(encrypt ? "encrypt_file" : "decrypt_file"),
        message: encrypt ? `${item.name}\n${tr("password_warning")}` : item.name,
        confirmText: tr(mode),
        fields: [{ name: "password", type: "password", label: tr("password"), autocomplete: "new-password", hint: tr("crypt_password_hint") }],
        submit: async ({ password }) => {
            result = await api(`/${mode}/${encodePath(item.path)}`, { method: "POST", json: { password } });
        },
    });
    if (!values) return;
    showToast(tr(encrypt ? "encrypted_as" : "decrypted_as", { name: baseName(result?.new_path || item.name) }), "success");
    refreshList();
}

/* ---------- 서버 상태 ---------- */
function meter(label, value, percent) {
    const p = Math.max(0, Math.min(100, Number(percent) || 0));
    return html`<div class="meter-row"><div><span>${label}</span><span>${value}</span></div><div class="meter ${p > 90 ? "danger" : p > 75 ? "warn" : ""}"><span style="width:${p}%"></span></div></div>`;
}

function serverMetrics(summary) {
    const m = summary.metrics || {};
    const disk = summary.disk || {};
    return html`<dl class="kv"><dt>${tr("uptime")}</dt><dd>${m.uptime || "-"}</dd><dt>${tr("total_requests")}</dt><dd>${Number(m.requests || 0).toLocaleString()}</dd><dt>${tr("data_sent")}</dt><dd>${m.bytes_sent_fmt || "0 B"}</dd><dt>${tr("data_received")}</dt><dd>${m.bytes_received_fmt || "0 B"}</dd></dl>${meter(tr("disk_usage"), `${disk.used_fmt || "-"} / ${disk.total_fmt || "-"} (${disk.percent || 0}%)`, disk.percent)}`;
}

function fetchStats() {
    return loadInto("statsContent", () => api("/api/dashboard/summary"), serverMetrics);
}

/* 목록 아래 저장 공간 표시. 부족할 때만 색과 문구로 알린다. */
async function updateStorage() {
    const text = document.getElementById("diskText");
    if (!text) return;
    try {
        const d = await api("/disk_info");
        const free = d.free_fmt || (typeof d.free === "number" ? fmtBytes(d.free) : d.free);
        text.textContent = tr(d.warning ? "storage_low" : "storage_free", { free, total: d.total_fmt || d.total });
        const bar = document.getElementById("diskMeter");
        bar.className = `meter ${d.warning ? "danger" : ""}`;
        bar.firstElementChild.style.width = `${Math.max(0, Math.min(100, Number(d.percent) || 0))}%`;
    } catch (_) {
        text.textContent = "-";
    }
}

/* ---------- 목록 행 버튼 ---------- */
const ROW_ACTIONS = {
    "remove-bookmark": async ({ path }) => {
        await api("/bookmarks", { method: "DELETE", json: { path } });
        return loadBookmarks();
    },
    "remove-favorite": async ({ path }) => {
        await api("/api/favorites", { method: "DELETE", json: { path } });
        return loadBookmarks();
    },
    "restore-trash": async ({ name }) => {
        await api("/trash/restore", { method: "POST", json: { name } });
        showToast(tr("restored"), "success");
        refreshList();
        return loadTrash();
    },
    "copy-share": async ({ token }) => {
        const ok = await copyText(`${location.origin}/share/${token}`);
        showToast(ok ? tr("link_copied") : tr("copy_failed"), ok ? "success" : "warning");
    },
    "delete-share": async ({ token, path }) => {
        if (!(await confirmDialog({ title: tr("confirm_revoke_link"), message: `/${path}`, confirmText: tr("revoke_link"), danger: true }))) return;
        await api(`/share/delete/${encodeURIComponent(token)}`, { method: "POST" });
        showToast(tr("link_revoked"), "success");
        await loadShareLinks();
    },
    "remove-tag": async ({ tag }) => {
        await api("/api/tags", { method: "DELETE", json: { path: currentTagPath, tag } });
        return loadExistingTags();
    },
    "restore-version": async ({ name, label }) => {
        if (!(await confirmDialog({ title: tr("restore_version"), message: tr("confirm_restore_version", { date: label }), confirmText: tr("restore") }))) return;
        await api("/versions/restore", { method: "POST", json: { version: name, target: currentVersionPath } });
        showToast(tr("restored"), "success");
        refreshList();
        await loadVersions();
    },
};

document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-action]");
    const run = button && ROW_ACTIONS[button.dataset.action];
    if (run) withBusy(button, () => run({ ...button.dataset }));
});
