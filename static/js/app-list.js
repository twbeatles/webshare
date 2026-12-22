/* 파일 목록: 불러오기, 검색/정렬, 선택, 항목 메뉴, 키보드, 이동/복사, 탭 */
"use strict";

const currentPath = window.CURRENT_PATH || "";
const isAdmin = window.USER_ROLE === "admin";

/* ---------- 상태 ---------- */
const DEFAULT_ORDER = { name: "asc", size: "desc", date: "desc" };
const savedSort = store.json("localStorage", "ws_sort");
const listState = {
    items: [],
    page: 1,
    pageSize: Number(window.LIST_PAGE_SIZE || 200),
    hasNext: false,
    totalCount: 0,
    sortBy: DEFAULT_ORDER[savedSort?.by] ? savedSort.by : "name",
    sortOrder: savedSort?.order === "desc" || savedSort?.order === "asc" ? savedSort.order : "asc",
    query: "",
    scope: "folder",
    request: null,
};

/* 선택은 화면에 보이는 항목에만 유지된다: path → item */
const selectedFiles = new Map();
let activeIndex = -1;

window.CURRENT_CAPABILITIES = window.CURRENT_CAPABILITIES || {};

function can(action) {
    return !!window.CURRENT_CAPABILITIES[action];
}

function applyDirectoryCapabilities(caps) {
    window.CURRENT_CAPABILITIES = caps || {};
    document.querySelectorAll("[data-needs]").forEach((el) => {
        el.disabled = !can(el.dataset.needs);
    });
    updateClipboardBar();
}

/* ---------- 항목 표현 ---------- */
const TYPE_EXTENSIONS = {
    image: "jpg jpeg png gif bmp webp svg ico",
    video: "mp4 webm mkv avi mov wmv flv m4v",
    audio: "mp3 wav ogg flac m4a aac wma",
    archive: "zip rar 7z tar gz bz2",
    text: "txt md markdown log json xml yaml yml ini cfg conf py js ts html htm css java c cpp h go rs sh bat sql",
};

function guessType(ext) {
    const bare = ext.replace(".", "").toLowerCase();
    return Object.keys(TYPE_EXTENSIONS).find((type) => TYPE_EXTENSIONS[type].split(" ").includes(bare)) || "file";
}

function extOf(name) {
    const dot = String(name).lastIndexOf(".");
    return dot > 0 ? name.slice(dot).toLowerCase() : "";
}

function iconFor(item) {
    if (item.is_dir) return ["folder", "t-folder"];
    const byExt = {
        ".pdf": ["file-pdf", "t-pdf"],
        ".doc": ["file-word", "t-doc"], ".docx": ["file-word", "t-doc"],
        ".xls": ["file-excel", "t-sheet"], ".xlsx": ["file-excel", "t-sheet"], ".csv": ["file-csv", "t-sheet"],
        ".ppt": ["file-powerpoint", "t-slide"], ".pptx": ["file-powerpoint", "t-slide"],
        ".py": ["python", "t-doc"], ".js": ["js", "t-folder"], ".html": ["html5", "t-slide"], ".htm": ["html5", "t-slide"],
        ".css": ["css3-alt", "t-code"], ".json": ["file-code", "t-video"],
        ".md": ["markdown", "t-file"], ".markdown": ["markdown", "t-file"], ".txt": ["file-lines", "t-file"],
    };
    const byType = {
        image: ["file-image", "t-image"], video: ["film", "t-video"], audio: ["music", "t-audio"],
        archive: ["file-zipper", "t-archive"], text: ["file-code", "t-code"],
    };
    return byExt[(item.ext || "").toLowerCase()] || byType[item.type] || ["file", "t-file"];
}

function itemHref(item) {
    return (item.is_dir ? "/browse/" : "/download/") + encodePath(item.path);
}

/* 그리드 미리보기 주소. Go 백엔드는 축소 이미지를 만들지 않으므로 작은 원본만 쓴다. */
function previewUrl(item) {
    if (item.is_dir || item.type !== "image") return "";
    if (window.WS_BACKEND !== "go") return `/thumbnail/${encodePath(item.path)}`;
    return Number(item.size || 0) > 0 && item.size <= 1024 * 1024 ? `/stream/${encodePath(item.path)}` : "";
}

function createItemElement(item, index) {
    const li = document.createElement("li");
    const searching = listState.scope === "all";
    const caps = item.capabilities || {};
    const [iconName, iconClass] = iconFor(item);
    const preview = previewUrl(item);
    const meta = searching
        ? `/${item.path.split("/").slice(0, -1).join("/")}`
        : [item.is_dir ? "" : fmtBytes(item.size), fmtDate(Number(item.mtime)).replace(" ", "\u00a0")].filter(Boolean).join(" · ");
    const canEdit = !item.is_dir && item.type === "text" && caps.edit;

    li.className = "file-item data-item";
    li.dataset.index = String(index);
    li.dataset.path = item.path;
    li.dataset.name = item.name;
    li.dataset.isDir = String(!!item.is_dir);
    li.draggable = !!caps.move && !searching;
    setHtml(li, html`${searching ? html`<span></span>` : html`<label class="file-check-wrap"><input type="checkbox" class="file-check" data-file-action="toggle-batch" aria-label="${tr("select_named", { name: item.name })}"></label>`}
        <span class="file-icon ${iconClass} ${preview ? "has-preview" : ""}" aria-hidden="true">${icon(iconName)}${preview ? html`<img class="preview" alt="" loading="lazy" decoding="async" data-src="${preview}">` : ""}</span>
        <a class="file-info" href="${itemHref(item)}" data-file-action="open" draggable="false" title="${item.name}"><span class="file-name">${item.name}</span><span class="file-meta">${meta}</span></a>
        <span class="file-actions">${canEdit ? html`<button type="button" class="btn-icon" data-file-action="edit" aria-label="${tr("edit_named", { name: item.name })}" title="${tr("edit")}">${icon("pen")}</button>` : ""}<button type="button" class="btn-icon" data-file-action="download" aria-label="${tr("download_named", { name: item.name })}" title="${tr(item.is_dir ? "zip_download" : "download")}">${icon("download")}</button><button type="button" class="btn-icon" data-file-action="menu" aria-haspopup="menu" aria-label="${tr("more_actions_named", { name: item.name })}" title="${tr("more_actions")}">${icon("ellipsis-vertical")}</button></span>`);
    return li;
}

/* 그리드에서만 이미지를 받는다(목록 보기에서 원본을 받지 않도록) */
function loadPreviews() {
    if (!document.getElementById("fileContainer").classList.contains("grid-view")) return;
    document.querySelectorAll("img.preview[data-src]").forEach((img) => {
        img.addEventListener("error", () => {
            img.closest(".file-icon").classList.remove("has-preview");
            img.remove();
        }, { once: true });
        img.src = img.dataset.src;
        img.removeAttribute("data-src");
    });
}

function parentRow() {
    if (!currentPath || listState.query) return null;
    const li = document.createElement("li");
    li.className = "file-item parent-folder";
    const parent = currentPath.split("/").slice(0, -1).join("/");
    setHtml(li, html`<span class="file-icon t-folder" aria-hidden="true">${icon("turn-up")}</span><a class="file-info" href="${parent ? `/browse/${encodePath(parent)}` : "/browse/"}"><span class="file-name">${tr("parent_folder")}</span></a>`);
    return li;
}

function emptyState() {
    const li = document.createElement("li");
    li.className = "empty-state";
    if (listState.query) {
        setHtml(li, html`${icon("magnifying-glass")}<p>${tr("no_results", { query: listState.query })}</p><p class="muted">${tr(listState.scope === "folder" ? "no_results_folder_hint" : "no_results_all_hint")}</p>${listState.scope === "folder" ? html`<button type="button" class="btn btn-outline" data-scope-to="all">${tr("search_everywhere")}</button>` : ""}`);
    } else {
        setHtml(li, html`${icon("folder-open")}<p>${tr("empty_folder")}</p>${can("upload") ? html`<p class="muted">${tr("drag_hint")}</p>` : ""}`);
    }
    return li;
}

/* ---------- 불러오기 ---------- */
function listUrl(page) {
    if (listState.scope === "all" && listState.query) return `/search?q=${encodeURIComponent(listState.query)}`;
    const params = new URLSearchParams({
        page: String(page),
        page_size: String(listState.pageSize),
        sort: listState.sortBy,
        order: listState.sortOrder,
        q: listState.query,
    });
    return `/api/list/${encodePath(currentPath)}?${params}`;
}

async function fetchList({ append = false, silent = false } = {}) {
    const list = document.getElementById("fileList");
    if (!list) return;
    // 이전 요청은 버린다: 빠르게 입력해도 마지막 검색어의 결과만 남는다
    listState.request?.abort();
    const request = new AbortController();
    listState.request = request;
    const loadMore = document.getElementById("loadMoreBtn");
    list.setAttribute("aria-busy", "true");
    loadMore.disabled = true;
    if (!append && !silent) {
        setHtml(list, html`${Array.from({ length: 6 }, () => html`<li class="skeleton-row" aria-hidden="true"><span></span><span></span></li>`)}`);
    }

    try {
        const page = append ? listState.page + 1 : 1;
        const data = await api(listUrl(page), { signal: request.signal });
        const globalSearch = listState.scope === "all" && !!listState.query;
        const fetched = globalSearch
            ? data.results.map((r) => ({ ...r, ext: extOf(r.name), type: r.is_dir ? "folder" : guessType(extOf(r.name)), capabilities: { read: true } }))
            : data.items || [];

        if (!append) {
            listState.items = [];
            clearSelection();
            list.replaceChildren();
            const parent = parentRow();
            if (parent) list.appendChild(parent);
        }
        const offset = listState.items.length;
        listState.items.push(...fetched);
        const fragment = document.createDocumentFragment();
        fetched.forEach((item, i) => fragment.appendChild(createItemElement(item, offset + i)));
        if (!listState.items.length) fragment.appendChild(emptyState());
        list.appendChild(fragment);

        const paging = data.pagination || {};
        listState.page = Number(paging.page || page);
        listState.hasNext = !globalSearch && !!paging.has_next;
        listState.totalCount = globalSearch ? fetched.length : Number(paging.total_count || 0);
        document.getElementById("searchIndexing").hidden = !(globalSearch && data.indexing);
        if (!globalSearch) applyDirectoryCapabilities(data.directory_capabilities || window.CURRENT_CAPABILITIES);
        markCutItems();
        loadPreviews();
        updatePager();
    } catch (error) {
        if (error.name === "AbortError") return;
        if (append || silent || error.handled) {
            reportError(error);
        } else {
            setHtml(list, html`<li class="empty-state" role="alert">${icon("triangle-exclamation")}<p>${tr("list_failed")}</p><p class="muted">${error.message}</p><button type="button" class="btn btn-outline" data-retry-list>${tr("retry")}</button></li>`);
        }
    } finally {
        if (listState.request === request) {
            list.removeAttribute("aria-busy");
            loadMore.disabled = false;
        }
    }
}

/* 변경 작업 뒤 전체 새로고침 대신 목록과 저장 공간만 갱신한다(진행 중인 업로드/재생 유지) */
function refreshList() {
    updateStorage();
    return fetchList({ silent: true });
}

function updatePager() {
    const shown = listState.items.length;
    document.getElementById("listPaginationText").textContent = !shown
        ? ""
        : listState.hasNext
            ? tr("items_shown_of", { shown: shown.toLocaleString(), total: listState.totalCount.toLocaleString() })
            : tr("items_total", { count: shown.toLocaleString() });
    document.getElementById("loadMoreBtn").hidden = !listState.hasNext;
}

/* ---------- 정렬 / 검색 / 보기 ---------- */
function updateSortUi() {
    document.getElementById("sortBy").value = listState.sortBy;
    const button = document.getElementById("sortOrderBtn");
    const asc = listState.sortOrder === "asc";
    const label = tr(asc ? "sort_ascending" : "sort_descending");
    setHtml(button, icon(asc ? "arrow-up-short-wide" : "arrow-down-wide-short"));
    button.setAttribute("aria-label", label);
    button.title = label;
}

function setSort(by, order) {
    listState.sortBy = by;
    listState.sortOrder = order;
    store.set("localStorage", "ws_sort", JSON.stringify({ by, order }));
    updateSortUi();
    fetchList({ silent: true });
}

let searchTimer = 0;

function runSearch() {
    clearTimeout(searchTimer);
    const query = document.getElementById("searchInput").value.trim();
    listState.query = query;
    document.getElementById("scopeBar").hidden = !query;
    if (!query) listState.scope = "folder";
    document.querySelectorAll("[data-scope]").forEach((button) => {
        button.setAttribute("aria-pressed", String(button.dataset.scope === listState.scope));
    });
    if (listState.scope === "all" && query.length < 2) {
        document.getElementById("fileList").replaceChildren();
        showToast(tr("search_min_length"), "info");
        return;
    }
    fetchList();
}

function setScope(scope) {
    listState.scope = scope;
    runSearch();
}

function clearSearch() {
    const input = document.getElementById("searchInput");
    if (!input.value) return false;
    input.value = "";
    runSearch();
    return true;
}

function applyView(view) {
    const grid = view === "grid";
    document.getElementById("fileContainer").classList.toggle("grid-view", grid);
    const button = document.getElementById("viewBtn");
    const label = tr(grid ? "view_as_list" : "view_as_grid");
    setHtml(button, icon(grid ? "list" : "border-all"));
    button.setAttribute("aria-label", label);
    button.title = label;
    loadPreviews();
}

function toggleView() {
    const next = store.get("localStorage", "view") === "grid" ? "list" : "grid";
    store.set("localStorage", "view", next);
    applyView(next);
}

/* ---------- 선택 ---------- */
function itemOf(element) {
    const row = element?.closest?.(".data-item");
    return row ? listState.items[Number(row.dataset.index)] : null;
}

function rowOf(item) {
    return document.querySelector(`.data-item[data-path="${CSS.escape(item.path)}"]`);
}

function toggleBatch(item, on) {
    if (on) selectedFiles.set(item.path, item);
    else selectedFiles.delete(item.path);
    const row = rowOf(item);
    row?.classList.toggle("selected", on);
    const checkbox = row?.querySelector(".file-check");
    if (checkbox) checkbox.checked = on;
}

function selectAllItems() {
    if (listState.scope === "all") return;
    listState.items.forEach((item) => toggleBatch(item, true));
    updateBatchUI();
}

function clearSelection() {
    [...selectedFiles.values()].forEach((item) => toggleBatch(item, false));
    selectedFiles.clear();
    updateBatchUI();
}

function updateBatchUI() {
    const bar = document.getElementById("batchBar");
    if (!bar) return;
    const items = [...selectedFiles.values()];
    bar.hidden = !items.length;
    if (!items.length) return;
    document.getElementById("batchCount").textContent = tr("items_selected_count", { count: items.length });
    const every = (cap) => items.every((item) => item.capabilities?.[cap]);
    const allow = { copy: every("copy"), cut: every("move"), trash: every("trash") || every("delete") };
    bar.querySelectorAll("[data-batch]").forEach((button) => {
        const cap = button.dataset.batch;
        if (cap in allow) button.hidden = !allow[cap];
    });
    const selectAll = bar.querySelector('[data-batch="select-all"]');
    selectAll.hidden = items.length >= listState.items.length;
}

/* 명령 대상: 선택이 있으면 선택 항목, 없으면 초점이 있는 행 */
function targetItems() {
    if (selectedFiles.size) return [...selectedFiles.values()];
    const focused = itemOf(document.activeElement);
    return focused ? [focused] : [];
}

/* ---------- 다운로드 ---------- */
/* 숨은 iframe으로 받아, 한도 초과 같은 서버 오류가 JSON 화면으로 페이지를 덮지 않게 한다.
   정상 첨부 응답에서는 load가 발생하지 않는다. iOS는 iframe 다운로드가 불안정해 직접 이동한다. */
const IS_IOS = /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);

function downloadFrame() {
    let frame = document.getElementById("downloadFrame");
    if (frame) return frame;
    frame = document.createElement("iframe");
    frame.id = "downloadFrame";
    frame.name = "downloadFrame";
    frame.hidden = true;
    frame.title = tr("download");
    frame.addEventListener("load", () => {
        let page;
        try {
            page = frame.contentDocument;
        } catch (_) {
            return;
        }
        if (!page || page.URL === "about:blank") return;
        if (new URL(page.URL).pathname === "/") {
            sessionExpiredError();
            return;
        }
        let message = tr("download_failed");
        try {
            message = JSON.parse(page.body.textContent).error || message;
        } catch (_) {
            /* JSON이 아니면 기본 문구 */
        }
        showToast(message, "error");
    });
    document.body.appendChild(frame);
    return frame;
}

/* 폴더는 /download 가 400이므로 /zip 으로 분기 */
function downloadItem(path, isDir) {
    const url = (isDir ? '/zip/' : '/download/') + encodePath(path);
    if (IS_IOS) location.href = url;
    else downloadFrame().src = url;
    showToast(tr(isDir ? "zip_preparing" : "download_started", { name: baseName(path) }), "info");
}

function batchDownload() {
    const rows = [...selectedFiles.values()];
    if (!rows.length) return;
    if (rows.length === 1) {
        // 1개만 선택했으면 ZIP으로 묶지 않고 바로 받기
        downloadItem(rows[0].path, rows[0].is_dir);
    } else {
        // 여러 개는 ZIP 한 번으로 받는다 (/batch_download/ 는 최상위도 지원)
        const form = document.createElement("form");
        form.method = "POST";
        form.action = `/batch_download/${encodePath(currentPath)}`;
        if (!IS_IOS) form.target = downloadFrame().name;
        for (const [name, value] of [["files", JSON.stringify(rows.map((item) => item.name))], ["csrf_token", getCsrfToken()]]) {
            const input = document.createElement("input");
            input.type = "hidden";
            input.name = name;
            input.value = value;
            form.appendChild(input);
        }
        document.body.appendChild(form);
        form.submit();
        form.remove();
        showToast(tr("zip_preparing_many", { count: rows.length }), "info");
    }
    clearSelection();
}

/* ---------- 변경 작업 ---------- */
/* 여러 항목을 차례로 처리하고 성공/실패를 나눠 알린다 */
async function runForEach(items, task) {
    const done = [];
    const failed = [];
    for (const item of items) {
        try {
            done.push(await task(item));
        } catch (error) {
            if (error.handled) return { done, failed, stopped: true };
            failed.push({ item, error });
        }
    }
    if (failed.length) {
        showToast(tr("some_failed", { count: failed.length, name: failed[0].item.name, reason: failed[0].error.message }), "error");
    }
    return { done, failed };
}

async function trashItems(items) {
    const allowed = items.filter((item) => item.capabilities?.trash || item.capabilities?.delete);
    if (!items.length) return;
    if (!allowed.length) {
        showToast(tr("no_permission_delete"), "warning");
        return;
    }
    // 관리자는 되돌리기로 복구할 수 있어 단일 항목은 바로 옮긴다. 게스트는 복원할 수 없으므로 항상 확인한다.
    if (allowed.length > 1 || !isAdmin || allowed[0].is_dir) {
        const ok = await confirmDialog({
            title: allowed.length === 1 ? tr("confirm_trash_one") : tr("confirm_trash_many", { count: allowed.length }),
            message: tr(isAdmin ? "trash_restore_hint" : "trash_restore_guest_hint"),
            items: allowed.map((item) => item.name),
            confirmText: tr("move_to_trash"),
            danger: true,
        });
        if (!ok) return;
    }
    const { done } = await runForEach(allowed, (item) => api("/trash", { method: "POST", json: { path: item.path } }));
    if (!done.length) return;
    await refreshList();
    showToast(
        allowed.length === 1 ? tr("trashed_one", { name: allowed[0].name }) : tr("trashed_many", { count: done.length }),
        "success",
        isAdmin && done.every((d) => d.trash_name)
            ? { action: { label: tr("undo"), run: () => restoreItems(done.map((d) => d.trash_name)) } }
            : {},
    );
}

async function restoreItems(names) {
    const { done } = await runForEach(names.map((name) => ({ name })), ({ name }) => api("/trash/restore", { method: "POST", json: { name } }));
    if (done.length) showToast(tr("restored"), "success");
    refreshList();
}

async function renameItem(item) {
    if (!item) return;
    if (!item.capabilities?.rename) {
        showToast(tr("no_permission_rename"), "warning");
        return;
    }
    const renamed = await formDialog({
        title: tr("rename"),
        confirmText: tr("rename"),
        fields: [{ name: "name", label: tr("new_name"), value: item.name, required: true, selectStem: !item.is_dir, validate: validateFileName }],
        submit: async ({ name }) => {
            if (name !== item.name) await api(`/rename/${encodePath(item.path)}`, { method: "POST", json: { new_name: name } });
        },
    });
    if (!renamed || renamed.name === item.name) return;
    await refreshList();
    focusByName(renamed.name);
}

async function createFolder() {
    if (!can("mkdir")) {
        showToast(tr("no_permission_mkdir"), "warning");
        return;
    }
    const created = await formDialog({
        title: tr("create_new_folder"),
        confirmText: tr("create"),
        fields: [{ name: "name", label: tr("folder_name"), required: true, validate: validateFileName }],
        submit: ({ name }) => api(`/mkdir/${encodePath(currentPath)}`, { method: "POST", json: { name } }),
    });
    if (!created) return;
    await refreshList();
    focusByName(created.name);
}

function focusByName(name) {
    const item = listState.items.find((entry) => entry.name === name);
    if (item) focusItem(listState.items.indexOf(item));
}

async function unzipItem(item) {
    if (!(await confirmDialog({ title: tr("confirm_unzip"), message: item.name, confirmText: tr("unzip") }))) return;
    await api(`/unzip/${encodePath(item.path)}`, { method: "POST" });
    showToast(tr("unzipped"), "success");
    refreshList();
}

/* ---------- 이동 / 복사: 폴더를 옮겨 다녀도 유지되는 클립보드 ---------- */
const CLIP_KEY = "ws_file_clipboard";

function fileClipboard() {
    const clip = store.json("sessionStorage", CLIP_KEY);
    return clip?.items?.length ? clip : null;
}

function setClipboard(action) {
    const need = action === "cut" ? "move" : "copy";
    const items = targetItems().filter((item) => item.capabilities?.[need]);
    if (!items.length) return;
    store.set("sessionStorage", CLIP_KEY, JSON.stringify({ action, items: items.map(({ path, name }) => ({ path, name })) }));
    clearSelection();
    markCutItems();
    updateClipboardBar();
}

function dropClipboard() {
    store.set("sessionStorage", CLIP_KEY, null);
    markCutItems();
    updateClipboardBar();
}

function markCutItems() {
    const clip = fileClipboard();
    const cut = new Set(clip?.action === "cut" ? clip.items.map((item) => item.path) : []);
    document.querySelectorAll(".data-item").forEach((row) => row.classList.toggle("is-cut", cut.has(row.dataset.path)));
}

function updateClipboardBar() {
    const bar = document.getElementById("clipboardBar");
    if (!bar) return;
    const clip = fileClipboard();
    bar.hidden = !clip;
    if (!clip) return;
    const params = { count: clip.items.length, name: clip.items[0].name };
    const one = clip.items.length === 1;
    document.getElementById("clipboardText").textContent = tr(clip.action === "cut" ? (one ? "clip_cut_one" : "clip_cut_many") : one ? "clip_copy_one" : "clip_copy_many", params);
    document.getElementById("pasteBtn").disabled = !can("write");
}

async function moveOrCopy(action, items, folder) {
    const endpoint = action === "cut" ? "/move" : "/copy";
    const { done, stopped } = await runForEach(items, (item) => {
        const inside = folder === item.path || folder.startsWith(`${item.path}/`);
        if (inside) throw new ApiError(tr("cannot_move_into_self"));
        return api(endpoint, { method: "POST", json: { source: item.path, destination: joinPath(folder, item.name) } });
    });
    if (done.length) {
        showToast(tr(action === "cut" ? "moved_count" : "copied_count", { count: done.length, folder: folder ? baseName(folder) : tr("home") }), "success");
    }
    await refreshList();
    return !stopped;
}

async function pasteItems() {
    const clip = fileClipboard();
    if (!clip) return;
    if (!can("write")) {
        showToast(tr("no_permission_paste"), "warning");
        return;
    }
    const parentOf = (path) => path.split("/").slice(0, -1).join("/");
    if (clip.action === "cut" && clip.items.every((item) => parentOf(item.path) === currentPath)) {
        showToast(tr("already_here"), "info");
        return;
    }
    await withBusy(document.getElementById("pasteBtn"), async () => {
        if (await moveOrCopy(clip.action, clip.items, currentPath)) dropClipboard();
    });
}

/* 끌어서 이동(마우스) */
let dragItems = null;

function initDragMove(list) {
    const folderRow = (event) => {
        const row = event.target.closest(".data-item");
        const item = itemOf(row);
        return dragItems && item?.is_dir && !dragItems.some((d) => d.path === item.path) ? { row, item } : null;
    };
    list.addEventListener("dragstart", (event) => {
        const item = itemOf(event.target);
        if (!item?.capabilities?.move) return;
        dragItems = selectedFiles.has(item.path) ? [...selectedFiles.values()].filter((i) => i.capabilities?.move) : [item];
        event.dataTransfer.setData("text/plain", dragItems.map((i) => i.name).join("\n"));
        event.dataTransfer.effectAllowed = "move";
        dragItems.forEach((i) => rowOf(i)?.classList.add("dragging"));
    });
    list.addEventListener("dragover", (event) => {
        const target = folderRow(event);
        list.querySelectorAll(".drop-target").forEach((row) => row !== target?.row && row.classList.remove("drop-target"));
        if (!target) return;
        event.preventDefault();
        event.dataTransfer.dropEffect = "move";
        target.row.classList.add("drop-target");
    });
    list.addEventListener("drop", (event) => {
        const target = folderRow(event);
        if (!target) return;
        event.preventDefault();
        moveOrCopy("cut", dragItems, target.item.path);
    });
    list.addEventListener("dragend", () => {
        dragItems = null;
        list.querySelectorAll(".dragging, .drop-target").forEach((row) => row.classList.remove("dragging", "drop-target"));
    });
}

/* ---------- 열기 ---------- */
function openItem(item) {
    const ext = (item.ext || "").toLowerCase();
    if (item.is_dir) location.href = `/browse/${encodePath(item.path)}`;
    else if (item.type === "video") playVideo(item);
    else if (item.type === "audio") openAudioPlayer(item);
    else if (item.type === "image") openGallery(item);
    else if (ext === ".pdf") openPdf(item);
    else if (item.type === "text") openEditor(item);
    else if ([".docx", ".xlsx", ".xls", ".pptx", ".csv", ".json"].includes(ext)) openDocumentPreview(item);
    else downloadItem(item.path, false);
}

/* ---------- 항목 메뉴 ---------- */
let ctxTarget = null;
let ctxReturnFocus = null;

const CTX_ACTIONS = {
    open: { run: (item) => openItem(item) },
    reveal: { show: () => listState.scope === "all", run: (item) => {
        const parent = item.path.split("/").slice(0, -1).join("/");
        location.href = `/browse/${encodePath(parent)}`;
    } },
    download: { show: (item, caps) => caps.read !== false, run: () => downloadItem(ctxTarget.path, ctxTarget.type === 'folder') },
    zipPreview: { show: (item) => item.ext === ".zip", run: (item) => openZipPreview(item) },
    copy: { show: (item, caps) => caps.copy, run: () => setClipboard("copy") },
    cut: { show: (item, caps) => caps.move, run: () => setClipboard("cut") },
    rename: { show: (item, caps) => caps.rename, run: (item) => renameItem(item) },
    share: { run: (item) => openShareModal(item.path) },
    bookmark: { run: (item) => addBookmark(item.path, item.name) },
    tag: { show: (item, caps) => caps.write, run: (item) => openTagModal(item.path, item.name) },
    memo: { show: (item, caps) => caps.write, run: (item) => openMemoModal(item.path, item.name) },
    versions: { show: (item) => !item.is_dir, run: (item) => openVersionsModal(item.path, item.name) },
    unzip: { show: (item, caps) => caps.unzip, run: (item) => unzipItem(item) },
    encrypt: { show: (item, caps) => !item.is_dir && caps.write && !item.name.endsWith(".enc"), run: (item) => cryptFile(item, "encrypt") },
    decrypt: { show: (item, caps) => !item.is_dir && caps.write && item.name.endsWith(".enc"), run: (item) => cryptFile(item, "decrypt") },
    info: { run: (item) => showFileInfo(item.path) },
    trash: { show: (item, caps) => caps.trash || caps.delete, run: (item) => trashItems([item]) },
};

let ctxScrollY = 0;

function openCtx(item, { x, y, anchor }) {
    const menu = document.getElementById("ctxMenu");
    ctxTarget = { ...item, type: item.is_dir ? "folder" : item.type };
    ctxReturnFocus = anchor || rowOf(item)?.querySelector(".file-info");
    document.getElementById("ctxTitle").textContent = item.name;
    menu.querySelectorAll("[data-ctx]").forEach((button) => {
        const { show } = CTX_ACTIONS[button.dataset.ctx];
        button.hidden = show ? !show(item, item.capabilities || {}) : false;
    });
    // 숨은 항목 때문에 구분선이 겹치거나 끝에 남지 않게 정리
    let previous = null;
    menu.querySelectorAll("[data-ctx]:not([hidden]), .ctx-divider").forEach((el) => {
        if (!el.matches(".ctx-divider")) previous = el;
        else {
            el.hidden = !previous || previous.matches(".ctx-divider");
            if (!el.hidden) previous = el;
        }
    });
    if (previous?.matches(".ctx-divider")) previous.hidden = true;
    menu.classList.add("open");
    ctxScrollY = scrollY;
    if (anchor) {
        const r = anchor.getBoundingClientRect();
        x = r.right - menu.offsetWidth;
        y = r.bottom + 4;
        if (y + menu.offsetHeight > innerHeight - 8) y = r.top - menu.offsetHeight - 4;
    }
    menu.style.left = `${Math.max(8, Math.min(x, innerWidth - menu.offsetWidth - 8))}px`;
    menu.style.top = `${Math.max(8, Math.min(y, innerHeight - menu.offsetHeight - 8))}px`;
    menu.querySelector("[data-ctx]:not([hidden])").focus({ preventScroll: true });
}

function closeCtx(restoreFocus = false) {
    const menu = document.getElementById("ctxMenu");
    if (!menu?.classList.contains("open")) return false;
    menu.classList.remove("open");
    if (restoreFocus) ctxReturnFocus?.focus({ preventScroll: true });
    return true;
}

function handleCtx(action) {
    closeCtx(true);
    if (ctxTarget) CTX_ACTIONS[action].run(listState.items.find((item) => item.path === ctxTarget.path) || ctxTarget);
}

function initContextMenu(list) {
    const menu = document.getElementById("ctxMenu");
    menu.addEventListener("click", (event) => {
        const button = event.target.closest("[data-ctx]");
        if (button) handleCtx(button.dataset.ctx);
    });
    menu.addEventListener("keydown", (event) => {
        const buttons = [...menu.querySelectorAll("[data-ctx]:not([hidden])")];
        const at = buttons.indexOf(document.activeElement);
        const move = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: buttons.length - 1 }[event.key];
        if (move !== undefined) {
            event.preventDefault();
            buttons[(move + buttons.length) % buttons.length].focus();
        } else if (event.key === "Escape" || event.key === "Tab") {
            event.preventDefault();
            closeCtx(true);
        }
        event.stopPropagation();
    });
    menu.addEventListener("contextmenu", (event) => event.preventDefault());
    list.addEventListener("contextmenu", (event) => {
        const item = itemOf(event.target);
        if (!item) return;
        event.preventDefault();
        // 키보드(Shift+F10 / 메뉴 키)로 열면 좌표가 0이므로 행 버튼에 붙인다
        const byKeyboard = event.button !== 2 && event.clientX === 0;
        openCtx(item, byKeyboard ? { anchor: rowOf(item).querySelector('[data-file-action="menu"]') } : { x: event.clientX, y: event.clientY });
    });
    document.addEventListener("pointerdown", (event) => {
        if (!menu.contains(event.target)) closeCtx();
    });
    window.addEventListener("resize", () => closeCtx());
    // 여는 순간 남아 있던 관성 스크롤 한두 프레임으로는 닫지 않는다
    window.addEventListener("scroll", () => {
        if (Math.abs(scrollY - ctxScrollY) > 24) closeCtx();
    }, { passive: true });
}

/* ---------- 키보드 ---------- */
function focusItem(index) {
    const links = document.querySelectorAll("#fileList .file-info");
    if (!links.length) return;
    // 상위 폴더 행도 이동 대상에 넣는다
    const offset = links.length - listState.items.length;
    const at = Math.max(0, Math.min(index + offset, links.length - 1));
    activeIndex = at - offset;
    links[at].focus({ preventScroll: true });
    links[at].closest(".file-item").scrollIntoView({ block: "nearest" });
}

function gridColumns() {
    const list = document.getElementById("fileList");
    if (!document.getElementById("fileContainer").classList.contains("grid-view")) return 1;
    return getComputedStyle(list).gridTemplateColumns.split(" ").length;
}

function onKeydown(event) {
    if (event.isComposing || event.defaultPrevented) return;
    if (topDialog() || document.getElementById("ctxMenu").classList.contains("open")) return;
    const target = event.target;
    const typing = target.matches?.("input:not([type=checkbox]), textarea, select, [contenteditable]");

    if (event.key === "Escape") {
        if (target.id === "searchInput" && clearSearch()) return;
        if (selectedFiles.size) clearSelection();
        else if (typing) target.blur();
        return;
    }
    if (target.id === "searchInput" && event.key === "ArrowDown") {
        event.preventDefault();
        focusItem(0);
        return;
    }
    if (typing) return;

    const key = event.key.length === 1 ? event.key.toLowerCase() : event.key;
    const mod = event.ctrlKey || event.metaKey;
    const run = (fn) => {
        event.preventDefault();
        fn();
    };

    if (mod && !event.altKey && !event.shiftKey) {
        if (key === "a") run(selectAllItems);
        // 화면의 글자를 드래그해 복사하는 동작은 막지 않는다
        else if (key === "c" && targetItems().length && !String(getSelection())) run(() => setClipboard("copy"));
        else if (key === "x" && targetItems().length) run(() => setClipboard("cut"));
        else if (key === "v" && fileClipboard()) run(pasteItems);
        return;
    }
    if (mod || event.altKey) return;

    const inList = !!target.closest?.("#fileList") || target === document.body;
    const focused = itemOf(document.activeElement);
    const step = gridColumns();
    const current = document.activeElement?.closest?.(".parent-folder") ? -1 : focused ? listState.items.indexOf(focused) : activeIndex;
    const start = focused || document.activeElement?.closest?.(".parent-folder") ? current : null;

    if (inList && ["ArrowDown", "ArrowUp"].includes(event.key)) {
        run(() => focusItem(start === null ? Math.max(0, current) : start + (event.key === "ArrowDown" ? step : -step)));
    } else if (inList && step > 1 && ["ArrowLeft", "ArrowRight"].includes(event.key)) {
        run(() => focusItem(start === null ? Math.max(0, current) : start + (event.key === "ArrowRight" ? 1 : -1)));
    } else if (event.key === " " && focused && target.matches(".file-info")) {
        run(() => {
            toggleBatch(focused, !selectedFiles.has(focused.path));
            updateBatchUI();
        });
    } else if (event.key === "Delete" && targetItems().length) {
        run(() => trashItems(targetItems()));
    } else if (event.key === "F2" && targetItems().length === 1) {
        run(() => renameItem(targetItems()[0]));
    } else if (key === "/") {
        run(() => document.getElementById("searchInput").focus());
    } else if (key === "?") {
        run(() => openModal("helpModal"));
    } else if (key === "g") {
        run(toggleView);
    } else if (key === "d") {
        run(toggleTheme);
    } else if (key === "n" && can("mkdir")) {
        run(createFolder);
    } else if (key === "u" && can("upload")) {
        run(() => document.getElementById("fileInput")?.click());
    }
}

/* ---------- 폴더 탭(이 브라우저 창 안에서만 유지) ---------- */
let tabs = [];
let activeTabId = 0;

function tabTitle(path) {
    return path ? baseName(path) : tr("home");
}

function initTabs() {
    const saved = store.json("sessionStorage", "webshare_tabs");
    activeTabId = Number(store.get("sessionStorage", "webshare_active_tab"));
    tabs = Array.isArray(saved) ? saved.filter((tab) => tab && typeof tab.path === "string") : [];
    const active = tabs.find((tab) => tab.id === activeTabId);
    if (active) active.path = currentPath;
    else {
        activeTabId = Date.now();
        tabs = [{ id: activeTabId, path: currentPath }];
    }
    saveTabs();
}

function saveTabs() {
    store.set("sessionStorage", "webshare_tabs", JSON.stringify(tabs));
    store.set("sessionStorage", "webshare_active_tab", String(activeTabId));
    renderTabs();
}

function createNewTab() {
    const tab = { id: Date.now(), path: "" };
    tabs.push(tab);
    switchTab(tab.id);
}

function closeTab(id) {
    const index = tabs.findIndex((tab) => tab.id === id);
    if (index < 0 || tabs.length < 2) return;
    tabs.splice(index, 1);
    if (id === activeTabId) switchTab(tabs[Math.min(index, tabs.length - 1)].id);
    else saveTabs();
}

function switchTab(id) {
    const tab = tabs.find((entry) => entry.id === id);
    if (!tab) return;
    activeTabId = id;
    saveTabs();
    if (tab.path !== currentPath) location.href = `/browse/${encodePath(tab.path)}`;
}

function renderTabs() {
    const bar = document.getElementById("tabBar");
    if (!bar) return;
    bar.hidden = tabs.length < 2;
    setHtml(bar, html`${tabs.map((tab) => html`<span class="tab ${tab.id === activeTabId ? "active" : ""}"><button type="button" class="tab-open" data-tab-open="${tab.id}" title="/${tab.path}" ${tab.id === activeTabId ? html`aria-current="page"` : ""}>${tabTitle(tab.path)}</button><button type="button" class="btn-icon" data-tab-close="${tab.id}" aria-label="${tr("close_tab", { name: tabTitle(tab.path) })}">${icon("xmark")}</button></span>`)}`);
}

/* Go 백엔드 셸: 요청별 경로가 정적 셸에 없으므로 경로 표시와 ZIP 링크를 여기서 채운다 */
function fillGoShellPath() {
    if (window.WS_BACKEND !== "go" || !currentPath) return;
    const parts = currentPath.split("/");
    const crumb = document.getElementById("wsBreadcrumb");
    const nodes = parts.map((part, i) => (i < parts.length - 1
        ? html`<i class="fa-solid fa-chevron-right separator" aria-hidden="true"></i><a href="/browse/${encodePath(parts.slice(0, i + 1).join("/"))}">${part}</a>`
        : html`<i class="fa-solid fa-chevron-right separator" aria-hidden="true"></i><span class="current" aria-current="page">${part}</span>`));
    setHtml(crumb, html`<a href="/browse/">${icon("house")}${tr("home")}</a>${nodes}`);
    const zip = document.getElementById("wsZipLink");
    if (zip) {
        zip.href = `/zip/${encodePath(currentPath)}`;
        zip.hidden = false;
    }
    document.title = `${baseName(currentPath)} - WebShare Pro`;
    document.getElementById("pageTitle").textContent = baseName(currentPath);
}

/* ---------- 시작 ---------- */
document.addEventListener("DOMContentLoaded", () => {
    const list = document.getElementById("fileList");
    if (!list) return;

    fillGoShellPath();
    initTabs();
    updateSortUi();
    applyView(store.get("localStorage", "view"));
    applyDirectoryCapabilities(window.CURRENT_CAPABILITIES);
    initContextMenu(list);
    initDragMove(list);

    list.addEventListener("click", (event) => {
        if (event.target.closest("[data-retry-list]")) return void fetchList();
        const scopeTo = event.target.closest("[data-scope-to]");
        if (scopeTo) return void setScope(scopeTo.dataset.scopeTo);
        const control = event.target.closest("[data-file-action]");
        const item = itemOf(control);
        if (!item) return undefined;
        const action = control.dataset.fileAction;
        if (action === "toggle-batch") {
            toggleBatch(item, control.checked);
            updateBatchUI();
        } else if (action === "download") downloadItem(item.path, item.is_dir);
        else if (action === "edit") openEditor(item);
        else if (action === "menu") openCtx(item, { anchor: control });
        else if (action === "open" && !item.is_dir && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
            // 폴더와 새 탭 열기(Ctrl/⌘/Shift+클릭)는 링크 기본 동작에 맡긴다
            event.preventDefault();
            openItem(item);
        }
        return undefined;
    });
    list.addEventListener("focusin", (event) => {
        const item = itemOf(event.target);
        if (item) activeIndex = listState.items.indexOf(item);
    });

    document.addEventListener("keydown", onKeydown);

    const search = document.getElementById("searchInput");
    // 한글은 마지막 글자가 조합 중으로 남으므로 조합 여부와 무관하게 검색한다
    search.addEventListener("input", () => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(runSearch, 250);
    });
    document.getElementById("scopeBar").addEventListener("click", (event) => {
        const button = event.target.closest("[data-scope]");
        if (button) setScope(button.dataset.scope);
    });
    document.getElementById("sortBy").addEventListener("change", (event) => setSort(event.target.value, DEFAULT_ORDER[event.target.value]));
    document.getElementById("sortOrderBtn").addEventListener("click", () => setSort(listState.sortBy, listState.sortOrder === "asc" ? "desc" : "asc"));
    document.getElementById("viewBtn").addEventListener("click", toggleView);
    document.getElementById("newTabBtn").addEventListener("click", createNewTab);
    document.getElementById("loadMoreBtn").addEventListener("click", () => fetchList({ append: true }));
    document.getElementById("tabBar").addEventListener("click", (event) => {
        const open = event.target.closest("[data-tab-open]");
        const close = event.target.closest("[data-tab-close]");
        if (open) switchTab(Number(open.dataset.tabOpen));
        if (close) closeTab(Number(close.dataset.tabClose));
    });
    document.getElementById("batchBar").addEventListener("click", (event) => {
        const button = event.target.closest("[data-batch]");
        if (!button) return;
        ({
            "select-all": selectAllItems,
            download: batchDownload,
            copy: () => setClipboard("copy"),
            cut: () => setClipboard("cut"),
            trash: () => trashItems(targetItems()),
            clear: clearSelection,
        })[button.dataset.batch]();
    });
    document.getElementById("pasteBtn").addEventListener("click", pasteItems);
    document.getElementById("clearClipboardBtn").addEventListener("click", dropClipboard);

    // 뒤로 가기 캐시에서 돌아오면 목록이 오래됐을 수 있다
    window.addEventListener("pageshow", (event) => {
        if (event.persisted) refreshList();
    });

    fetchList();
    updateStorage();
});
