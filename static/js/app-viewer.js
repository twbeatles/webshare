/* 파일 보기: 텍스트 편집기, 이미지, 동영상, 오디오, PDF, 문서, ZIP 내용 */
"use strict";

/* ---------- 텍스트 편집기 ---------- */
let editorItem = null;
let editorOriginal = "";
let editorReadOnly = false;

function editorDirty() {
    return !editorReadOnly && document.getElementById("editorContent").value !== editorOriginal;
}

function updateEditorState() {
    document.getElementById("saveBtn").disabled = !editorDirty();
    document.getElementById("editorDirty").hidden = !editorDirty();
}

function showEditorPane(preview) {
    document.getElementById("editorContent").hidden = preview;
    document.getElementById("codePreview").hidden = !preview;
    document.getElementById("previewToggle").textContent = tr(preview ? (editorReadOnly ? "view_source" : "edit") : "preview");
}

async function openEditor(item) {
    editorItem = item;
    editorReadOnly = !item.capabilities?.edit;
    const field = document.getElementById("editorContent");
    document.getElementById("editorTitle").textContent = item.name;
    document.getElementById("saveBtn").hidden = editorReadOnly;
    document.getElementById("editorReadOnly").hidden = !editorReadOnly;
    const data = await api(`/get_content/${encodePath(item.path)}`);
    field.value = data.content;
    editorOriginal = field.value; // textarea가 줄바꿈을 정규화한 뒤의 값과 비교한다
    field.readOnly = editorReadOnly;
    showEditorPane(false);
    updateEditorState();
    openModal("editorModal");
    field.focus();
    field.setSelectionRange(0, 0);
    field.scrollTop = 0;
}

async function togglePreview() {
    const pane = document.getElementById("codePreview");
    if (!pane.hidden) {
        showEditorPane(false);
        document.getElementById("editorContent").focus();
        return;
    }
    const source = document.getElementById("editorContent").value;
    const ext = (editorItem.ext || "").toLowerCase();
    const isMarkdown = ext === ".md" || ext === ".markdown";
    const libs = isMarkdown ? ["marked", "dompurify", "hljs", "hljsCss"] : ["hljs", "hljsCss"];
    // 라이브러리를 받지 못해도 원문은 보여준다
    await Promise.allSettled(libs.map(loadLib));
    if (isMarkdown && window.marked) pane.innerHTML = sanitizePreviewHtml(window.marked.parse(source));
    else setHtml(pane, html`<pre><code class="language-${ext.slice(1)}">${source}</code></pre>`);
    pane.querySelectorAll("pre code").forEach((block) => window.hljs?.highlightElement(block));
    showEditorPane(true);
}

async function saveFileContent() {
    if (!editorDirty()) return;
    const content = document.getElementById("editorContent").value;
    await withBusy(document.getElementById("saveBtn"), () => api(`/save_content/${encodePath(editorItem.path)}`, { method: "POST", json: { content } }));
    editorOriginal = content;
    updateEditorState();
    showToast(tr("saved"), "success");
    refreshList();
}

/* ---------- 이미지 ---------- */
let galleryItems = [];
let galleryIndex = 0;

function openGallery(item) {
    galleryItems = listState.items.filter((entry) => entry.type === "image");
    galleryIndex = Math.max(0, galleryItems.findIndex((entry) => entry.path === item.path));
    openModal("galleryModal");
    showGalleryImage();
}

function showGalleryImage() {
    const item = galleryItems[galleryIndex];
    const image = document.getElementById("galleryImage");
    document.getElementById("galleryError").hidden = true;
    image.hidden = false;
    // /stream은 다운로드 횟수 한도를 쓰지 않는다
    image.src = `/stream/${encodePath(item.path)}`;
    image.alt = item.name;
    document.getElementById("galleryTitle").textContent = item.name;
    document.getElementById("galleryCount").textContent = `${galleryIndex + 1} / ${galleryItems.length}`;
    document.querySelectorAll("#galleryModal .viewer-nav").forEach((button) => {
        button.hidden = galleryItems.length < 2;
    });
}

function moveGallery(step) {
    if (galleryItems.length < 2) return;
    galleryIndex = (galleryIndex + step + galleryItems.length) % galleryItems.length;
    showGalleryImage();
}

/* ---------- 동영상 ---------- */
const HLS_EXTENSIONS = [".mkv", ".avi", ".mov", ".wmv", ".flv"];
let hlsPlayer = null;
let viewerItem = null;

async function playVideo(item) {
    viewerItem = item;
    const video = document.getElementById("videoPlayer");
    document.getElementById("videoTitle").textContent = item.name;
    document.getElementById("videoError").hidden = true;
    openModal("videoPlayerModal");
    const needsHls = HLS_EXTENSIONS.includes((item.ext || "").toLowerCase()) && window.WS_HLS_ENABLED !== false && (await serverCapabilities()).hls;
    if (needsHls) {
        const source = `/stream/hls/${encodePath(item.path)}/index.m3u8`;
        await loadLib("hls").catch(() => {});
        if (!document.getElementById("videoPlayerModal").open) return;
        if (window.Hls?.isSupported()) {
            hlsPlayer = new window.Hls();
            hlsPlayer.on(window.Hls.Events.ERROR, (_event, data) => {
                if (data.fatal) document.getElementById("videoError").hidden = false;
            });
            hlsPlayer.loadSource(source);
            hlsPlayer.attachMedia(video);
        } else {
            video.src = source;
        }
    } else {
        video.src = `/stream/${encodePath(item.path)}`;
    }
    video.play().catch(() => {}); // 자동 재생이 막히면 재생 버튼으로 시작
}

function stopMedia(media) {
    hlsPlayer?.destroy();
    hlsPlayer = null;
    media.pause();
    media.removeAttribute("src");
    media.load();
}

/* ---------- 오디오 ---------- */
let audioTracks = [];
let currentTrackIndex = 0;

function openAudioPlayer(item) {
    audioTracks = listState.items.filter((entry) => entry.type === "audio");
    openModal("audioPlayerModal");
    playAudioTrack(Math.max(0, audioTracks.findIndex((entry) => entry.path === item.path)));
}

function playAudioTrack(index) {
    currentTrackIndex = (index + audioTracks.length) % audioTracks.length;
    const track = audioTracks[currentTrackIndex];
    const audio = document.getElementById("audioPlayer");
    audio.src = `/stream/${encodePath(track.path)}`;
    audio.play().catch(() => {});
    document.getElementById("audioNowPlaying").textContent = track.name;
    setHtml("audioPlaylist", html`${audioTracks.map((t, i) => html`<button type="button" class="track" data-track="${i}" ${i === currentTrackIndex ? html`aria-current="true"` : ""}>${icon(i === currentTrackIndex ? "volume-high" : "music")}<span>${t.name}</span></button>`)}`);
    document.querySelector('#audioPlaylist [aria-current="true"]')?.scrollIntoView({ block: "nearest" });
}

/* ---------- PDF / 문서 / ZIP ---------- */
function openPdf(item) {
    const url = `/stream/${encodePath(item.path)}`;
    // 모바일 브라우저 대부분은 iframe 안에서 PDF를 그리지 못한다
    if (navigator.pdfViewerEnabled === false || IS_IOS) {
        window.open(url, "_blank", "noopener");
        return;
    }
    openDocument(item, "file-pdf");
    const frame = document.createElement("iframe");
    frame.className = "doc-frame";
    frame.title = item.name;
    frame.src = url;
    const body = document.getElementById("docPreviewContent");
    body.className = "editor-body";
    body.replaceChildren(frame);
}

function openDocument(item, iconName) {
    viewerItem = item;
    document.getElementById("docPreviewTitle").textContent = item.name;
    document.getElementById("docPreviewIcon").className = `fa-solid fa-${iconName}`;
    const body = document.getElementById("docPreviewContent");
    body.className = "dialog-body doc-body";
    body.replaceChildren();
    openModal("docPreviewModal");
    return body;
}

function openDocumentPreview(item) {
    const body = openDocument(item, "file-lines");
    return loadInto("docPreviewContent", () => api(`/preview/${encodePath(item.path)}`), (d) => {
        if (d.type === "html" && d.safe_html === true) return d.content;
        body.classList.add("plain");
        body.textContent = d.content;
        return undefined;
    });
}

function openZipPreview(item) {
    openDocument(item, "file-zipper");
    return loadInto("docPreviewContent", () => api(`/api/zip_preview/${encodePath(item.path)}`), (d) => html`<p class="muted">${tr("folder_contents", { files: d.total_files, folders: d.total_folders })}</p><ul class="rows">${d.items.map((entry) => html`<li class="row-item" style="min-height:40px">${icon(entry.is_dir ? "folder" : "file", entry.is_dir ? "t-folder" : "t-file")}<div class="row-main wrap-anywhere">${entry.name}</div>${entry.is_dir ? "" : html`<span class="muted">${fmtBytes(entry.size)}</span>`}</li>`)}</ul>${d.items.length >= 500 ? html`<p class="muted">${tr("zip_first_items", { count: 500 })}</p>` : ""}`);
}

function downloadViewerItem() {
    if (viewerItem) downloadItem(viewerItem.path, false);
}

/* ---------- 서버 선택 기능 ---------- */
let capabilitiesPromise = null;

function serverCapabilities() {
    capabilitiesPromise ||= api("/api/capabilities").catch(() => ({}));
    return capabilitiesPromise;
}

/* ---------- 연결 ---------- */
document.addEventListener("DOMContentLoaded", () => {
    const editor = document.getElementById("editorModal");
    if (!editor) return;

    editor.addEventListener("input", updateEditorState);
    let confirming = false;
    editor.addEventListener("cancel", (event) => {
        if (event.target !== editor || !editorDirty()) return;
        event.preventDefault();
        if (confirming) return;
        confirming = true;
        confirmDialog({ title: tr("unsaved_changes"), message: tr("unsaved_changes_desc"), confirmText: tr("discard_changes"), danger: true }).then((ok) => {
            confirming = false;
            if (ok) editor.close();
        });
    });
    // Chrome은 연속 Esc에서 cancel 취소를 무시할 수 있어 키 입력 단계에서 먼저 받는다
    editor.addEventListener("keydown", (event) => {
        if (event.key === "Escape" && editorDirty()) {
            event.preventDefault();
            requestClose(editor);
        } else if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
            event.preventDefault();
            saveFileContent();
        }
    });
    editor.addEventListener("close", () => {
        document.getElementById("editorContent").value = editorOriginal = "";
    });
    window.addEventListener("beforeunload", (event) => {
        if (editor.open && editorDirty()) event.preventDefault();
    });

    const gallery = document.getElementById("galleryModal");
    gallery.addEventListener("keydown", (event) => {
        if (event.key === "ArrowLeft") moveGallery(-1);
        if (event.key === "ArrowRight") moveGallery(1);
    });
    let touchX = null;
    gallery.addEventListener("touchstart", (event) => {
        touchX = event.touches.length === 1 ? event.touches[0].clientX : null;
    }, { passive: true });
    gallery.addEventListener("touchend", (event) => {
        if (touchX === null || (window.visualViewport?.scale || 1) > 1.01) return;
        const delta = event.changedTouches[0].clientX - touchX;
        if (Math.abs(delta) > 60) moveGallery(delta > 0 ? -1 : 1);
    });
    const image = document.getElementById("galleryImage");
    image.addEventListener("error", () => {
        if (!image.getAttribute("src")) return;
        image.hidden = true;
        document.getElementById("galleryError").hidden = false;
    });
    gallery.addEventListener("close", () => image.removeAttribute("src"));

    // 닫은 뒤에도 소리가 계속 나거나 스트림이 이어지지 않게 한다
    const video = document.getElementById("videoPlayer");
    video.addEventListener("error", () => {
        if (video.getAttribute("src")) document.getElementById("videoError").hidden = false;
    });
    document.getElementById("videoPlayerModal").addEventListener("close", () => stopMedia(video));
    const audio = document.getElementById("audioPlayer");
    audio.addEventListener("ended", () => {
        if (currentTrackIndex < audioTracks.length - 1) playAudioTrack(currentTrackIndex + 1);
    });
    document.getElementById("audioPlayerModal").addEventListener("close", () => stopMedia(audio));
    document.getElementById("audioPlaylist").addEventListener("click", (event) => {
        const track = event.target.closest("[data-track]");
        if (track) playAudioTrack(Number(track.dataset.track));
    });
    document.getElementById("docPreviewModal").addEventListener("close", () => document.getElementById("docPreviewContent").replaceChildren());
});
