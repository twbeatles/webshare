/* 업로드: 청크 API(시작 → 조각 → 완료)로 파일마다 진행률, 취소, 재시도, 실패 이유를 보여준다.
   청크 API는 두 백엔드 모두 하위 폴더 생성과 이름 충돌 처리를 지원한다. */
"use strict";

window.WebShareUpload = (() => {
    const CHUNK_SIZE = 10 * 1024 * 1024;
    const PARALLEL = 3; // 서버 상한은 사용자당 동시 세션 5개
    const RETRIES = 3;

    /* 항목 상태: queued | sending | done | failed | cancelled */
    let queue = [];
    let active = 0;
    let lastTick = { time: 0, bytes: 0, speed: 0 };
    let guard = true;
    let announced = true;

    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const pending = () => queue.filter((job) => job.state === "queued" || job.state === "sending");
    const cancelled = () => Object.assign(new Error("cancelled"), { name: "AbortError" });

    /* fetch는 업로드 진행률을 주지 않아 조각 전송만 XHR을 쓴다 */
    function sendChunk(job, index, blob) {
        return new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            job.xhr = xhr;
            xhr.open("POST", `/upload/chunk/${job.sessionId}`);
            xhr.setRequestHeader("X-CSRF-Token", getCsrfToken());
            xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
            xhr.upload.onprogress = (event) => {
                job.sent = Math.min(job.file.size, index * CHUNK_SIZE + event.loaded);
                scheduleRender();
            };
            xhr.onload = () => {
                let data = {};
                try {
                    data = JSON.parse(xhr.responseText);
                } catch (_) {
                    /* 아래에서 상태 코드로 처리 */
                }
                if (xhr.status === 401) reject(sessionExpiredError());
                else if (xhr.status >= 200 && xhr.status < 300 && data.success !== false) resolve(data);
                else reject(new ApiError(data.error || tr("server_error", { status: xhr.status }), xhr.status));
            };
            xhr.onerror = () => reject(new ApiError(tr("network_error")));
            xhr.onabort = () => reject(cancelled());
            const form = new FormData();
            form.append("index", String(index));
            form.append("chunk", blob);
            xhr.send(form);
        });
    }

    async function sendChunkWithRetry(job, index) {
        const blob = job.file.slice(index * CHUNK_SIZE, (index + 1) * CHUNK_SIZE);
        for (let attempt = 0; ; attempt += 1) {
            if (job.state !== "sending") throw cancelled();
            try {
                return await sendChunk(job, index, blob);
            } catch (error) {
                // 네트워크 단절과 서버 과부하만 재시도한다. 권한/용량 오류는 다시 보내도 같다.
                const transient = error instanceof ApiError && (error.status === 0 || error.status === 502 || error.status === 503);
                if (!transient || attempt >= RETRIES) throw error;
                await sleep(500 * 2 ** attempt);
            }
        }
    }

    function cancelSession(job, keepalive = false) {
        if (!job.sessionId) return;
        const id = job.sessionId;
        job.sessionId = "";
        api(`/upload/chunk/${id}/cancel`, { method: "POST", json: {}, keepalive }).catch(() => {});
    }

    async function runJob(job) {
        job.state = "sending";
        job.sent = 0;
        job.error = "";
        scheduleRender();
        try {
            const total = Math.ceil(job.file.size / CHUNK_SIZE);
            const init = await api("/upload/chunk/init", {
                method: "POST",
                json: { filename: job.file.name, total_size: job.file.size, path: job.folder, chunk_size: CHUNK_SIZE, total_chunks: total },
            });
            job.sessionId = init.session_id;
            for (let index = 0; index < total; index += 1) await sendChunkWithRetry(job, index);
            if (job.state !== "sending") throw cancelled();
            const result = await api(`/upload/chunk/${job.sessionId}/complete`, { method: "POST", json: {} });
            job.sessionId = "";
            job.sent = job.file.size;
            job.state = "done";
            // 서버가 겹치는 이름을 바꿔 저장했으면 알려준다
            if (result.filename && result.filename !== job.file.name) job.savedAs = result.filename;
        } catch (error) {
            if (job.state !== "cancelled") {
                job.state = "failed";
                job.error = error.message;
            }
            cancelSession(job);
        }
        job.xhr = null;
    }

    function pump() {
        while (active < PARALLEL) {
            const job = queue.find((entry) => entry.state === "queued");
            if (!job) break;
            active += 1;
            runJob(job).finally(() => {
                active -= 1;
                scheduleRender();
                pump();
            });
        }
        if (!active && !pending().length && !announced) finish();
    }

    function finish() {
        announced = true;
        render();
        const done = queue.filter((job) => job.state === "done").length;
        const failed = queue.filter((job) => job.state === "failed").length;
        if (failed) showToast(tr("upload_finished_with_errors", { done, failed }), "error");
        else if (done) showToast(tr("upload_finished", { count: done }), "success");
        if (done) refreshList();
    }

    /* entries: [{ file, folder }] — folder는 현재 폴더 기준 상대 경로 */
    function add(entries) {
        if (!entries.length) return;
        if (!can("upload")) {
            showToast(tr("no_permission_upload"), "warning");
            return;
        }
        if (!pending().length) {
            queue = queue.filter((job) => job.state === "failed");
            lastTick = { time: performance.now(), bytes: 0, speed: 0 };
        }
        for (const { file, folder } of entries) {
            queue.push({ id: crypto.getRandomValues(new Uint32Array(1))[0], file, folder: joinPath(currentPath, folder), relative: joinPath(folder, file.name), state: "queued", sent: 0, error: "", savedAs: "", sessionId: "" });
        }
        announced = false;
        const tray = document.getElementById("uploadTray");
        tray.hidden = false;
        tray.classList.remove("collapsed");
        document.getElementById("collapseUploadBtn").setAttribute("aria-expanded", "true");
        document.getElementById("uploadItems").replaceChildren();
        render();
        pump();
    }

    function cancel(job) {
        if (job.state !== "queued" && job.state !== "sending") return;
        job.state = "cancelled";
        job.xhr?.abort();
        cancelSession(job);
        render();
        pump();
    }

    function retry(job) {
        job.state = "queued";
        announced = false;
        render();
        pump();
    }

    async function close() {
        const left = pending();
        if (left.length) {
            const ok = await confirmDialog({ title: tr("confirm_cancel_upload"), message: tr("confirm_cancel_upload_desc", { count: left.length }), confirmText: tr("cancel_upload"), danger: true });
            if (!ok) return;
            const finished = queue.some((job) => job.state === "done");
            announced = true;
            pending().forEach(cancel);
            if (finished) refreshList();
        }
        queue = [];
        document.getElementById("uploadTray").hidden = true;
        document.getElementById("uploadItems").replaceChildren();
    }

    /* ---------- 화면 ---------- */
    let frame = 0;
    function scheduleRender() {
        frame ||= requestAnimationFrame(render);
    }

    function describe(job) {
        const size = fmtBytes(job.file.size);
        if (job.state === "queued") return `${size} · ${tr("upload_waiting")}`;
        if (job.state === "sending") return `${fmtBytes(job.sent)} / ${size}`;
        if (job.state === "failed") return job.error;
        if (job.state === "cancelled") return tr("cancelled");
        return job.savedAs ? tr("upload_saved_as", { name: job.savedAs }) : size;
    }

    const STATE_ICON = { queued: "clock", sending: "arrow-up", done: "circle-check", failed: "circle-exclamation", cancelled: "ban" };

    function renderItem(job, list) {
        let row = list.querySelector(`[data-job="${job.id}"]`);
        if (!row) {
            row = document.createElement("li");
            row.dataset.job = String(job.id);
            list.appendChild(row);
        }
        if (row.dataset.state !== job.state) {
            row.dataset.state = job.state;
            row.className = `upload-item ${job.state}`;
            const isPending = job.state === "queued" || job.state === "sending";
            const button = isPending
                ? html`<button type="button" class="btn-icon" data-upload="cancel" aria-label="${tr("cancel_named", { name: job.file.name })}" title="${tr("cancel")}">${icon("xmark")}</button>`
                : job.state === "failed" || job.state === "cancelled"
                    ? html`<button type="button" class="btn-icon" data-upload="retry" aria-label="${tr("retry_named", { name: job.file.name })}" title="${tr("retry")}">${icon("rotate-right")}</button>`
                    : html`<span></span>`;
            setHtml(row, html`${icon(STATE_ICON[job.state])}<span class="file-info"><span class="file-name" title="${job.relative}">${job.relative}</span><span class="file-meta"></span></span>${button}`);
        }
        row.querySelector(".file-meta").textContent = describe(job);
    }

    function render() {
        cancelAnimationFrame(frame);
        frame = 0;
        const list = document.getElementById("uploadItems");
        if (!list || !queue.length) return;
        // 수천 개를 올려도 화면은 진행 중/실패를 먼저, 최대 200줄만 그린다
        const order = { sending: 0, failed: 1, queued: 2, done: 3, cancelled: 4 };
        const visible = queue.length <= 200 ? queue : [...queue].sort((a, b) => order[a.state] - order[b.state]).slice(0, 200);
        const keep = new Set(visible.map((job) => String(job.id)));
        [...list.children].forEach((row) => keep.has(row.dataset.job) || row.remove());
        visible.forEach((job) => renderItem(job, list));

        const counted = queue.filter((job) => job.state !== "cancelled");
        const totalBytes = counted.reduce((sum, job) => sum + job.file.size, 0);
        const sentBytes = counted.reduce((sum, job) => sum + (job.state === "done" ? job.file.size : job.state === "sending" ? job.sent : 0), 0);
        const done = counted.filter((job) => job.state === "done").length;
        const failed = counted.filter((job) => job.state === "failed").length;
        const busy = pending().length > 0;
        const percent = totalBytes ? Math.floor((sentBytes / totalBytes) * 100) : counted.length ? Math.floor((done / counted.length) * 100) : 0;

        const now = performance.now();
        if (now - lastTick.time > 1000) {
            const instant = Math.max(0, ((sentBytes - lastTick.bytes) / (now - lastTick.time)) * 1000);
            lastTick = { time: now, bytes: sentBytes, speed: lastTick.speed ? lastTick.speed * 0.6 + instant * 0.4 : instant };
        }
        document.getElementById("uploadTitle").textContent = busy
            ? tr("uploading_count", { done, total: counted.length })
            : failed
                ? tr("upload_finished_with_errors", { done, failed })
                : tr("upload_finished", { count: done });
        document.getElementById("uploadBytes").textContent = `${fmtBytes(sentBytes)} / ${fmtBytes(totalBytes)}`;
        const seconds = lastTick.speed > 0 ? (totalBytes - sentBytes) / lastTick.speed : 0;
        document.getElementById("uploadSpeed").textContent = busy && lastTick.speed > 0
            ? `${fmtBytes(lastTick.speed)}/s · ${seconds > 90 ? tr("minutes_left", { count: Math.ceil(seconds / 60) }) : tr("seconds_left", { count: Math.max(1, Math.ceil(seconds)) })}`
            : "";
        const bar = document.getElementById("uploadMeter");
        bar.setAttribute("aria-valuenow", String(percent));
        bar.firstElementChild.style.width = `${percent}%`;
    }

    /* ---------- 폴더 끌어놓기 ---------- */
    async function walkEntry(entry, folder, out) {
        if (entry.isFile) {
            out.push({ file: await new Promise((resolve, reject) => entry.file(resolve, reject)), folder });
            return;
        }
        const reader = entry.createReader();
        // readEntries는 한 번에 최대 100개만 돌려주므로 빌 때까지 반복한다
        for (;;) {
            const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
            if (!batch.length) break;
            for (const child of batch) await walkEntry(child, joinPath(folder, entry.name), out);
        }
    }

    async function addDropped(dataTransfer) {
        const entries = [...dataTransfer.items].filter((item) => item.kind === "file").map((item) => item.webkitGetAsEntry?.());
        const files = [...dataTransfer.files];
        if (!entries.length || entries.some((entry) => !entry)) {
            add(files.map((file) => ({ file, folder: "" })));
            return;
        }
        const out = [];
        try {
            for (const entry of entries) await walkEntry(entry, "", out);
        } catch (_) {
            showToast(tr("read_dropped_failed"), "error");
        }
        if (!out.length) showToast(tr("nothing_to_upload"), "warning");
        add(out);
    }

    function initDropZone() {
        const zone = document.getElementById("drop-zone");
        const hasFiles = (event) => event.dataTransfer?.types.includes("Files");
        let depth = 0;
        const hide = () => {
            depth = 0;
            zone.classList.remove("active");
        };
        window.addEventListener("dragenter", (event) => {
            if (!hasFiles(event)) return;
            depth += 1;
            if (can("upload") && !topDialog()) zone.classList.add("active");
        });
        window.addEventListener("dragleave", (event) => {
            if (hasFiles(event) && (depth -= 1) <= 0) hide();
        });
        // 대상이 아닌 곳에 놓아도 브라우저가 파일을 열어 화면을 떠나지 않게 막는다
        window.addEventListener("dragover", (event) => {
            if (!hasFiles(event)) return;
            event.preventDefault();
            event.dataTransfer.dropEffect = can("upload") && !topDialog() ? "copy" : "none";
        });
        window.addEventListener("drop", (event) => {
            if (!hasFiles(event)) return;
            event.preventDefault();
            hide();
            if (!topDialog()) addDropped(event.dataTransfer);
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        if (!document.getElementById("uploadTray")) return;
        initDropZone();
        for (const id of ["fileInput", "folderInput"]) {
            const input = document.getElementById(id);
            input?.addEventListener("change", () => {
                add([...input.files].map((file) => ({ file, folder: (file.webkitRelativePath || "").split("/").slice(0, -1).join("/") })));
                input.value = ""; // 같은 파일을 다시 골라도 change가 일어나게
            });
        }
        // 폴더 선택을 지원하지 않는 모바일 브라우저에서는 항목을 숨긴다
        const folderBtn = document.getElementById("uploadFolderBtn");
        if (folderBtn && !("webkitdirectory" in HTMLInputElement.prototype)) folderBtn.hidden = true;

        document.getElementById("uploadItems").addEventListener("click", (event) => {
            const button = event.target.closest("[data-upload]");
            if (!button) return;
            const job = queue.find((entry) => String(entry.id) === button.closest("[data-job]").dataset.job);
            if (button.dataset.upload === "cancel") cancel(job);
            else retry(job);
        });
        document.getElementById("closeUploadBtn").addEventListener("click", close);
        document.getElementById("collapseUploadBtn").addEventListener("click", (event) => {
            const collapsed = document.getElementById("uploadTray").classList.toggle("collapsed");
            event.currentTarget.setAttribute("aria-expanded", String(!collapsed));
        });
        window.addEventListener("beforeunload", (event) => {
            if (guard && pending().length) event.preventDefault();
        });
        window.addEventListener("pagehide", () => {
            pending().forEach((job) => cancelSession(job, true));
        });
    });

    return {
        add,
        releaseGuard: () => {
            guard = false;
        },
    };
})();
