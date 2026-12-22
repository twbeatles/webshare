/* 관리자 도구. Go 백엔드에서는 감사 로그만 쓰고 나머지 메뉴는 셸에 렌더되지 않는다. */
"use strict";

/* ---------- 접속자 ---------- */
function loadActiveSessions() {
    return loadInto("sessionsList", () => api("/active_sessions"), (d) => {
        document.getElementById("sessionCount").textContent = tr("sessions_count", { count: d.count });
        if (!d.sessions.length) return emptyRows(tr("no_sessions"));
        return html`<ul class="rows">${d.sessions.map((s) => html`<li class="row-item">${icon(s.role === "admin" ? "user-shield" : "user")}<div class="row-main"><span class="row-title">${s.ip}</span><div class="row-sub"><span>${tr(s.role === "admin" ? "admin" : "guest")}</span><span>${s.idle_minutes < 1 ? tr("active_now") : tr("active_minutes_ago", { count: Math.round(s.idle_minutes) })}</span></div></div></li>`)}</ul>`;
    });
}

/* ---------- 접속 대시보드 ---------- */
function loadAccessDashboard() {
    return loadInto("accessDashboardContent", () => api("/api/access_dashboard"), (d) => {
        const actions = Object.entries(d.action_stats || {}).sort((a, b) => b[1] - a[1]);
        return html`<section><h2 class="section-title">${tr("blocked_ips")}</h2>${d.blocked_ips?.length ? html`<ul class="rows">${d.blocked_ips.map((b) => html`<li class="row-item">${icon("ban")}<div class="row-main"><span class="row-title">${b.ip}</span></div><button type="button" class="btn btn-outline btn-sm" data-admin="unblock" data-ip="${b.ip}">${tr("unblock")}</button></li>`)}</ul>` : html`<p class="muted">${tr("no_blocked_ips")}</p>`}</section>
            <section><h2 class="section-title">${tr("activity_stats")}</h2>${actions.length ? html`<dl class="kv">${actions.map(([name, count]) => html`<dt>${name}</dt><dd>${Number(count).toLocaleString()}</dd>`)}</dl>` : html`<p class="muted">${tr("no_data")}</p>`}</section>
            <section><h2 class="section-title">${tr("recent_access_logs")}</h2>${d.recent_logs?.length ? html`<ul class="rows">${d.recent_logs.map((log) => html`<li class="row-item" style="min-height:44px"><div class="row-main"><span class="row-title">${log.action}</span><div class="row-sub"><span>${log.ip}</span><span>${fmtDate(log.time)}</span></div></div></li>`)}</ul>` : html`<p class="muted">${tr("no_data")}</p>`}</section>`;
    });
}

/* ---------- 시스템 모니터링 ---------- */
function loadSystemStats() {
    return loadInto("systemStatsContent", () => api("/api/system_stats"), (d) => html`${meter("CPU", `${d.cpu.percent}%`, d.cpu.percent)}${meter(tr("memory"), `${d.memory.used_gb} / ${d.memory.total_gb} GB (${d.memory.percent}%)`, d.memory.percent)}${d.disk.error ? "" : meter(tr("disk_usage"), `${d.disk.used_gb} / ${d.disk.total_gb} GB (${d.disk.percent}%)`, d.disk.percent)}<dl class="kv"><dt>${tr("system_uptime")}</dt><dd>${d.uptime}</dd><dt>${tr("updated_at")}</dt><dd>${fmtDate(d.timestamp)}</dd></dl>`);
}

/* ---------- 감사 로그 ---------- */
let auditPage = 1;

function openAuditLog() {
    auditPage = 1;
    openModal("auditLogModal");
    return loadAuditLog();
}

function loadAuditLog(page = auditPage) {
    auditPage = Math.max(1, page);
    return loadInto("auditLogList", () => api(`/api/audit_log?page=${auditPage}&per_page=50`), (d) => {
        const pages = Number(d.total_pages || 1);
        document.getElementById("auditPager").hidden = pages < 2;
        document.getElementById("auditPageText").textContent = `${auditPage} / ${pages}`;
        document.getElementById("auditPrev").disabled = auditPage <= 1;
        document.getElementById("auditNext").disabled = auditPage >= pages;
        if (!d.logs?.length) return emptyRows(tr("no_audit_logs"));
        return html`<ul class="rows">${d.logs.map((log) => html`<li class="row-item"><div class="row-main"><span class="row-title">${log.action}${log.target ? ` · ${log.target}` : ""}</span><div class="row-sub"><span>${String(log.timestamp).replace("T", " ").slice(0, 19)}</span><span>${log.user}</span>${log.ip ? html`<span>${log.ip}</span>` : ""}${log.details ? html`<span class="wrap-anywhere">${log.details}</span>` : ""}</div></div></li>`)}</ul>`;
    });
}

/* ---------- 중복 파일 ---------- */
let duplicateTimer = 0;

function openDuplicatesModal() {
    openModal("duplicatesModal");
    return pollDuplicates();
}

async function startDuplicateScan() {
    await api("/api/duplicates/scan", { method: "POST", json: { min_size: 1024 } });
    document.getElementById("duplicatesList").replaceChildren();
    return pollDuplicates();
}

async function cancelDuplicateScan() {
    await api("/api/duplicates/cancel", { method: "POST", json: {} });
    return pollDuplicates();
}

async function pollDuplicates() {
    clearTimeout(duplicateTimer);
    const d = await api("/api/duplicates");
    document.getElementById("startScanBtn").hidden = d.running;
    document.getElementById("cancelScanBtn").hidden = !d.running;
    const status = document.getElementById("duplicateProgress");
    if (d.running) {
        status.textContent = d.total ? tr("scan_running", { progress: d.progress, total: d.total }) : tr("scan_preparing");
        // 대화상자를 닫으면 조회를 멈춘다. 스캔은 서버에서 계속된다.
        if (document.getElementById("duplicatesModal").open) duplicateTimer = setTimeout(pollDuplicates, 1000);
        return;
    }
    status.textContent = d.cancelled ? tr("scan_cancelled") : d.last_scan ? tr("scan_done", { count: d.results.length }) : tr("scan_hint");
    renderDuplicates(d.results || [], !!d.last_scan);
}

function renderDuplicates(groups, scanned) {
    setHtml("duplicatesList", groups.length
        ? html`${groups.map((group, index) => {
            const files = Array.isArray(group) ? group : group.files || [];
            return html`<fieldset class="dup-group"><legend class="section-title">${tr("duplicate_group", { index: index + 1, count: files.length, size: fmtBytes(group.size || files[0]?.size) })}</legend>${files.map((file) => html`<label class="check-label"><input type="checkbox" class="duplicate-check" data-path="${file.path}"><span>${file.path}</span></label>`)}</fieldset>`;
        })}`
        : scanned ? emptyRows(tr("no_duplicates")) : "");
    updateDuplicateSelection();
}

/* 그룹마다 첫 파일만 남기고 고른다. 자동으로 선택해 두지는 않는다. */
function selectDuplicateCopies() {
    document.querySelectorAll(".dup-group").forEach((group) => {
        group.querySelectorAll(".duplicate-check").forEach((box, index) => {
            box.checked = index > 0;
        });
    });
    updateDuplicateSelection();
}

function updateDuplicateSelection() {
    const count = document.querySelectorAll(".duplicate-check:checked").length;
    document.getElementById("deleteDuplicatesBtn").disabled = !count;
    document.getElementById("selectCopiesBtn").hidden = !document.querySelector(".duplicate-check");
}

async function deleteSelectedDuplicates() {
    const files = [...document.querySelectorAll(".duplicate-check:checked")].map((box) => box.dataset.path);
    if (!files.length) return;
    const wholeGroup = [...document.querySelectorAll(".dup-group")].some((group) => !group.querySelector(".duplicate-check:not(:checked)"));
    const ok = await confirmDialog({
        title: tr("confirm_trash_many", { count: files.length }),
        message: wholeGroup ? tr("duplicate_whole_group_warning") : "",
        items: files,
        confirmText: tr("move_to_trash"),
        danger: true,
    });
    if (!ok) return;
    const d = await api("/api/duplicates/delete", { method: "POST", json: { files } });
    showToast(tr("trashed_many", { count: d.deleted }), "success");
    refreshList();
    await startDuplicateScan();
}

/* ---------- 폴더 권한 ---------- */
function openPermissionsModal() {
    openModal("permissionsModal");
    return loadPermissions();
}

function loadPermissions() {
    const who = (list, fallback) => (Array.isArray(list) ? (list.length ? list.join(", ") : tr("nobody")) : fallback);
    return loadInto("permissionsList", () => api("/api/permissions"), (d) => {
        const entries = Object.entries(d.permissions || {});
        if (!entries.length) return emptyRows(tr("no_permissions"));
        return html`<ul class="rows">${entries.map(([path, p]) => html`<li class="row-item">${icon("folder", "t-folder")}<div class="row-main"><span class="row-title">/${path}</span><div class="row-sub"><span>${tr("perm_read")}: ${who(p.read, "*")}</span><span>${tr("perm_write")}: ${who(p.write, "*")}</span><span>${tr("perm_delete")}: ${who(p.delete, "admin")}</span></div></div><div class="row-actions">${rowButton("trash", tr("remove_named", { name: path }), { admin: "delete-permission", path }, "danger")}</div></li>`)}</ul>`;
    });
}

async function addPermission() {
    const split = (value) => value.split(",").map((part) => part.trim()).filter(Boolean);
    const saved = await formDialog({
        title: tr("add_permission"),
        confirmText: tr("save"),
        fields: [
            { name: "path", label: tr("folder_path"), value: currentPath, required: true, placeholder: "documents/private" },
            { name: "read", label: tr("perm_read"), value: "*", hint: tr("perm_read_hint") },
            { name: "write", label: tr("perm_write"), value: "admin", hint: tr("perm_write_hint") },
            { name: "delete", label: tr("perm_delete"), value: "admin", hint: tr("perm_write_hint") },
        ],
        submit: (v) => api("/api/permissions", { method: "POST", json: { path: v.path, read: split(v.read), write: split(v.write), delete: split(v.delete) } }),
    });
    if (!saved) return;
    showToast(tr("permission_saved"), "success");
    refreshList();
    await loadPermissions();
}

/* ---------- 클라우드 동기화 ---------- */
let cloudJobId = "";

function openCloudSyncModal() {
    openModal("cloudSyncModal");
    return loadCloudStatus(true);
}

/* fillForm이 아니면 입력 중인 설정은 건드리지 않는다(진행 상황 갱신이 입력을 지우던 문제) */
async function loadCloudStatus(fillForm = false) {
    const [configData, statusData] = await Promise.all([api("/api/cloud/config"), api("/api/cloud/status")]);
    const config = configData.config?.google_drive || {};
    const status = statusData.status?.google_drive || {};
    if (fillForm) {
        document.getElementById("cloudGoogleClientId").value = config.client_id || "";
        document.getElementById("cloudGoogleClientSecret").value = "";
        document.getElementById("cloudGoogleFolderId").value = config.folder_id || "";
        document.getElementById("cloudGoogleEnabled").checked = !!config.enabled;
        document.getElementById("cloudGoogleClearSecret").checked = false;
        document.getElementById("cloudGoogleConflictPolicy").value = status.conflict_policy || config.conflict_policy || "skip";
    }
    const job = status.last_job;
    const running = job && ["accepted", "running"].includes(job.state);
    cloudJobId = job?.job_id || "";
    document.getElementById("cancelCloudBtn").hidden = !running;
    const stats = job?.stats || {};
    setHtml("cloudGoogleStatus", html`<dl class="kv"><dt>${tr("connection")}</dt><dd>${tr(status.connected ? "connected_state" : "disconnected_state")}</dd><dt>${tr("last_sync")}</dt><dd>${fmtDate(status.last_sync) || "-"}</dd>${job ? html`<dt>${tr("last_job")}</dt><dd>${tr(job.direction === "upload" ? "upload" : "download")} · ${job.state} · ${job.progress || 0}%${job.cancel_requested ? ` · ${tr("cancel_requested")}` : ""}<br>${tr("sync_stats", { uploaded: stats.uploaded || 0, downloaded: stats.downloaded || 0, skipped: stats.skipped || 0 })}</dd>` : ""}</dl>`);
}

async function saveCloudConfig(button) {
    await withBusy(button, () => api("/api/cloud/config", {
        method: "POST",
        json: {
            provider: "google_drive",
            enabled: document.getElementById("cloudGoogleEnabled").checked,
            client_id: document.getElementById("cloudGoogleClientId").value.trim(),
            client_secret: document.getElementById("cloudGoogleClientSecret").value.trim(),
            clear_client_secret: document.getElementById("cloudGoogleClearSecret").checked,
            folder_id: document.getElementById("cloudGoogleFolderId").value.trim(),
        },
    }));
    showToast(tr("cloud_saved"), "success");
    await loadCloudStatus(true);
}

function connectGoogleDrive() {
    if (!window.open("/api/cloud/google_drive/auth/start", "webshare-google-drive-auth", "width=640,height=720")) {
        showToast(tr("popup_blocked"), "warning");
    }
}

async function disconnectGoogleDrive() {
    if (!(await confirmDialog({ title: tr("confirm_cloud_disconnect"), confirmText: tr("disconnect"), danger: true }))) return;
    await api("/api/cloud/google_drive/disconnect", { method: "POST", json: {} });
    showToast(tr("cloud_disconnected"), "success");
    await loadCloudStatus();
}

async function cancelCloudJob() {
    if (!cloudJobId) return;
    await api(`/api/cloud/jobs/${encodeURIComponent(cloudJobId)}/cancel`, { method: "POST", json: {} });
    await loadCloudStatus();
}

async function pollCloudJob(jobId) {
    for (;;) {
        const { job } = await api(`/api/cloud/jobs/${encodeURIComponent(jobId)}`);
        if (document.getElementById("cloudSyncModal").open) await loadCloudStatus();
        if (job.state !== "accepted" && job.state !== "running") {
            if (job.state === "completed") {
                showToast(tr("cloud_sync_done"), "success");
                refreshList();
            } else {
                showToast(job.error || tr("cloud_sync_stopped"), job.state === "cancelled" ? "info" : "error");
            }
            return;
        }
        await new Promise((resolve) => setTimeout(resolve, 1500));
    }
}

async function runCloudSync(direction) {
    let job = null;
    await formDialog({
        title: tr(direction === "upload" ? "cloud_upload_title" : "cloud_download_title"),
        confirmText: tr("start_sync"),
        fields: [{ name: "path", label: tr("folder_path"), value: currentPath, hint: tr("cloud_path_hint") }],
        submit: async ({ path }) => {
            job = (await api("/api/cloud/sync/google_drive", {
                method: "POST",
                json: { path, direction, conflict_policy: document.getElementById("cloudGoogleConflictPolicy").value },
            })).job;
        },
    });
    if (job) await pollCloudJob(job.job_id);
}

window.addEventListener("message", (event) => {
    if (event.origin !== location.origin || event.data?.type !== "webshare-cloud-auth") return;
    const ok = event.data.status === "success";
    showToast(event.data.message || tr(ok ? "connected_state" : "disconnected_state"), ok ? "success" : "error");
    loadCloudStatus();
});

/* ---------- UPnP ---------- */
function renderUpnp(upnp = {}) {
    return html`<dl class="kv"><dt>${tr("port")}</dt><dd>${upnp.port || "-"}/${upnp.protocol || "TCP"}</dd><dt>${tr("status")}</dt><dd>${tr(upnp.mapped ? "upnp_mapped" : "upnp_not_mapped")}</dd><dt>${tr("external_ip")}</dt><dd>${upnp.external_ip || "-"}</dd><dt>${tr("internal_ip")}</dt><dd>${upnp.internal_ip || "-"}</dd></dl>${upnp.error ? html`<p class="notice error">${icon("circle-exclamation")}<span>${upnp.error}</span></p>` : ""}`;
}

function openUpnpModal() {
    openModal("upnpModal");
    return loadUpnpStatus();
}

function loadUpnpStatus() {
    return loadInto("upnpStatus", async () => {
        try {
            return await api("/api/network/upnp/status");
        } catch (error) {
            if (error.data?.upnp) return error.data; // 조회는 됐고 공유기 오류가 담긴 응답
            throw error;
        }
    }, (d) => renderUpnp(d.upnp));
}

async function changeUpnp(action, button) {
    const d = await withBusy(button, () => api(`/api/network/upnp/${action}`, { method: "POST", json: {} }));
    if (!d) return;
    setHtml("upnpStatus", renderUpnp(d.upnp));
    showToast(tr(action === "map" ? "upnp_mapped" : "upnp_not_mapped"), "success");
}

/* ---------- 연결 ---------- */
document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-admin]");
    if (!button) return;
    const { admin, ip, path } = button.dataset;
    if (admin === "unblock") {
        withBusy(button, async () => {
            await api(`/api/unblock/${encodeURIComponent(ip)}`, { method: "POST" });
            showToast(tr("ip_unblocked"), "success");
            await loadAccessDashboard();
        });
    } else if (admin === "delete-permission") {
        confirmDialog({ title: tr("confirm_delete_permission"), message: `/${path}`, confirmText: tr("delete"), danger: true }).then(async (ok) => {
            if (!ok) return;
            await api(`/api/permissions/${encodePath(path)}`, { method: "DELETE" });
            refreshList();
            await loadPermissions();
        });
    }
});

document.addEventListener("DOMContentLoaded", async () => {
    document.getElementById("duplicatesList")?.addEventListener("change", updateDuplicateSelection);
    const optional = document.querySelectorAll("[data-capability]");
    if (!optional.length) return;
    const caps = await serverCapabilities();
    optional.forEach((el) => {
        el.hidden = !caps[el.dataset.capability];
    });
});
