/* 공통 기반: 번역, 서버 호출, 토스트, 대화상자, 테마, 언어, 지연 로딩, HTML 정화.
   모든 스크립트는 defer 클래식 스크립트이며 전역 함수를 공유한다. */
"use strict";

/* ---------- 번역 / 문자열 ---------- */
function tr(key, params) {
    let text = (window.T && window.T[key]) || key;
    if (params) {
        for (const [name, value] of Object.entries(params)) text = text.split(`{${name}}`).join(String(value));
    }
    return text;
}

function escapeHtml(value) {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

class SafeHtml {
    constructor(value) {
        this.value = value;
    }
    toString() {
        return this.value;
    }
}

/* html`...` : 끼워 넣은 값은 항상 이스케이프된다. 중첩 html`` 결과와 그 배열만 그대로 들어간다. */
function html(strings, ...values) {
    const render = (v) => {
        if (Array.isArray(v)) return v.map(render).join("");
        if (v instanceof SafeHtml) return v.value;
        return v === null || v === undefined || v === false ? "" : escapeHtml(v);
    };
    return new SafeHtml(strings.reduce((out, part, i) => out + part + (i < values.length ? render(values[i]) : ""), ""));
}

function setHtml(target, content) {
    const el = typeof target === "string" ? document.getElementById(target) : target;
    if (el) el.innerHTML = String(content);
    return el;
}

function icon(name, extra = "") {
    const family = /^(python|js|html5|css3-alt|markdown|google-drive)$/.test(name) ? "fa-brands" : "fa-solid";
    return html`<i class="${family} fa-${name} ${extra}" aria-hidden="true"></i>`;
}

function encodePath(path) {
    return String(path || "").split("/").map(encodeURIComponent).join("/");
}

function joinPath(...parts) {
    return parts.filter(Boolean).join("/");
}

function baseName(path) {
    return String(path || "").split("/").pop();
}

function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return `${Math.round(b)} B`;
    if (b < 1024 ** 2) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 ** 3) return `${(b / 1024 ** 2).toFixed(1)} MB`;
    return `${(b / 1024 ** 3).toFixed(2)} GB`;
}

function fmtDate(value) {
    if (!value) return "";
    const d = new Date(typeof value === "number" ? value * 1000 : value);
    if (Number.isNaN(d.getTime())) return "";
    const p = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/* localStorage/sessionStorage는 사생활 보호 모드에서 예외를 던질 수 있다 */
const store = {
    get(area, key) {
        try {
            return window[area].getItem(key);
        } catch (_) {
            return null;
        }
    },
    set(area, key, value) {
        try {
            if (value === null) window[area].removeItem(key);
            else window[area].setItem(key, value);
        } catch (_) {
            /* 저장할 수 없으면 이번 화면에서만 유지 */
        }
    },
    json(area, key) {
        try {
            return JSON.parse(this.get(area, key));
        } catch (_) {
            return null;
        }
    },
};

/* ---------- 서버 호출 ---------- */
class ApiError extends Error {
    constructor(message, status = 0, data = {}) {
        super(message);
        this.status = status;
        this.data = data;
        this.handled = false;
    }
}

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.content || "";
}

let sessionExpiredShown = false;

function sessionExpiredError() {
    if (!sessionExpiredShown) {
        sessionExpiredShown = true;
        window.WebShareUpload?.releaseGuard();
        confirmDialog({
            title: tr("session_expired"),
            message: tr("session_expired_desc"),
            confirmText: tr("login"),
            hideCancel: true,
        }).then(() => {
            location.href = "/";
        });
    }
    const error = new ApiError(tr("session_expired"), 401);
    error.handled = true;
    return error;
}

/* JSON API 호출. 실패는 항상 ApiError로 던진다(네트워크 / 세션 만료 / 서버 오류 메시지). */
async function api(url, { method = "GET", json, body, signal, keepalive } = {}) {
    const headers = { "X-Requested-With": "XMLHttpRequest", Accept: "application/json" };
    if (method !== "GET") headers["X-CSRF-Token"] = getCsrfToken();
    if (json !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(json);
    }
    let response;
    try {
        response = await fetch(url, { method, headers, body, signal, keepalive, credentials: "same-origin" });
    } catch (error) {
        if (error.name === "AbortError") throw error;
        throw new ApiError(tr("network_error"));
    }
    if (response.status === 401) throw sessionExpiredError();
    let data = null;
    try {
        data = await response.json();
    } catch (error) {
        if (error.name === "AbortError") throw error;
        if (response.redirected && new URL(response.url).pathname === "/") throw sessionExpiredError();
        throw new ApiError(tr("server_error", { status: response.status }), response.status);
    }
    if (!response.ok || data?.success === false || data?.error) {
        const message = typeof data?.error === "string" ? data.error : data?.message;
        throw new ApiError(message || tr("server_error", { status: response.status }), response.status, data || {});
    }
    return data;
}

function reportError(error) {
    if (!error || error.handled || error.name === "AbortError") return;
    showToast(error.message || String(error), "error");
}

/* 이벤트 처리기에서 던진 ApiError는 여기 한곳에서 안내한다 */
window.addEventListener("unhandledrejection", (event) => {
    if (event.reason instanceof ApiError || event.reason?.name === "AbortError") {
        event.preventDefault();
        reportError(event.reason);
    }
});

async function withBusy(button, task) {
    if (!button) return task();
    if (button.classList.contains("is-busy")) return undefined;
    button.classList.add("is-busy");
    button.setAttribute("aria-busy", "true");
    try {
        return await task();
    } finally {
        button.classList.remove("is-busy");
        button.removeAttribute("aria-busy");
    }
}

/* 대화상자 안의 목록: 로딩 → 내용 / 빈 상태 / 오류+다시 시도 */
async function loadInto(id, load, render) {
    const box = document.getElementById(id);
    if (!box) return;
    box.setAttribute("aria-busy", "true");
    if (!box.childElementCount) setHtml(box, html`${[1, 2, 3].map(() => html`<div class="skeleton-row"><span></span><span></span></div>`)}`);
    try {
        const content = render(await load());
        if (content !== undefined) setHtml(box, content);
    } catch (error) {
        if (error.name === "AbortError") return;
        setHtml(box, html`<div class="rows-empty"><p>${error.message}</p><button type="button" class="btn btn-outline btn-sm">${tr("retry")}</button></div>`);
        box.querySelector("button").addEventListener("click", () => {
            box.replaceChildren();
            loadInto(id, load, render);
        });
    } finally {
        box.removeAttribute("aria-busy");
    }
}

function emptyRows(text) {
    return html`<p class="rows-empty">${text}</p>`;
}

/* ---------- 토스트 ---------- */
const TOAST_ICONS = { success: "circle-check", error: "circle-exclamation", warning: "triangle-exclamation", info: "circle-info" };

function topDialog() {
    const open = document.querySelectorAll("dialog[open]");
    return open.length ? open[open.length - 1] : null;
}

/* 토스트 영역은 하나만 둔다. 모달이 떠 있으면 바깥이 inert이므로 그 안으로 옮겨 최상위 레이어에 올린다. */
function placeToastRegion() {
    const region = document.getElementById("toast-container");
    if (!region) return null;
    const host = topDialog() || document.body;
    if (region.parentElement !== host) host.appendChild(region);
    if (region.childElementCount && typeof region.showPopover === "function") {
        try {
            if (region.matches(":popover-open")) region.hidePopover();
            region.showPopover();
        } catch (_) {
            /* popover 미지원 환경은 z-index로 표시 */
        }
    }
    return region;
}

function dismissToast(toast) {
    if (!toast.isConnected) return;
    const region = toast.parentElement;
    const hadFocus = toast.contains(document.activeElement);
    const next = toast.nextElementSibling || toast.previousElementSibling;
    toast.remove();
    if (hadFocus) (next?.querySelector(".toast-close") || toast.returnFocus)?.focus?.();
    if (!region.childElementCount) {
        region.classList.remove("has-toast");
        if (typeof region.hidePopover === "function" && region.matches(":popover-open")) region.hidePopover();
    }
}

function showToast(message, type = "info", { action, duration } = {}) {
    const region = document.getElementById("toast-container");
    if (!region) return;
    const text = String(message ?? "");
    // 같은 안내가 반복되면 쌓지 않고 새로 고친다
    for (const old of [...region.children]) if (old.dataset.text === text) old.remove();
    while (region.childElementCount >= 4) region.firstElementChild.remove();

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.dataset.text = text;
    toast.returnFocus = document.activeElement;
    setHtml(toast, html`${icon(TOAST_ICONS[type] || TOAST_ICONS.info)}<span class="toast-text">${text}</span>${action ? html`<button type="button" class="btn btn-outline btn-sm toast-action">${action.label}</button>` : html`<span></span>`}<button type="button" class="btn-icon toast-close" aria-label="${tr("close")}">${icon("xmark")}</button>`);
    toast.querySelector(".toast-close").addEventListener("click", () => dismissToast(toast));
    toast.querySelector(".toast-action")?.addEventListener("click", () => {
        dismissToast(toast);
        action.run();
    });
    region.appendChild(toast);
    region.classList.add("has-toast");
    placeToastRegion();

    if (typeof document.ariaNotify === "function") {
        document.ariaNotify(text, { priority: type === "error" ? "high" : "normal" });
    } else {
        toast.setAttribute("role", type === "error" ? "alert" : "status");
    }

    // 오류는 읽고 직접 닫을 때까지 오래 남긴다
    const life = duration || (type === "error" ? 12000 : action ? 8000 : 4000);
    const expire = () => {
        if (toast.matches(":hover") || toast.contains(document.activeElement)) setTimeout(expire, 1500);
        else dismissToast(toast);
    };
    setTimeout(expire, life);
}

async function copyText(text, field) {
    try {
        // http://LAN 주소에서는 navigator.clipboard가 없다
        await navigator.clipboard.writeText(text);
        return true;
    } catch (_) {
        const input = field || document.createElement("textarea");
        if (!field) {
            input.value = text;
            input.className = "sr-only";
            (topDialog() || document.body).appendChild(input);
        }
        input.focus();
        input.select();
        const ok = document.execCommand("copy");
        if (!field) input.remove();
        return ok;
    }
}

/* ---------- 테마 / 언어 ---------- */
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

function savedTheme() {
    const value = store.get("localStorage", "theme");
    return value === "light" || value === "dark" ? value : null;
}

function applyTheme(theme) {
    const root = document.documentElement;
    if (theme) root.dataset.theme = theme;
    else delete root.dataset.theme;
    const effective = theme || (darkQuery.matches ? "dark" : "light");
    const scheme = document.querySelector('meta[name="color-scheme"]');
    if (scheme) scheme.content = theme || "light dark";
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) themeColor.content = effective === "dark" ? "#0f172a" : "#f8fafc";
    document.querySelectorAll("[data-theme-icon]").forEach((el) => {
        el.className = `fa-solid ${effective === "dark" ? "fa-sun" : "fa-moon"}`;
    });
    return effective;
}

function toggleTheme() {
    const next = applyTheme(savedTheme()) === "dark" ? "light" : "dark";
    const followsSystem = next === (darkQuery.matches ? "dark" : "light");
    store.set("localStorage", "theme", followsSystem ? null : next);
    applyTheme(followsSystem ? null : next);
}

darkQuery.addEventListener("change", () => applyTheme(savedTheme()));
window.addEventListener("storage", (event) => {
    if (event.key === "theme") applyTheme(savedTheme());
});

async function toggleLanguage() {
    await api("/set_language", { method: "POST", json: { lang: document.documentElement.lang === "ko" ? "en" : "ko" } });
    location.reload();
}

/* ---------- 외부 라이브러리 지연 로딩 ---------- */
const LIB_URLS = {
    marked: ["/static/vendor/marked/marked.min.js", "https://cdn.jsdelivr.net/npm/marked/marked.min.js"],
    dompurify: ["/static/vendor/dompurify/purify.min.js", "https://cdn.jsdelivr.net/npm/dompurify@3.2.6/dist/purify.min.js"],
    hls: ["/static/vendor/hls/hls.min.js", "https://cdn.jsdelivr.net/npm/hls.js@1.5.17/dist/hls.min.js"],
    hljs: ["/static/vendor/highlight/highlight.min.js", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/highlight.min.js"],
    hljsCss: ["/static/vendor/highlight/github-dark.min.css", "https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/styles/github-dark.min.css"],
};
const libPromises = Object.create(null);

function loadLib(key) {
    libPromises[key] ||= LIB_URLS[key].reduce(
        (previous, url) =>
            previous.catch(
                () =>
                    new Promise((resolve, reject) => {
                        const isCss = url.endsWith(".css");
                        const el = document.createElement(isCss ? "link" : "script");
                        if (isCss) {
                            el.rel = "stylesheet";
                            el.href = url;
                        } else {
                            el.src = url;
                        }
                        el.addEventListener("load", resolve);
                        el.addEventListener("error", reject);
                        document.head.appendChild(el);
                    }),
            ),
        Promise.reject(new Error("init")),
    );
    return libPromises[key];
}

/* ---------- 미리보기 HTML 정화 ---------- */
const BLOCKED_TAGS = ["script", "style", "iframe", "object", "embed", "form", "input", "button", "textarea", "select", "link", "meta"];

function fallbackSanitizeHtml(value) {
    const template = document.createElement("template");
    template.innerHTML = String(value || "");
    template.content.querySelectorAll(BLOCKED_TAGS.join(",")).forEach((node) => node.remove());
    template.content.querySelectorAll("*").forEach((element) => {
        for (const attr of [...element.attributes]) {
            const name = attr.name.toLowerCase();
            const url = attr.value.trim().toLowerCase();
            const isUrl = ["src", "href", "xlink:href", "action", "formaction"].includes(name);
            const allowed = /^(https?:\/\/|mailto:|tel:|\/|\.\/|\.\.\/|#)/.test(url) || !url.includes(":");
            if (name.startsWith("on") || (isUrl && !allowed)) element.removeAttribute(attr.name);
        }
    });
    return template.innerHTML;
}

function sanitizePreviewHtml(value) {
    if (typeof window.DOMPurify === "undefined") return fallbackSanitizeHtml(value);
    return window.DOMPurify.sanitize(String(value || ""), {
        USE_PROFILES: { html: true },
        FORBID_TAGS: BLOCKED_TAGS,
        ALLOW_UNKNOWN_PROTOCOLS: false,
    });
}

/* ---------- 드롭다운(헤더 / 업로드) ---------- */
function setDropdown(dropdown, open) {
    dropdown.classList.toggle("open", open);
    dropdown.querySelector("[aria-expanded]")?.setAttribute("aria-expanded", String(open));
}

function closeDropdowns() {
    document.querySelectorAll(".dropdown.open").forEach((dropdown) => setDropdown(dropdown, false));
}

function toggleDropdown(id) {
    const dropdown = document.getElementById(id);
    const open = !dropdown.classList.contains("open");
    closeDropdowns();
    setDropdown(dropdown, open);
}

document.addEventListener("click", (event) => {
    if (!event.target.closest(".dropdown")) closeDropdowns();
});

document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    const open = document.querySelector(".dropdown.open");
    if (!open) return;
    event.stopImmediatePropagation();
    closeDropdowns();
    open.querySelector("[aria-expanded]")?.focus();
});

/* ---------- 로그인 화면 ---------- */
function togglePasswordVisibility() {
    const input = document.getElementById("password");
    const button = document.getElementById("pwToggle");
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    button.setAttribute("aria-pressed", String(show));
    button.querySelector("i").className = `fa-solid ${show ? "fa-eye-slash" : "fa-eye"}`;
}

document.addEventListener("DOMContentLoaded", () => applyTheme(savedTheme()));
