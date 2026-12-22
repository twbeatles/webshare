"use strict";

// 서비스 워커는 HTTPS나 localhost에서만 쓸 수 있다. http://LAN 접속에서는 조용히 건너뛴다.
if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
        navigator.serviceWorker.register("/sw.js").catch(() => {});
    });
}

// 로그인: 전송 중 표시와 중복 제출 방지
document.getElementById("loginForm")?.addEventListener("submit", (event) => {
    const button = event.target.querySelector('[type="submit"]');
    if (button.classList.contains("is-busy")) event.preventDefault();
    button.classList.add("is-busy");
});
window.addEventListener("pageshow", () => {
    document.querySelector("#loginForm .is-busy")?.classList.remove("is-busy");
});
