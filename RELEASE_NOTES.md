# 🚀 WebShare Pro v7.5.0 Release Notes

> **Release Date:** 2026-12-26 \
> **Tag:** `v7.5.0` \
> **Key Highlight:** **PROJECT_AUDIT(2026-12) 8건 조치 — Docker Go 탑재·ZIP 보안·단일 인스턴스 가드** — 데이터/설정 변환 없이 v7.4.5와 호환됩니다.

---

## 🌟 개요 (Overview)

v7.5.0은 2026-12 감사에서 확인된 8개 이슈를 모두 조치한 릴리즈입니다.
핵심은 Docker 이미지의 Go 코어 탑재, ZIP 압축 해제의 심볼릭링크 차단,
같은 공유 폴더 이중 실행 방지입니다. 설정 파일 형식과 저장 데이터는 그대로입니다.

---

## 🛠️ 주요 변경 사항 (What's Changed)

### 1. Docker 이미지에 Go 코어 탑재 (ISSUE-001)

- 멀티스테이지 빌드로 Go 바이너리를 이미지에 포함(`/app/webshare-core`)하고,
  진입점이 네이티브와 같은 Go 우선·Python 폴백 규칙으로 서빙합니다.
- Python 전용 기능(클라우드 동기화·HLS 트랜스코딩 등)은 `WEBSHARE_SERVER_BACKEND=python`으로 실행하세요.
  `docker-compose.yml`에 주석 예시를 추가했습니다.

### 2. 보안·무결성 강화

- **ZIP 심볼릭링크 차단 (ISSUE-002)**: 심볼릭링크 멤버를 해제 전 거부하고,
  멤버 단위 수동 해제 + `realpath` 재확인으로 링크 경유 이탈을 막습니다.
- **업데이트 스모크의 Go 확인 (ISSUE-003)**: 동결 번들의 설치 후 검사에 Go 바이너리 존재
  확인을 추가했습니다(위변조 서명 검사는 기존 유지).
- **단일 인스턴스 가드 (ISSUE-005)**: 같은 공유 폴더를 두 프로세스가 열면 두 번째 프로세스가
  시작을 거부합니다. JSON 상태 파일의 last-writer-wins 유실을 막습니다.

### 3. 안정성·위생 개선

- **CI Linux 커버리지 (ISSUE-004)**: `verify-linux`(ubuntu) 잡 추가로 POSIX 전용 분기를 검증합니다.
- 미처리 예외 경로의 접속 카운터 누수 수정, 커밋 후 실패 응답에 `committed` 표시 (ISSUE-006/007).
- `.gitignore` 루트 `*.exe` 예방 규칙, 루트 산출물 금지 검사, `CONTRIBUTING.md` 신설 (ISSUE-008).
- 동결 스모크·공유 폴더락·Docker 슈퍼바이저 경로의 회귀 테스트를 추가했습니다.

### ⚠️ 동작 변경

- Docker 기본 백엔드가 Python에서 Go로 바뀝니다. Python 전용 메뉴가 필요하면
  `WEBSHARE_SERVER_BACKEND=python`을 설정하세요.
- 같은 공유 폴더로 두 번째 인스턴스를 실행하면 시작 코드 2로 종료됩니다.

---

# 🧪 Unreleased — 웹 UI·UX 전면 개선 (2026-12-23)

> 버전 번호는 아직 올리지 않았습니다. 데이터/설정 변환 없이 v7.4.5와 호환됩니다.
> 점검 결과와 남은 항목은 [docs/ui-ux-improvement-plan.md](docs/ui-ux-improvement-plan.md)에 있습니다.

## 📤 업로드와 파일 작업

- 업로드가 실패해도 완료로 표시되던 문제를 고쳤습니다. 파일별 진행률, 실패 이유, 취소, 재시도를 제공합니다.
- 새 하위 폴더가 포함된 폴더 업로드가 "디스크 여유 공간 확인 실패"로 거부되던 문제를 고쳤습니다 (Go·Python).
- 최상위 폴더에서 이름 변경과 일괄 삭제가 동작하지 않던 문제를 고쳤습니다.
- 복사·잘라내기 상태가 폴더를 옮겨도 유지되고, 삭제 직후 관리자는 실행 취소할 수 있습니다.
- 검색 범위로 이 폴더와 전체 폴더를 고를 수 있습니다.

## 🔗 공유와 보기

- 공유 링크를 만들 때 비밀번호와 최대 다운로드 횟수를 정할 수 있고, `localhost` 주소로 만든 링크는 경고합니다.
- 편집기가 저장하지 않은 변경을 알려주고 닫기 전에 확인합니다. 저장 권한이 없으면 읽기 전용으로 엽니다.
- PDF가 내려받아지는 대신 화면에서 열리고, 플레이어를 닫으면 재생이 멈춥니다.
- ZIP 내용 보기, 감사 로그, 파일 버전을 메뉴에서 바로 열 수 있습니다.

## ♿ 화면과 접근성

- 모바일 헤더와 도구 배치, 하단 시트 메뉴, 다크 모드, 키보드 조작을 정리했습니다. 공유·오프라인 페이지에도 적용됩니다.
- 화면에 표시하는 파일 이름과 서버 메시지를 기본으로 이스케이프합니다.
- 정적 파일 주소에 내용 해시를 붙여 업데이트 뒤 옛 스크립트가 섞이지 않습니다.

## ⚠️ 동작 변경

- 동작하지 않던 웹 사용자 관리 화면을 제거했습니다 (해당 API는 이전부터 비활성 상태).
- 중복 파일 검사 결과가 더 이상 미리 선택되지 않습니다.

---

# 🧪 Unreleased — PROJECT_AUDIT(2026-12-08) 후속 조치

> 버전 번호는 아직 올리지 않았습니다. 데이터/설정 변환 없이 v7.4.5와 호환됩니다.
> `GET /set_language/<lang>` 종료(410)와 기본 비밀번호+공개 바인드 시동 거부는
> 동작 변경이므로 업그레이드 시 확인하세요.

## 🔒 보안·데이터 무결성

- **동시 휴지통 복원 덮어쓰기 (ISSUE-001, Go·Python)**: 복원 경로를 `O_EXCL` 선점으로 확보하고 선점→이동을 락으로 직렬화해 같은 원본명의 동시 복원이 `name_N`으로 분기됩니다. 이전에는 둘 다 성공으로 보고되며 한 버전이 소실되었습니다.
- **대소문자 비구분 FS 폴더 권한 우회 (ISSUE-002, Go·Python)**: 권한 키와 조회 경로를 OS 표준형(`normcase`)으로 통일해 Windows에서 `SECRET` 변형 접근이 차단됩니다.
- **공유 링크 타입 교체 서빙 방지 (GAP-03)**: 생성 시점과 다른 타입(파일↔폴더)으로 바뀌면 404+감사 로그를 남깁니다.
- **서빙 직전 재검증 (ISSUE-005)**: 다운로드·공유 단건·스트리밍 전송 직전에 경로를 재확인하고 실패 시 할당량을 롤백합니다.
- **기본 비밀번호+공개 바인드 시동 거부 (GAP-04)**: GUI/CLI/Docker 모두에서 기본 비밀번호(`1234`/`0000`)로 공개 주소에 바인딩하면 시작이 거부됩니다. 테스트 목적인 경우 `WEBSHARE_ALLOW_DEFAULT_PUBLIC=1`을 설정하세요.

## 🌐 전송·미디어

- **Go 백엔드 HTTPS 지원 (GAP-01)**: Go 코어에 TLS 리스너를 추가하고 감독자가 자체 서명 인증서(`tls_cert.pem`/`tls_key.pem`)를 발급·관리합니다. 인증서 없이 HTTPS 조합은 기존처럼 시끄럽게 거부됩니다.
- **미디어 할당량 정산 (ISSUE-003)**: 레인지·전체·HLS 스트리밍이 실제 전송 바이트로 정산되어 탐색·연속 재생으로 일일 한도가 조기 소진되지 않습니다.
- **청크 SHA-256 검증 (GAP-02, Go·Python)**: `chunk/init`에 선택적 `chunk_hashes` 선언, 수신·병합 전 검증, 불일치 청크는 세션 유지 상태로 재시도됩니다.
- **HLS 오류 구분 (ISSUE-004)**: 트랜스코딩 과부하는 503, 전송 실패는 500으로 응답합니다.

## 🛠️ 기타

- 일몰이 지난 레거시 `GET /set_language/<lang>`을 410 Gone으로 전환, 표준 `POST /set_language` 사용 (ISSUE-007).
- 로그인 무차별 대입 대응 FAQ(Q1-3) 추가: 내장 IP 차단과 역방향 프록시 rate-limit 가이드 (ISSUE-006).

---

# 🧪 Unreleased — PROJECT_AUDIT(2026-10-22) 조치

> 버전 번호는 아직 올리지 않았습니다. 데이터/설정 변환 없이 v7.4.5와 호환됩니다.

## 🔒 보안·데이터 무결성
- **Go 휴지통 권한 (ISSUE-001)**: `/trash/list`·`/trash/restore`·`/trash/empty`·`/trash/cleanup`을 관리자 전용으로 제한 (Python과 동일). 이전에는 게스트가 휴지통을 영구 비울 수 있었습니다.
- **같은 이름 동시 업로드 덮어쓰기 (ISSUE-002, Go·Python)**: 최종 파일명을 커밋 시점에 원자적으로 확보(`O_EXCL` placeholder)해 동시에 완료된 같은 이름 업로드가 `name_1`로 보존됩니다.
- **휴지통 메타데이터 lost-update (ISSUE-004, Go·Python)**: 메타데이터 읽기-수정-쓰기를 락으로 직렬화하고 Go에 pending→확정 순서와 self-heal을 이식, 원본 이름 추출의 uuid 접두사 오류 수정.
- **다운로드 쿼터 재로그인 우회 (ISSUE-008, Go·Python)**: 다운로드가 세션·IP 키 모두에 기록되어 재로그인해도 일일 한도가 초기화되지 않습니다.

## 🛠️ Go 백엔드 안정성
- 청크 업로드 완료/취소 상태 전이를 원자화 (완료 중 취소 409, 이중 완료 1회만 병합), 세션 스냅샷 복사로 data race 제거 (ISSUE-005).
- 5분 주기 정리 작업 추가: 휴지통 자동 삭제, 만료 업로드·공유 링크·세션 정리, 감사 로그 flush (ISSUE-006).
- GUI 설정 저장 시 실행 중인 Go 코어에 즉시 반영 (`/_control/reload`), 레거시 해시 재해싱이 GUI 설정을 덮어쓰지 않도록 수정 (ISSUE-007).
- 압축 해제 전 디스크 공간 예약(부족 시 507)과 실패 시 부분 추출물 정리 (ISSUE-009).
- 휴지통 `deleted_at` ISO 형식 수정 (ISSUE-010), 휴지통 자동 삭제 나이 계산을 로컬 시간 기준으로 수정.

## 🌐 웹 UI
- **기본 Go 백엔드에서 전체 웹 UI 제공 (ISSUE-003)**: GUI가 서버 시작 시 템플릿을 렌더해 Go 코어에 전달합니다. Go에 텍스트 편집, 미디어 스트리밍, 플레이리스트/갤러리, 문서 미리보기(CSV/JSON/DOCX), 최근 파일, 클립보드, 서버 통계 API를 추가했고, Python 전용 관리 기능은 Go 화면에서 숨겨집니다.
- 최상위 폴더 다중 선택도 ZIP 한 번으로 다운로드 (`/batch_download/` 루트 지원).
- 현재 폴더 ZIP 링크의 URL 인코딩 수정 (`#`·`?`·`%` 포함 폴더, ISSUE-011).
- 대소문자만 다른 이름 변경 허용 (Windows/macOS).
- **프론트엔드 웹 표준 및 접근성 현대화 (`modern-web-guidance` 기준)**:
  - 32개 모달과 동적 ZIP 미리보기 모달을 네이티브 `<dialog>`(`showModal()`, `closedby="any|none"`, `overscroll-behavior: contain`, Safari 라이트 디스미스 폴백)로 전환하고, 업로드 진행률 바를 네이티브 `<progress>`로 교체.
  - `<meta name="color-scheme" content="light dark">`, FOUC 방지 인라인 스크립트, `@media (prefers-color-scheme: dark)` 및 `storage` 이벤트 동기화를 적용해 다크 모드 및 브라우저 네이티브 UI 일관성 확보.
  - 로그인/공유 비밀번호/사용자 추가 폼에 `autocomplete="current-password"` / `new-password` 추가, 뷰포트 핀치 줌 허용(`user-scalable=no` 제거), 드롭다운·컨텍스트 메뉴·헤더 액션을 시맨틱 `<a>`/`<button type="button">`으로 개선.
  - `Enter` 키다운 핸들러에 IME 조합 가드(`!isComposing && keyCode !== 229`) 적용, `innerHTML = ''`를 `replaceChildren()`으로 교체, 공유 페이지 외부 CDN 의존성을 로컬 벤더로 전환하고 `<meta name="referrer" content="strict-origin-when-cross-origin">` 및 `hls.js` 버전 고정 적용.

## 🖥️ 데스크톱
- "윈도우 시작 시 자동 실행"을 실제로 구현 (HKCU Run 레지스트리 등록, `--workdir`로 작업 디렉터리 고정).

---

# 🚀 WebShare Pro v7.4.5 Release Notes

> **Release Date:** 2026-10-19 \
> **Tag:** `v7.4.5` \
> **Key Highlight:** **웹 UI v7.4.1 복원 + 다운로드/선택 흐름 수리** — v7.4.2 dense-list 리팩토링 이전 UI로 되돌리고, 구 UI가 현 백엔드에서 실패하던 3건을 수정

---

## 🌟 개요 (Overview)

WebShare Pro v7.4.5는 웹 파일 브라우저 UI를 v7.4.1 상태로 복원한 릴리즈입니다. v7.4.2의 ZIP 헤더 latin-1 수정 등 백엔드 개선은 유지됩니다. 데이터/설정 변환 없이 v7.4.4와 100% 호환됩니다.

---

## 🛠️ 주요 변경 사항 (What's Changed)

### 1. 브라우즈 UI v7.4.1로 복원

- `static/`, `templates/partials/` 9개 파일을 v7.4.2 리팩토링 이전 상태로 복원
- 정렬 컬럼 헤더·전체선택 헤더·행 클릭 다중선택은 제외되고, 체크박스·정렬 드롭다운·툴바 일괄 작업은 유지

### 2. 다운로드/선택 흐름 수리

- 폴더 행 다운로드가 `/download/` 400으로 실패하던 문제 → 폴더는 `/zip/`으로 분기 (`downloadItem` isDir 분기)
- `Esc` 선택 해제가 존재하지 않는 함수 호출로 예외가 나던 문제 → `selectedFiles.clear()` + `updateBatchUI()`로 수정
- 최상위 폴더 일괄 다운로드가 `/batch_download/` 404로 실패하던 문제 → 1건 직접 다운로드·다건 개별 다운로드 폴백

---

# 🚀 WebShare Pro v7.4.4 Release Notes

> **Release Date:** 2026-10-15 \
> **Tag:** `v7.4.4` \
> **Key Highlight:** **Go 백엔드 브라우저 페이지 복구** — 빌드 exe로 서버 실행 시 로그인 화면 대신 `UNAUTHORIZED` JSON만 표시되던 문제 수정

---

## 🌟 개요 (Overview)

WebShare Pro v7.4.4는 Go 백엔드(`go-core`)의 브라우저 페이지 누락을 해소한 패치 릴리즈입니다. 데이터/설정 변환 없이 v7.4.3과 100% 호환됩니다.

---

## 🛠️ 주요 변경 사항 (What's Changed)

### 1. Go 백엔드 로그인/파일 브라우저 HTML 제공 (ISSUE-006)

- 브라우저 탐색 시 `GET /`에 로그인 폼 HTML을, `GET /browse/`에 기본 파일 목록 HTML(목록·다운로드·페이지 이동)을 제공합니다.
- API 호출자(curl/XHR/JSON)의 401 JSON 응답 형식은 그대로 유지됩니다.
- 브라우저에서 비밀번호를 틀리면 Python 백엔드와 동일하게 오류 메시지와 함께 로그인 폼을 다시 표시합니다.

### 2. 버그 수정

- 메모장·PowerShell이 저장한 UTF-8 BOM 설정 파일을 Go 백엔드가 거부해 서버가 시작하지 못하던 문제 수정.
- `GET /browse/` 미로그인 접속이 404 JSON을 반환하던 문제 수정 (브라우저 302 `/`·API 401).

---

# 🚀 WebShare Pro v7.4.2 Release Notes

> **Release Date:** 2026-10-11  
> **Tag:** `v7.4.2`  
> **Key Highlight:** **웹 UI/UX 리팩토링** — 목록 밀집도 개선, 선택·다운로드 흐름 정비, 폴더/한글 ZIP 다운로드 및 일괄 작업 버그 수정

---

## 🌟 개요 (Overview)

WebShare Pro v7.4.2는 브라우저(웹 서버) 사용자 화면의 흐름과 밀집도를 정리한 릴리즈입니다. 기존 색상·테마 방향은 유지하며, 데이터/설정 변환 없이 v7.4.1과 100% 호환됩니다. 데스크톱(GUI) 화면 변경은 없습니다.

---

## 🛠️ 주요 변경 사항 (What's Changed)

### 1. 목록 밀집도 & 정렬

- 행 높이를 약 70px → 44px로 줄이고, 이름·크기·수정일을 열로 정렬했습니다. 열 제목 클릭으로 정렬(재클릭 시 방향 전환)하며 정렬 select와 동기화됩니다. 헤더는 스크롤 시 상단에 고정됩니다.
- 호버 시 행 이동/아이콘 회전 효과를 제거하고, 다운로드 버튼은 항상 표시·나머지 액션은 호버 시 표시합니다.
- 버튼·검색창·모달·컨텍스트 메뉴·토스트 여백을 축소하고, 그리드 뷰(카드/썸네일)와 모바일 레이아웃을 정리했습니다.

### 2. 선택 & 일괄 작업 흐름

- 목록 헤더에 전체 선택 체크박스(부분 선택 표시)를 추가하고, 선택 시 헤더가 `N개 선택됨 · 다운로드 · 삭제 · 선택 해제` 바로 전환됩니다.
- 행 빈 영역 클릭, `Shift+클릭` 범위 선택, 방향키 + `Space`, 드래그 영역 선택, `Ctrl+A`, `Esc` 해제를 지원하며 모든 선택 경로가 단일 상태 모델로 동기화됩니다.
- 1개 선택 시 ZIP 없이 즉시 다운로드, 다중 선택은 ZIP 1회 다운로드(최상위 폴더에서는 항목별 개별 다운로드)합니다.
- 검색·정렬로 목록이 다시 그려지면 이전 선택을 초기화하고, 검색 결과 없음 상태를 별도로 표시합니다.

### 3. 버그 수정

- **폴더 다운로드 버튼**이 `/download`로 요청해 오류가 나던 문제 → `/zip`으로 수정.
- **한글 이름 폴더 ZIP**의 `Content-Disposition` 폴백 파일명이 비ASCII여서 전송이 실패하던 문제 수정 (`zip_utils.py`).
- 최상위 폴더에서 선택 다운로드가 항상 404로 실패하던 문제 수정.
- `Esc` 선택 해제, 드래그 선택 반영, `Delete`/`F2` 중복 핸들러(확인창 2회) 수정.
- 목록이 API로 다시 그려진 뒤 드래그 이동이 동작하지 않던 문제 수정(이벤트 위임, 다중 항목 이동 지원). 그리드 썸네일이 새로고침 후 사라지던 문제 수정.
- 컨텍스트 메뉴가 스크롤 상태에서 잘못된 위치에 뜨거나 화면 밖으로 나가던 문제 수정.
- 서버가 업로드 오류를 반환해도 "업로드 완료"로 표시하던 문제 수정. 토스트 메시지의 HTML 해석 제거.
- 모바일 가로 스크롤 및 로그인 화면의 불필요한 API 호출(401/콘솔 오류) 제거.

---

## 📦 다운로드 및 아티팩트 (Artifacts)

| 플랫폼 / 형식 | 파일명 | 설명 |
|---|---|---|
| **Windows 포터블** | `WebSharePro-v7.4.2.exe` | Go 코어 엔진이 번들된 무설치 단일 실행 파일 |

> `updates/latest.json` 서명 매니페스트는 태그 푸시 시 릴리즈 워크플로가 자동 발행합니다.

---

# 🚀 WebShare Pro v7.4.1 Release Notes

> **Release Date:** 2026-10-06  
> **Tag:** `v7.4.1`  
> **Key Highlight:** **감사 후속 수정(ISSUE-001~005) + 테스트 하네스 격리 수정** — 청크 취소 경합, 손상 설정 기동, 휴지통 원자성, 쿼터 공정성, 압축 해제 디스크 검사 및 twin 계약 테스트 안정화

---

## 🌟 개요 (Overview)

WebShare Pro v7.4.1은 `PROJECT_AUDIT.md`(2026-10-06 감사)에서 확정된 잔여 문제 5건과 twin 계약 테스트의 순서 의존적 실패를 수정한 안정화 릴리즈입니다. 데이터 변환 없이 기존 `.webshare_*.json` 상태와 100% 호환됩니다.

---

## 🛠️ 주요 변경 사항 (What's Changed)

### 1. 청크 업로드 취소 경합 해소 (ISSUE-001)

- 병합 진행 중(`COMPLETING`) 취소 요청은 409로 거부되며, 병합 루프는 세션이 사라지면 커밋을 포기하고 temp를 정리합니다.

### 2. 시작 안정성 (ISSUE-002)

- 잘못된 인코딩의 설정 파일은 `.corrupt-<timestamp>`로 백업된 뒤 기본값으로 기동합니다 (시작 거부 해소).

### 3. 휴지통 원자성 (ISSUE-003)

- 이동 전 `pending` 항목을 먼저 기록하고 확정하며, 메타데이터 없는 항목의 self-heal 복원을 지원합니다.

### 4. 다운로드 쿼터 공정성 (ISSUE-004)

- 세션/IP 이중 버킷을 합산 상한으로 통합하고, 단건 다운로드 중단 시 전액 유지 정책을 429 메시지에 분리 표기합니다.

### 5. 압축 해제 안전성 (ISSUE-005)

- 해제 전 디스크 여유 검사 + 실패 시 부분 추출물 정리를 수행합니다.

### 6. 테스트 하네스 격리

- twin 계약 fixture가 live 서버 기동 후 가드 상태(IP 차단·쿼터·세션·메타데이터)를 초기화하고, 테스트용 설정 저장이 개발자 체크아웃의 `webshare_config.json`을 덮어쓰지 않도록 격리합니다.
- `TwinClient`가 keep-alive 전송을 사용하고(Windows loopback RST 회피), POST 재시도로 인한 중복 실행을 방지합니다.

---

## 📦 다운로드 및 아티팩트 (Artifacts)

| 플랫폼 / 형식 | 파일명 | 설명 |
|---|---|---|
| **Windows 포터블** | `WebSharePro_v7.4.1.exe` | Go 코어 엔진이 번들된 무설치 단일 실행 파일 |

> `updates/latest.json` 서명 매니페스트는 태그 푸시 시 릴리즈 워크플로가 자동 발행합니다.

---

# 🚀 WebShare Pro v7.4.0 Release Notes

> **Release Date:** 2026-09-29  
> **Tag:** `v7.4.0`  
> **Key Highlight:** **기능 감사(ISSUE-001~007) 및 성능 감사(PERF-001~008) 수정 반영** — 하이브리드 백엔드 정합성, 데이터 무결성, 전송 상한, 핫패스 최적화

---

## 🌟 개요 (Overview)

WebShare Pro v7.4.0은 v7.3.0 출시 후 진행된 두 차례의 저장소 감사(기능·런타임 안정성 감사 `PROJECT_AUDIT.md`, 성능·확장성 감사 `PERF_AUDIT.md`)에서 확정된 문제들을 수정한 안정화 릴리즈입니다. 데이터 변환 없이 기존 `.webshare_*.json` 상태와 100% 호환됩니다.

---

## 🛠️ 주요 변경 사항 (What's Changed)

### 1. 하이브리드 백엔드 정합성 (ISSUE-001/002/005)

- Go 백엔드가 GUI 네트워크 바인딩(`display_host`)을 존중 — LAN/모바일 QR 접속이 기본 백엔드에서 동작합니다.
- `use_https` + Go 조합은 즉시 실패 처리합니다 (평문 폴백 금지). HTTPS가 필요하면 Python 백엔드(`WEBSHARE_SERVER_BACKEND=python`)를 사용하세요. 설정 탭과 README에 명시했습니다.
- Go 공유 링크 접근이 브라우저용 HTML 페이지(비밀번호 폼·만료/차단 안내)를 렌더합니다. API/AJAX 호출자는 기존 JSON 형태를 유지합니다.

### 2. 데이터 무결성 및 공정성 (ISSUE-004/006/007)

- 버전 복원이 원자적 교체(temp + `os.replace`)로 변경되고, 복원 전 백업 실패 시 복원을 중단합니다.
- 다운로드 쿼터가 실제 전송 바이트 기준으로 정산됩니다 (중단된 전송의 전액 차감 문제 해소, Python·Go 공통).
- 로그인/공유 비밀번호 차단 확정 시 즉시 영속화됩니다 (크래시 시 차단 회피 차단).

### 3. Windows 안정성 (ISSUE-003)

- Windows에서 Go 자식 프로세스의 부모 감시가 실제로 동작합니다. GUI 비정상 종료 시 고아 프로세스가 포트를 점유하지 않습니다.

### 4. 성능·확장성 (PERF-001~008)

- 대용량 폴더 리스팅 베이스 캐시, 트랜스코더 동시 실행 상한(4), `/stream` Range suffix 지원 및 416 `Content-Range`修正, ZIP 생성 상한(5000 항목/10GiB, 초과 시 413), Go 멀티레인지 상한(100), 무제한 공유 링크의 다운로드당 전체 저장소 rewrite 제거, 중복 스캔 해시 청크 256KiB.
- 상세 근거·측정치는 `PERF_AUDIT.md`를 참조하세요.

---

## 📦 다운로드 및 아티팩트 (Artifacts)

| 플랫폼 / 형식 | 파일명 | 설명 |
|---|---|---|
| **Windows 포터블** | `WebSharePro_v7.4.0.exe` | Go 코어 엔진이 번들된 무설치 단일 실행 파일 |
| **소스코드 (ZIP)** | `Source code (zip)` | Go & Python 전체 소스코드 |
| **소스코드 (TAR)** | `Source code (tar.gz)` | 리눅스 / macOS 환경용 아카이브 |

> 참고: 이 빌드는 Windows ARM64 환경에서 생성되었습니다. x64 PC에서는 에뮬레이션으로 실행될 수 있습니다.

### SHA-256 체크섬
```text
WebSharePro-v7.4.0.exe: bd18190aba62493d98dd101b98fa7dd0f62f1489e8233cdf7cf592d248c3af15
```

---

## 🔄 업그레이드 및 설치 가이드 (Upgrade Guide)

1. 기존 실행 중인 WebShare Pro를 정상 종료합니다.
2. 새 `WebSharePro-v7.4.0.exe`를 실행합니다.
3. 기존 공유 폴더의 설정 및 파일, 공유 링크, 휴지통, 메타데이터(`.webshare_*.json`)는 **데이터 변환 작업 없이 그대로 유지**됩니다.
4. 소스코드 사용자: `git pull origin main` 후 `cd go-core && go build -o webshare-core.exe ./cmd/webshare-core`로 바이너리를 갱신하세요.

---

## 🧪 검증 및 테스트 결과 (Verification)

- **Python 확정 테스트**: 206 passed, 1 skipped (신규 회귀 테스트 포함)
- **Go 코어 단위 테스트**: `go test ./...` 전 패키지 통과, `go vet` 깨끗
- **빌드 무결성**: `WebSharePro_v7.4.0.exe --smoke` → `SMOKE_OK`
- 실서버 쌍둥이 계약 테스트(`test_milestone_*`)는 실행 환경(Windows loopback 실서버)의 불안정으로 간헐 실패가 있어 릴리즈 게이트에서 제외했습니다. 기준선에서도 동일하게 발생함을 확인했습니다.

---

---

# 🚀 WebShare Pro v7.3.0 Release Notes

> **Release Date:** 2026-09-26  
> **Tag:** `v7.3.0`  
> **Key Highlight:** **Go 네이티브 코어 엔진 탑재 (Milestone J 완료)** 및 **하이브리드 자동 장애 복구(Auto Fallback)** 아키텍처 적용

---

## 🌟 개요 (Overview)

WebShare Pro v7.3.0은 성능과 신뢰성 모두에서 획기적인 도약을 이뤄낸 메이저 업데이트입니다.  
기존 Python/Flask 기반 서버 코어를 **Go 언어로 완전 재작성한 고성능 네이티브 코어(`go-core`)**로 전환(Milestone J)하여, 기가바이트(GB) 단위 대용량 파일 전송 속도와 동시 접속 처리량을 대폭 향상시켰습니다.

동시에, 만약의 환경 문제로 Go 엔진 구동에 문제가 생길 경우 사용자 개입 없이 **1초 이내에 Python 백엔드로 무중단 자동 전환(Auto Fallback)**되는 이중 안전망을 갖추었습니다.

---

## ⚡ 주요 변경 사항 (What's New)

### 1. ⚡ 고성능 Go 네이티브 서버 코어 기본 탑재 (Default Backend: Go)
- **Goroutine 기반 고동시성 I/O**:
  - Python WSGI 단일 스레드/프로세스 구조 대비 수백 개의 동시 스트리밍 및 파일 다운로드 요청을 극도로 낮은 메모리 점유율로 처리합니다.
- **RFC 7233 멀티파트 바이트 레인지 (206 Partial Content) 완벽 지원**:
  - 다중 스레드 다운로드 가속기 및 대용량 비디오/오디오 시크(Seek) 탐색 시 버퍼링 없이 즉각 응답합니다.
- **NFC 유니코드 파일명 정규화 (`golang.org/x/text`)**:
  - macOS(NFD)와 Windows/Linux(NFC) 간 한글 및 특수문자 파일명 자모 분리 현상을 원천 방지합니다.
- **Twin-Server Contract Parity 달성**:
  - 모든 사용자 인증, CSRF, 세션, 공유 링크, 다운로드 쿼터, 감사 로그(`.webshare_*.json`)가 Python 레퍼런스 구현체와 100% 동일한 스키마로 상호 호환됩니다.

### 2. 🛡️ 무중단 자동 장애 복구 (Resilient Auto Fallback)
- **1초 내 자동 전환**:
  - Go 엔진 실행 파일 누락, 환경 권한 문제, 비정상 크래시 발생 시 프로세스 수퍼바이저([`GoServerProcess`](file:///c:/twbeatles-repos/webshare/webshare_app/server/go_process.py))가 즉시 내장 Python 백엔드로 1초 만에 자동 전환합니다.
- **런타임 백엔드 강제 제어 옵션**:
  - `WEBSHARE_SERVER_BACKEND=go` (기본값)
  - `WEBSHARE_SERVER_BACKEND=python` (기존 Python 레거시 엔진 유지 시)
  - `WEBSHARE_CORE_BIN=/path/to/binary` (별도 빌드된 바이너리 지정 가능)

### 3. 📦 파일 관리 및 미디어 스트리밍 고도화
- **최대 10GB 청크 분할 업로드**: 업로드 도중 네트워크가 끊겨도 마지막 완료 청크부터 즉시 재개
- **디스크 공간 사전 예약(Preflight Reserve)**: 업로드 전 서버 잔여 용량을 확인하여 디스크 고갈 사고 원천 차단
- **동영상 HLS 실시간 스트리밍 & 문서 뷰어**: MKV/AVI/MP4 HLS 트랜스코딩, 오디오 연속 재생, PDF/Word/Excel 인라인 뷰, 30+ 프로그래밍 언어 코드 편집기 내장
- **휴지통 및 버전 롤백**: 삭제 파일 원클릭 복원, 수정 시 최대 5개 이전 버전 자동 보관

### 4. 🔒 보안 및 관리자 기능 강화
- **보안 공유 링크 (Share Link)**: 유효 기간(1시간~무제한), 접근 비밀번호, 다운로드 횟수 제한(예: 3회 후 자동 파기)
- **세분화된 RBAC 권한 제어**: 폴더별 게스트 사용자 대상 `Read`, `Write`, `Delete` 권한 분리 적용
- **SHA-256 중복 파일 검사기**: 중복된 대용량 파일 탐색 및 원클릭 일괄 정리로 디스크 용량 확보
- **Google Drive 클라우드 양방향 동기화**: 안전한 OAuth 인증 및 충돌 방지 정책(덮어쓰기/건너뛰기/이름변경)
- **실시간 감사 로그 (Audit Log) & UPnP 자동 포트포워딩** 지원

---

## 📦 다운로드 및 아티팩트 (Artifacts)

| 플랫폼 / 형식 | 파일명 | 설명 |
|---|---|---|
| **Windows 포터블** | `WebSharePro-v7.3.0.exe` | Go 코어 엔진이 번들된 무설치 단일 실행 파일 |
| **소스코드 (ZIP)** | `Source code (zip)` | Go & Python 전체 소스코드 |
| **소스코드 (TAR)** | `Source code (tar.gz)` | 리눅스 / macOS 환경용 아카이브 |

### SHA-256 체크섬
```text
WebSharePro-v7.3.0.exe: 995d30dcad0f0843597e250495eec4a442158e97ef1bdc5905bf152650f1b4ab
```

---

## 🔄 업그레이드 및 설치 가이드 (Upgrade Guide)

### 기존 v7.2.x 사용자
1. 기존 실행 중인 WebShare Pro를 정상 종료합니다.
2. 새 `WebSharePro-v7.3.0.exe`를 실행합니다.
3. 기존 공유 폴더의 설정 및 파일, 공유 링크, 휴지통, 메타데이터(`.webshare_*.json`)는 **데이터 변환 작업 없이 100% 그대로 유지**됩니다.
4. (또는 데스크톱 GUI 상단의 **[🔄 업데이트 확인]** 버튼을 눌러 원클릭 무중단 자동 업데이트를 진행할 수 있습니다.)

### 소스코드 빌드 사용자
```bash
git pull origin main
# Go 코어 바이너리 빌드
cd go-core
go test ./...
go build -o webshare-core.exe ./cmd/webshare-core
cd ..
# 실행
python main.py
```

### Docker 사용자
```bash
docker compose pull
docker compose up -d
```

---

## 🧪 검증 및 테스트 결과 (Verification)

- **Go 코어 단위 테스트**: `go test ./...` 전 패키지 통과 (Pass)
- **Python 회귀 테스트**: `pytest` 161 passed, 1 skipped
- **Twin Contract Parity 테스트**: Python ↔ Go API 명세 일치 검증 100% 통과
- **보안 검증**: PBKDF2 해시, CSRF 토큰, IP 무차별 대입 차단, Path Traversal 방지 검증 통과
- **패키징 스모크 테스트**: `WebSharePro-v7.3.0.exe --smoke` 정상 통과 (`SMOKE_OK WebShare Pro`)

---

<div align="center">
  <sub>WebShare Pro is an open-source project licensed under the MIT License.</sub>
</div>
