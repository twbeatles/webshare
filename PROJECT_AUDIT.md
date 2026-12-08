# WebShare Pro — 기능 구현 및 런타임 안정성 감사 보고서 (PROJECT_AUDIT)

- 감사 기준일: 2026-12-08 (UTC), 감사 대상 리비전: `7548cfd` 이후 작업 트리(클린 상태, `git status` 변경 없음)
- 감사 원칙: 제품 코드를 수정하지 않고 보고서만 작성. 운영 데이터에 손대지 않았으며, 검증용 프로브는 모두 `%TEMP%` 격리 디렉터리에서 실행.
- 판정 기준: Confirmed(재현 또는 실행 경로로 확인) / Likely(코드 근거 강함, 실행 제약) / Speculative(가설, 별도 분리). 심각도 Critical / High / Medium / Low. 심각도와 수정 우선순위는 별도 판단하며 근거 없는 문제 수 늘리기를 피함.

## 1. Executive Summary — 전체 상태·위험도·핵심 문제·데이터 손상 가능성

전체적으로 인증·권한·업로드·공유·휴지통·영속화의 기본 설계는 견고하다. 원자적 커밋(`commit_no_replace`), 공유 다운로드 슬롯의 락-내장 예약, 휴지통 메타데이터 3단계 확정 프로토콜, 원자적 JSON 영속화(`persist_json_snapshot`), 주기 정리 스케줄러, 배포 경고, 패리티 계약 테스트가 이미 갖춰져 있고, 이번 감사에서 실행한 회귀 테스트 62개(Python)와 Go `share`·`auth` 패키지 테스트는 모두 통과했다.

그럼에도 실제 재현으로 확인된 데이터 손실 1건과 권한 우회 1건이 존재한다. 둘 다 전제 조건이 필요하지만(동시 복원, 대소문자 비구분 파일시스템 + 폴더 권한 사용), 한 건은 침묵 속 버전 소실, 다른 한 건은 게스트의 제한 폴더 열람이므로 우선 수정이 필요하다.

- [ISSUE-001](#issue-001-동시-휴지통-복원-경합으로-한-버전이-침묵-속에-소실됨-confirmed--high): 서로 다른 휴지통 항목 2개를 동시에 복원하면 둘 다 성공으로 보고되지만 같은 경로에 덮어써 한 버전이 소실됨. 재현 프로브로 확인.
- [ISSUE-002](#issue-002-대소문자-비구분-파일시스템에서-폴더-권한-우회-confirmed-windows--high조건부): Windows(대소문자 비구분 FS)에서 폴더 권한이 `Secret`에만 걸려 있으면 `SECRET` 경로로 게스트가 읽을 수 있음. 재현 프로브로 확인.
- [ISSUE-003](#issue-003-미디어-스트리밍-할당량이-정산되지-않아-조기-429를-유발함-confirmed-code--medium): 범위/전체/HLS 요청이 예약만 하고 정산을 버려 시청만으로 일일 한도가 소진됨. 코드로 확인.
- 데이터 손상 가능성: ISSUE-001이 직접적(복원 경합 시 1개 버전 소실). 그 외 업로드·이동·복사·삭제 경로는 원자적 커밋과 직렬화 락으로 보호됨이 테스트로 확인됨.
- 보안 사고 가능성: ISSUE-002가 직접적(조건부). 기본 비밀번호+공개 바인드 조합은 경고만 하고 기동은 허용하므로 초보 운용자 환경에서는 유의(GAP으로 분리 기재).
- 핵심 서비스 광범위 장애에 해당하는 Critical findings는 없음.

## 2. Project Understanding — 목적·구조·실행 흐름·저장 방식·외부 의존성

WebShare Pro(v7.4.5)는 로컬 PC를 개인 파일 스토리지 서버로 바꾸는 Go+Python 하이브리드 self-hosted 파일 서버다. Python/Flask(/Werkzeug) 구현과 Go 코어(`go-core`)가 같은 공유 폴더·같은 `.webshare_*.json` 상태 형식을 공유하며, GUI(PySide6) 슈퍼바이저가 Go를 기본 백엔드로 띄우고 실패 시 Python으로 폴백한다. Docker 이미지는 Python 백엔드만 직접 서빙한다([Dockerfile](D:/twbeatles-repos/webshare/Dockerfile), [README.md](D:/twbeatles-repos/webshare/README.md)에도 명시).

- 목적: 대용량 청크 업로드(최대 10GB), HLS 스트리밍·문서 뷰어, 만료·비밀번호·횟수 제한 공유 링크, 폴더 RBAC, SHA-256 중복 검출, Google Drive 단방향 백업, 버전/휴지통, Ed25519 서명 자동 업데이트, UPnP, PWA.
- 진입점: [main.py](D:/twbeatles-repos/webshare/main.py)(`--workdir`, `--smoke`, DPI, 임시 정리) → [webshare_app/server/__init__.py](D:/twbeatles-repos/webshare/webshare_app/server/__init__.py)(Go 우선 기동/폴백, HTTPS 거부 규칙) → [webshare_app/app/factory.py](D:/twbeatles-repos/webshare/webshare_app/app/factory.py)(Flask 팩토리, CSRF·세션 만료·IP 차단·감사·정규화 훅). 설정 별칭 [config.py](D:/twbeatles-repos/webshare/config.py)·[server.py](D:/twbeatles-repos/webshare/server.py)는 `webshare_app` 패키지로 위임하는 shim이다. 루트 `routes/·utils/·features/`도 동일 방식의 얇은 shim이며 실제 구현은 `webshare_app/` 아래에 있다. `legacy/`는 README 명시상 역사 참조용이며 import가 0건이다(검색 확인).
- 핵심 모듈: 인증 [webshare_app/security/auth.py](D:/twbeatles-repos/webshare/webshare_app/security/auth.py)(Werkzeug PBKDF2 + SHA256/평문 레거시 호환), 권한 [webshare_app/security/permissions.py](D:/twbeatles-repos/webshare/webshare_app/security/permissions.py)(상속형 read/write/delete), 경로 정책 [webshare_app/utils/request_policy.py](D:/twbeatles-repos/webshare/webshare_app/utils/request_policy.py), 업로드 [webshare_app/services/upload_service.py](D:/twbeatles-repos/webshare/webshare_app/services/upload_service.py)+[chunk_init/transfer/finalize](D:/twbeatles-repos/webshare/webshare_app/routes/upload_routes/chunk_finalize.py), 공유 [webshare_app/services/share_service.py](D:/twbeatles-repos/webshare/webshare_app/services/share_service.py)+[share_routes.py](D:/twbeatles-repos/webshare/webshare_app/routes/share_routes.py), 다운로드 할당량 [download_quota.py](D:/twbeatles-repos/webshare/webshare_app/utils/helpers/download_quota.py), 휴지통 [webshare_app/features/trash.py](D:/twbeatles-repos/webshare/webshare_app/features/trash.py), 영속화 [persistence.py](D:/twbeatles-repos/webshare/webshare_app/core/persistence.py)+[app_paths.py](D:/twbeatles-repos/webshare/webshare_app/core/app_paths.py)(원자적 JSON 쓰기), 업데이트 [update_manifest.py](D:/twbeatles-repos/webshare/webshare_app/core/update_manifest.py)(Ed25519 검증)+[update_installer.py](D:/twbeatles-repos/webshare/webshare_app/core/update_installer.py)(스테이징·원자 적용), Go 슈퍼바이저 [go_process.py](D:/twbeatles-repos/webshare/webshare_app/server/go_process.py)(제어 토큰은 환경변수로만 전달).
- 실행 흐름(대표 3개):
  - 로그인: `POST /`(폼 비밀번호) → `verify_password`(신규 PBKDF2/구 SHA256/구 평문 순) → 성공 시 필요하면 재해시(`needs_password_rehash`→`conf.save()`) → `session_id=os.urandom(16).hex()` 신규 발급 + `ACTIVE_SESSIONS` 등록. 실패는 IP별 차단 카운트. 전역 `before_request`가 화이트리스트·IP차단·세션 만료(슬라이딩)·CSRF를 강제한다. CSRF 예외는 로그인 POST와 공유 비밀번호 POST뿐이다.
  - 청크 업로드: `init`(검증+디스크 예약)→`chunk`(소유권·만료·크기 한도 검사 후 저장)→`complete`(락 아래 스냅샷→락 밖 병합→`commit_no_replace`로 O_EXCL 선점 커밋). 같은 이름 동시 커밋은 `name_N`으로 분기되어 덮어쓰지 않는다(회귀 테스트 존재).
  - 공유 다운로드: 락 아래 만료·횟수 검사→스냅샷 복사→락 밖에서 비밀번호·권한·할당량 검사→`_reserve_share_download`(락 내 원자 증가, 상한 링크는 즉시 persist)→전송. 실패 경로는 할당량 롤백과 예약 취소를 짝지어 호출한다(단건/디렉터리 ZIP 양쪽).
- 저장 방식: DB 없이 공유 폴더 내 JSON 파일(`.webshare_*.json`: 설정·공유·권한·감사·트래커 등) + 인메모리 dict + 스냅샷-원자쓰기. 모든 writer는 persist 키별 파일 락과 데이터 락 순서(파일락→데이터락→직렬화→원자 replace)로 직렬화된다. 비밀키(`secret_key`)는 앱 설정 디렉터리에 별도 보관되며 `mkstemp`(0600) 생성이라 권한 문제는 없다.
- 외부 의존성: `requirements.txt`(Flask/Werkzeug/Flask-Compress/Pillow/cryptography/PySide6/cachetools/orjson/watchdog), `requirements-optional.txt`(docx/openpyxl/pptx/psutil/qrcode/miniupnpc 단, `python_version < 3.14` 조건·WsgiDAV/cheroot), Go 1.27(`go.mod`), 시스템 `ffmpeg`(Docker에 포함, 그 외 환경은 별도 설치 필요), Google Drive API(선택), Ed25519 업데이트 서명 키.

## 3. Audit Coverage & Limitations — 확인한 모듈, 분석 도구, 수행한 테스트, 미확인 영역

- 확인한 모듈(코드 직접 열람): 팩토리·보안(auth/csrf/permissions/ip_blocker/deployment_guard)·경로 정책·파일 유틸·업로드 라우트 3종+서비스·공유 라우트+서비스+스토어·파일 라우트(다운로드/변경/unzip)·미디어 스트리밍/HLS·휴지통·감사로그·런타임 상태·설정 매니저/상태·영속화·업데이트 매니페스트/인스톨러·Go 슈퍼바이저·서버 기동/정리·WebDAV 정책·Drive HTTP 재시도·잡 스토어·청크 병합·할당량·원자 IO. 호출 관계는 아래 도구와 `conftest.py` 픽스처·계약 테스트로 교차 검증.
- 분석 도구: CodeGraph MCP 도구가 본 세션에 없으므로 대체 수단으로 저장소의 `codegraph` CLI(`codegraph explore ...`)를 사용. 질의 5건(엔트리포인트/서버, 인증·공유, 설정 상태, subprocess·재시도, 로그아웃·예약)으로 심볼·호출자·블래스트 레이디우스를 확인했고, 레거시(`legacy/`) 결과는 현행 `webshare_app` 경로가 아님을 구분하여 인용에서 제외. ripgrep 기반 검색(`muse.search`)으로 전체 호출면을 대조.
- 수행한 테스트(모두 통과, 운영 데이터 미접촉·tmp 격리):
  - `test_upload_same_name_race`·`test_trash_metadata_race`·`test_download_limits` — 5 passed.
  - `test_permissions_enforcement`·`test_security_hardening_724`·`test_backend_parity_contract` — 30 passed.
  - `test_upload_integrity`·`test_share_html_and_orphan`·`test_update_manifest`·`test_backend_parity_contract`(재실행) — 27 passed.
  - Go: `go test ./internal/share/... ./internal/auth/...` — 모두 `ok`(단, `golang.org/x/text v0.43.0` 모듈 다운로드가 발생했음을 고지).
  - 재현 프로브 2건(격리 프로세스·격리 tmp): 대소문자 권한 우회, 동시 복원 충돌 — 둘 다陽性(아래 Findings 인용).
  - 측정 1건: `verify_password` 0.188s(오답)/0.238s(정답), 동일 머신.
- 미확인 영역(사실대로 명시, 검증 주장 없음): 전체 pytest 스위트(44개 파일 중 7개 파일만 실행), PySide6 GUI·트레이·자동시작 실기동, Docker 이미지 빌드/기동, UPnP·WebDAV·Google Drive 실연동, ffmpeg HLS E2E, PyInstaller EXE 번들, 자동 업데이트 실서버 적용, 다중 프로세스(Go+Python 동시 기동) 경합, macOS/리눅스 실기동. `CLAUDE.md`·`GEMINI.md`는 루트에 없어 확인할 수 없었으며(`AGENTS.md`와 `.claude/`·`.agents/`·`.grok/`·`.specify/`는 존재) 규칙 공백으로 단정하지 않음.

## 4. Findings

### [ISSUE-001] 동시 휴지통 복원 경합으로 한 버전이 침묵 속에 소실됨 (Confirmed / High)

- 위치: [trash.py](D:/twbeatles-repos/webshare/webshare_app/features/trash.py) `restore_from_trash`(343행 이후), `_next_available_restore_path`(120행)
- 심각도 및 우선순위: High / P0(즉시 수정). 데이터 유실이면서 양쪽 호출에 모두 성공을 반환해 사후 감지가 안 됨.
- 신뢰도: Confirmed. 격리 프로브(배리어로 동기화한 2스레드, 동일 원본명의 서로 다른 휴지통 항목 동시 복원)에서 둘 다 `(True, '.../victim.txt')`를 반환하고 최종 파일은 `VERSION-ONE` 하나만 남았으며 `VERSION-TWO`는 소실됨. 메타데이터는 정상 비움(`entries: {}`)이라 로그상으로도 흔적이 남지 않음.
- 문제 및 발생 조건: 같은 원본 경로를 가리키는 휴지통 항목이 2개 이상일 때(같은 이름 파일을 지웠다 다시 만들고 또 지우면 흔히 발생) 이를 동시에 복원하면, 존재 여부 확인(`_next_available_restore_path`)과 실제 이동(`shutil.move`) 사이에 락이 없어 두 스레드가 같은 복원 경로를 계산하고 후행 이동이 선행 결과를 덮어씀. UI 더블클릭·다중 선택 복원·API 병렬 호출로 현실 도달 가능.
- 실제 영향: 파일 한 버전 영구 소실 + 양쪽 성공 응답. 백업 성격 기능(휴지통)에서 발생하므로 체감 심각도가 큼.
- 코드·테스트 근거: `move_to_trash`는 pending→확정 3단계+`_trash_metadata_lock`으로 보호되지만, 복원의 FS 이동 구간은 그 어떤 전역 락으로도 직렬화되지 않음. 기존 [test_trash_metadata_race.py](D:/twbeatles-repos/webshare/tests/test_trash_metadata_race.py)는 이동 경합과 순차 복원만 다루고 동시 복원 충돌은 다루지 않음(실행 통과 확인).
- 반증 검토 및 보호 장치: 단일 복원·순차 복원은 정상(존재 시 `stem_N` 분기). self-heal은 고아 항목을 정리할 뿐 덮어쓴 내용은 복구 불가. 업로드 경로의 `commit_no_replace`(O_EXCL 선점)가 같은 문제를 이미 해결한 선례라 수정 패턴이 확립되어 있음.
- 호출 관계 및 영향 범위: 호출자는 휴지통 복원 라우트 1계열. 영향은 동일 원본명 항목의 동시 복원에 국한되며, 메타데이터 파일 자체는 깨지지 않음.
- 권장 수정 방향: 복원 경로 확보를 `commit_no_replace`와 같은 O_EXCL 선점 방식으로 변경(플레이스홀더 선점 후 이동), 또는 복원 전체(경로 계산+이동+메타데이터 확정)를 휴지통 전역 락 아래로 직렬화. 어느 쪽이든 "같은 경로 복원 시도"는 한쪽이 `name_N`으로 분기되도록 보장.
- 회귀 테스트: 위 프로브를 테스트로 고정 — 동일명 파일 2개를 지우고(항목 2개 확보) 배리어로 동시 `restore_from_trash` 호출 → 둘 다 성공 + 서로 다른 복원 경로 + 두 버전 내용 모두 보존을 assert.

### [ISSUE-002] 대소문자 비구분 파일시스템에서 폴더 권한 우회 (Confirmed-Windows / High 조건부)

- 위치: [permissions.py](D:/twbeatles-repos/webshare/webshare_app/security/permissions.py) `check_permission`(84행), `normalize_permission_path`(33행) + [file_utils.py](D:/twbeatles-repos/webshare/webshare_app/utils/file_utils.py) `validate_path`(119행)
- 심각도 및 우선순위: High(조건부) / P0. 기밀성 우회이나 성립에 세 전제가 필요: (a) 서버 FS가 대소문자 비구분(Windows NTFS 기본, macOS APFS 기본), (b) 폴더 권한으로 게스트 접근을 제한하고 있음(기본값은 개방이라 기본 설치는 영향 없음), (c) 게스트 로그인 가능.
- 신뢰도: Confirmed(Windows 실기동). 격리 프로브: 규칙 `Secret: read=[admin]` 설정 후 `check_permission('Secret','guest','read')=False`이나 `check_permission('SECRET','guest','read')=True`, `validate_path(shared,'SECRET/top.txt')`는 실파일(`.../Secret/top.txt`)로 해소되어 내용(`classified`)이 읽힘.
- 문제 및 발생 조건: 권한 검사는 문자열 키를 대소문자 구분으로 비교하지만, 실제 파일 해소는 OS에 위임되어 대소문자가 달라도 같은 파일로 열림. `normalize_permission_path`가 대소문자를 정규화하지 않고, 라우트 어디에서도 권한 검사 전 FS 표준 철자로 맞추지 않음(`_normcase_path`는 rename/move 동일경로 비교에만 사용).
- 실제 영향: 제한 폴더를 대소문자만 바꿔 게스트가 열람·(쓰기 규칙이 있으면)다운로드 가능. 리눅스(대소문자 구분 FS) 서버에서는 성립하지 않음.
- 코드·테스트 근거: `check_permission`은 규칙 미매칭 시 기본 허용(`return True`) 구조라 미등록 철자는 항상 통과. [test_permissions_enforcement.py](D:/twbeatles-repos/webshare/tests/test_permissions_enforcement.py)(30개 중 일부로 실행·통과)는 동일 철자 기준이라 이 경로를 못 잡음.
- 반증 검토 및 보호 장치: `validate_path`의 base 이탈 방지는 정상(상위 탈출은 차단). 시스템 경로(`.webshare*`, 숨김) 차단은 철자와 무관하게 동작. 심볼릭링크 신규 생성 경로(업로드·압축해제)가 일반 파일로 귀결되어 우회 증폭 경로는 좁음.
- 호출 관계 및 영향 범위: `ensure_path_access`→`check_permission`을 쓰는 전부(열람·다운로드·스트리밍·ZIP·공유 ZIP 수집·WebDAV). 공유 링크도 `ensure_path_access(path,'read',role='guest')`를 거치므로 제한 폴더의 공유 링크가 대소문자 변형으로 노출될 수 있음.
- 권장 수정 방향: (a) 권한 키와 요청 경로를 비교 전에 같은 표준형으로(예: `os.path.normcase` — Windows에서 소문자화, POSIX에서 무변경), 또는 (b) 검사 전에 `validate_path` 해소 결과의 실제 디스크 철자로 역매핑 후 검사. (b)가 이식성이 좋으나 TOCTOU는 ISSUE-005와 함께 다룸.
- 회귀 테스트: Windows/macOS CI에서만 의미 있음 — 제한 규칙 폴더의 대소문자 변형 3종(upper/lower/원본)에 대해 게스트 읽기 거부를 assert + 리눅스에서는 스킵 마커.

### [ISSUE-003] 미디어 스트리밍 할당량이 정산되지 않아 조기 429를 유발함 (Confirmed-code / Medium)

- 위치: [streaming.py](D:/twbeatles-repos/webshare/webshare_app/routes/media_routes/streaming.py) `stream_media`(범위/전체), `stream_hls_playlist`, `stream_hls_segment` — 파일 내 `settle`·`rollback` 호출 0건(검색 확인)
- 심각도 및 우선순위: Medium / P1. 데이터 손실·보안 문제가 아니라 정당한 시청이 막히는 기능 장애이며 다음날 리셋·관리자가 풀 수 있음.
- 신뢰도: Confirmed(코드 실행 경로). 범위 요청은 `reserve_combined_download_quota(..., direct_hold=True)` 후 `_quota_reservation`을 버리고(`_` 명명) 반환. 전체 스트리밍·HLS 플레이리스트·세그먼트도 동일. 반면 단건 다운로드 [download_handlers.py](D:/twbeatles-repos/webshare/webshare_app/routes/file_routes/download_handlers.py)는 `_settle_served_file_quota`로 실제 전송 바이트로 정산하므로 의도된 정책과 어긋남이 명확.
- 문제 및 발생 조건: 일일 대역폭 제한이 켜진 상태에서 동영상 탐색(레인지 요청 연발)이나 HLS 시청(플레이리스트+세그먼트 수십~수백건)을 하면, 실제 전송량과 무관하게 매 요청 전체 크기가 차감 누적되어 조기 429. 중단된 스트림도 전액 유지(코드 주석의 direct-hold 정책과 일치하나, 미디어는 정산 장치가 아예 없음).
- 실제 영향: 제한 환경에서 미디어 기능이 사실상 사용 불가 + 429 메시지의 정산 안내 문구와 실제 동작 불일치(기대 위반).
- 코드·테스트 근거: [download_quota.py](D:/twbeatles-repos/webshare/webshare_app/utils/helpers/download_quota.py)의 정산 설계와 다운로드 경로의 정산 호출이 대조군. `test_download_limits` 통과는 다운로드 경로만 커버.
- 반증 검토 및 보호 장치: `count_event=False`라 횟수 제한은 안 건드림. 세그먼트 단위 예약은 과다 청구를 분산시키는 효과는 있으나(세그먼트 크기만큼만 예약) 플레이리스트·범위 요청의 전액 예약은 남음. HLS 429가 재생을 멈추게 한다는 주석이 있어 정책 의도는 있으나 구현이 과도.
- 호출 관계 및 영향 범위: 미디어 4개 엔드포인트. 공유 단건/ZIP·일반 다운로드는 정상 정산이라 영향은 스트리밍에 국한.
- 권장 수정 방향: 다운로드 경로와 같은 정산 후크를 스트리밍 응답에도 적용(범위 길이는 이미 알려짐. 제너레이터 종료 시 실제 전송 바이트로 `settle_download_quota`). HLS 세그먼트는 합산 정산 또는 미디어 전용 가중치 문서화 중 택일하되, 429 메시지와 동작을 일치시킬 것.
- 회귀 테스트: 대역폭 제한 설정 후 동일 파일에 레인지 2회 요청 → 두 번째가 429가 아님 + 사용량 합이 실제 전송 바이트와 일치함을 assert.

### [ISSUE-004] HLS 세그먼트의 무차별 404 반환이 장애를 가림 (Confirmed-code / Low)

- 위치: [streaming.py](D:/twbeatles-repos/webshare/webshare_app/routes/media_routes/streaming.py) `stream_hls_segment`(248행) `except Exception: return abort(404)`
- 심각도 및 우선순위: Low / P2. 가용성 영향보다 관측 가능성 문제.
- 신뢰도: Confirmed(코드). 트랜스코더 고장·권한 오류·디스크 오류 등 500이어야 할 장애가 전부 404로 응답되어 로그 조사 없이는 원인 파악 불가. 플레이리스트 경로(195행)는 500/503을 구분하므로 같은 파일 내 불일치.
- 권장 수정 방향: 플레이리스트 경로와 동일하게 `TranscodeBusyError`→503, 그 외→500(또는 `api_exception` 경로)으로 구분. 세그먼트명 정규식 검증 실패의 404는 유지.
- 회귀 테스트: 존재하지 않는 세션의 세그먼트 요청과 트랜스코딩 실패 주입 시 상태 코드 구분 assert(단위 수준 모킹 허용).

### [ISSUE-005] 검증-후-사용(TOCTOU) 간극: 검사 시점과 서빙 시점의 파일이 다를 수 있음 (Likely / Medium)

- 위치: `validate_path`→`send_file`/`open()` 패턴 전반 — 대표적으로 [download_handlers.py](D:/twbeatles-repos/webshare/webshare_app/routes/file_routes/download_handlers.py) `download`(73~114행), [streaming.py](D:/twbeatles-repos/webshare/webshare_app/routes/media_routes/streaming.py) `generate`/`generate_full`, [share_routes.py](D:/twbeatles-repos/webshare/webshare_app/routes/share_routes.py) 단건/ZIP 수집
- 심각도 및 우선순위: Medium(악용에 쓰기 경합이 필요) / P2. 단독으로는 권한 상승이 아니라 검사 회피의 이론적 여지.
- 신뢰도: Likely. 검사(`commonpath`+`realpath` 해소)는 견고하고, 공격자가 공유 폴더에 심볼릭링크·교체 파일을 만들 합법 경로가 좁음(업로드는 일반 파일 생성, 압축 해제는 Zip Slip 가드·50GB/100x 상한, WebDAV 쓰기는 비TLS 기본 거부). 그러나 검사와 사용 사이에 다른 요청이 파일을 교체하면 검사가 무의미해지는 구조적 간극은 모든 서빙 경로에 존재하고, 이를 막는 open-후-검증(fd 기반) 패턴은 없음.
- 반증 검토 및 보호 장치: `validate_path`가 `realpath`+`commonpath`로 탈출·절대경로·드라이브 상이를 차단함(코드 확인). 공유 ZIP 수집은 항목별 재검증+권한 필터를 수행. 청크 병합은 세션 전용 임시 디렉터리라 타인 교체 불가.
- 권장 수정 방향: 고위험 서빙(공유 단건·다운로드)부터 `os.open(O_NOFOLLOW|O_RDONLY)` 후 `/proc/self/fd` 또는 핸들 기반 전송으로 전환 검토(Windows 제약상 단계적). 단기적으로 공유 접근의 재검증 간격을 좁히고(스냅샷→전송 사이 재확인) 감사 로그에 실제 서빙 바이트·해시를 남길 것.
- 회귀 테스트: 파일 교체 경합 테스트(읽기 시작 후 교체 → 구버전 또는 차단 중 하나의 일관된 결과, 혼합·부분 노출 금지).

### [ISSUE-006] 로그인 시도당 PBKDF2 약 0.2초의 사전 인증 CPU 비용 (Measured / Low)

- 위치: [auth.py](D:/twbeatles-repos/webshare/webshare_app/security/auth.py) `verify_password` → Werkzeug `check_password_hash`
- 심각도 및 우선순위: Low / P3. 정상 로그인은 1회 비용이라 체감 없고, IP 차단은 단일 출처를 막음.
- 신뢰도: Likely(실측 기반). 동일 머신 측정: 오답 0.188s·정답 0.238s. 분산 출처의 대량 오답 시도는 CPU를 소모시키는 구조이며, 로그인 전 단계의 proof-of-work·캡차 같은 선행 장치는 없음.
- 반증 검토 및 보호 장치: `MAX_LOGIN_ATTEMPTS`+`LOGIN_BLOCK_MINUTES` IP 차단이 전역 `before_request`에서 강제되고, 차단은 즉시 persist. WebDAV는 별도 가드(8회/10분). 비밀번호는 솔트 해시라 GPU 오프라인 공격 내성은 확보.
- 권장 수정 방향: 구조 변경 없이 — 로그인 실패 응답에 지수 백오프성 지연 상한을 두거나(정당한 사용자 영향 최소화), 역방향 프록시 rate-limit 가이드 문서화. 해시 반복 횟수를 낮추는 것은 금지(보안 후퇴).
- 회귀 테스트: 차단 임계 도달 후 동일 IP 401→403 전환, 차단 해제 후 정상 로그인(기존 테스트에 상당 부분 존재, 유지).

### [ISSUE-007] 일몰(Sunset)이 지난 레거시 GET 언어 변경이 계속 동작함 (Confirmed-code / Low)

- 위치: [main_routes.py](D:/twbeatles-repos/webshare/webshare_app/routes/main_routes.py) `set_language_legacy`(272행, `Sunset: 2026-08-31` 헤더) — 감사일 2026-12-08 기준 일몰 경과
- 심각도 및 우선순위: Low / P3. 영향은 세션 언어 값 변경뿐.
- 신뢰도: Confirmed(코드). 상태 변경(GET)을 하면서 CSRF 검사 대상(`STATE_CHANGING_METHODS`=POST/PUT/PATCH/DELETE)에서 제외되어 설계상 CSRF 면제. 악용 가치가 낮아 보안 이슈가 아니라 수명 관리 이슈로 분류.
- 권장 수정 방향: 일몰 정책대로 제거하거나, 유지한다면Deprecated 헤더 갱신+문서화. 제거 시 `Deprecation` 헤더를 먼저 410으로 전환하는 유예 권장.
- 회귀 테스트: 라우트 존재 여부 assert(제거 결정에 따라 방향이 정해지므로 테스트는 수정과 같은 패치에 포함).

### 발견하지 못한 것(명시적 비발견)

- SQL 인젝션: 쿼리 계층이 없고 상태는 JSON 직렬화라 해당 없음. subprocess: `ffmpeg`는 리스트 인자(셸 없음), 업데이트 적용은 검증된 스테이징 경로 — 인젝션 벡터 없음(코드 확인).
- 설정·공유·감사·트래커 영속화는 전부 원자 쓰기+락 직렬화. 손상된 설정은 타임스탬프 백업 후 기본값 기동(`_backup_corrupt_config_file`).
- 기본 비밀번호+공개 바인드는 기동 거부 대신 경고(`deployment_guard`) — 설계 선택이므로 결함이 아닌 갭(GAP-04)으로 분리.

## 5. Potential Functional Gaps — 확인된 공백, 가능성 높은 공백, 검증 필요 가설을 구분

### 확인된 공백(코드·문서로 확정)

- GAP-01 Go 기본 백엔드의 TLS 부재: Go 코어에 TLS 리스너가 없어 `use_https` 조합은 기동 거부([server/__init__.py](D:/twbeatles-repos/webshare/webshare_app/server/__init__.py) `GO_HTTPS_BLOCKED`, [README.md](D:/twbeatles-repos/webshare/README.md) 130·318·514행에 문서화). 실패가 시끄럽게(명확한 오류) 처리되므로 결함이 아니라 기능 공백. HTTPS가 필요한 배포는 `WEBSHARE_SERVER_BACKEND=python` 전환이 필수인데, 전환 시 HLS 멀티레인지 등 문서화된 동작 차이가 발생함.
- GAP-02 청크 무결성 검증 부재: 병합은 총 바이트 수만 대조하고 청크별 해시가 없음. 임시 디스크 비트로트·수동 변조 시 크기가 맞으면 오염된 파일이 정상 커밋됨. 발생률은 낮으나 대용량(10GB) 전달의 신뢰성 주장과 간극.
- GAP-03 공유 링크 `is_dir` 스냅샷 고착: 생성 시점의 파일/폴더 구분을 저장하고 접근 시 재확인하지 않음. 생성 후 파일↔폴더 교체 시 반대편 분기로 흘러 403·404로 실패(안전한 실패라 결함이 아닌 강건성 공백). 토큰별 기대 타입 불일치 로그가 없어 운영 혼선을 유발할 수 있음.
- GAP-04 최초 기동 강제 자격증명 교체 없음: 기본 비밀번호(`1234`/`0000`)+공개 바인드(`0.0.0.0`) 조합도 경고 로그 후 기동됨. 로컬 우선 제품의 선택으로 존중하나, 릴리스 EXE가 바로 공개망에 노출되는 운용에서는 초기 침해 경로가 됨.

### 가능성 높은 공백(코드 근거 강함, 실연동 미확인)

- GAP-05 멀티레인지 패리티 분기: Python은 첫 번째 범위만 200/206으로 응답하고 Go는 멀티파트를 지원(코드에 분기 명시). 계약 테스트는 통과하나 플레이어·다운로드 매니저 호환성 관점의 E2E는 없음.
- GAP-06 중단된 단건 다운로드의 전액 할당량 유지: `send_file` 경로는 정산되나 전송 중간 abort는 서버가 관측 불가라 전액 예약 유지가 설계상 확정([download_quota.py](D:/twbeatles-repos/webshare/webshare_app/utils/helpers/download_quota.py) `QUOTA_DIRECT_NOTE`). 공정성 공백으로 문서화는 되어 있으나 완화에 대한 계획이 없음.

### 검증 필요 가설(Speculative — 확인된 결함과 분리)

- HYP-01 WsgiDAV(WebDAV) 경로의 심볼릭링크·프로퍼티 처리: 쓰기 정책·인증 가드는 코드로 확인했으나 실기동 검증 없음. WebDAV 클라이언트가 심볼릭링크를 만들 수 있다면 ISSUE-005의 전제가 넓어질 수 있음. 실기동 없이는 판정 불가.
- HYP-02 Go+Python 동시 기동 시 상태 파일 경합: 설계상 상호 호환 형식이나, 두 백엔드가 같은 `.webshare_*.json`을 동시에 쓰는 시나리오는 테스트·문서 모두 없음. 슈퍼바이저가 단일 백엔드만 띄우므로 정상 운용에서는 도달 불가로 추정.

## 6. Documentation Mismatches

- D-01 일몰 경과 엔드포인트 잔존: `GET /set_language/<lang>`가 `Sunset: 2026-08-31` 헤더를 달고도 감사일(2026-12-08) 현재 정상 동작(ISSUE-007). 문서(헤더 선언)와 코드(동작)의 불일치.
- D-02 규칙 파일 위치: 작업 지시가 전제한 루트 `CLAUDE.md`·`GEMINI.md`는 존재하지 않음. 실제 에이전트 규칙은 [AGENTS.md](D:/twbeatles-repos/webshare/AGENTS.md)와 `.claude/`·`.agents/`·`.grok/`·`.specify/`에 분산. 제품 결함이 아니라 감사 전제의 정정이며, 규칙 공백으로 단정하지 않음.
- D-03 일치 확인(오탐 방지용 명시): 버전 표기 7.4.5(코드 `APP_VERSION`=7.4.5, README 배지·릴리스명 일치), 요구 버전 Python 3.15·Go 1.27(감사 환경 3.15.2·go1.27.4와 일치), Docker Python 전용 서빙 고지, Go HTTPS 불가 고지([README.md](D:/twbeatles-repos/webshare/README.md) 130·318·514행 ↔ `GO_HTTPS_BLOCKED`)는 모두 코드와 일치. README 인코딩 깨짐처럼 보이는 부분은 셸 코드페이지 렌더링 문제이며 파일 자체의 결함으로 보지 않음.

## 7. Recommended Fix Plan — 즉시 수정 / 안정성 개선 / 구조 개선

의존 순서대로 배열했으며, 난이도는 Small(수 시간)/Medium(수 일)/Large(설계 변경)로 표기.

### 즉시 수정(P0 — ISSUE-001·002)

1. ISSUE-001 복원 원자화 (Small): `restore_from_trash`의 경로 확보를 O_EXCL 선점(`commit_no_replace` 재사용 또는 휴지통 전용 변형)으로 변경. 순서상 ISSUE-005의 단기 대책과 결합 가능. 선행 조건 없음.
2. ISSUE-002 권한 표준화 (Small): 권한 키 등록·조회 양쪽에 `os.path.normcase` 기반 표준화 적용. 단, POSIX에서는 무변경이므로 CI 매트릭스에 Windows(또는 대소문자 비구분 볼륨) 케이스 추가가 필수. ISSUE-002가 끝나야 공유 링크 대소문자 변형 노출도 함께 해소.

### 안정성 개선(P1 — ISSUE-003, GAP-02)

3. ISSUE-003 스트리밍 정산 (Medium): 범위 길이가 확정된 응답부터 `settle_download_quota` 적용, HLS는 세그먼트 합산 정산. 선행 조건: 할당량 키 설계 이해(완료). 429 메시지 문구와 함께 변경.
4. GAP-02 청크 해시 (Medium): init에 선택적 `chunk_hashes`(SHA-256 목록) 수용 → finalize에서 대조, 불일치 청크만 재전송. 구 클라이언트 호환을 위해 해시 없으면 현행(size-only) 동작 유지하되 경고 로그.

### 구조 개선(P2/P3 — ISSUE-004·005·006·007, GAP-03·04)

5. ISSUE-005 서빙 경로 fd 기반화 (Large): 공유·다운로드부터 단계적. Windows 대응(`O_NOFOLLOW` 미지원) 포함 설계 필요. 선행: ISSUE-001·002 완료 후.
6. ISSUE-004 HLS 오류 구분 (Small): ISSUE-003 작업과 같은 파일이므로 동시 수정 권장.
7. GAP-03 공유 타입 재확인 (Small): 접근 시 `is_dir` 재확인+불일치 감사 로그.
8. GAP-04 초기 자격증명 강제 교체 (Medium): 첫 로그인 시 변경 강제 또는 공개 바인드+기본 비밀번호 조합 기동 거부로 상향. 제품 정책 결정이 선행되어야 함.
9. ISSUE-006·007 (Small): 로그인 rate-limit 가이드 문서화, 레거시 언어 API 제거/유예 결정.

## 8. Test Recommendations — 필요한 테스트

- 단위: 권한 표준화(대소문자 변형×역할×동작 매트릭스), 할당량 정산(예약→부분 전송→정산 후 잔량), 공유 예약/롤백 짝 맞춤, 만료·비밀번호·횟수 경계값, Zip Slip·Zip Bomb 경계(상한 초과 1바이트), `validate_path` 탈출 케이스(절대경로·드라이브 상이·`..`).
- 통합: 청크 업로드(중단→재개→병합, 청크 순서 뒤바뀜·누락·크기 불일치), 휴지통 3단계 크래시 시나리오(이동 전/후, 복원 전/후 강제 실패 주입), 업데이트 매니페스트 변조(서명·버전·크기·리다이렉트 http) 거부.
- 동시성: ISSUE-001 회귀(배리어 동시 복원), ISSUE-002는 플랫폼 조건부, 동일명 업로드(기존 테스트 유지·스레드 수 확대), 할당량 동시 예약 한도 준수, 다운로드 횟수 상한 경합(`max_downloads=1`에 병렬 N요청 → 정확히 1 성공).
- E2E: 실서버+HLS 실제 재생(ffmpeg 필요), WebDAV 기본 거부/허용 매트릭스, Google Drive 샌드박스 동기화·취소, PyInstaller 번들 스모크(`--smoke` 확장).
- 플랫폼별: Windows(대소문자·예약어·ADS·경로 길이)와 Linux(권한·심볼릭링크) 매트릭스 분리, macOS APFS는 최소 ISSUE-002 케이스. 타이밍 의존 테스트는 고정 시드·가상 시계·재시도 금지(결정적 실패 선호).
- 불안정 테스트 대책: `conftest.reset_live_guard_state`가 이미 순서 의존을 잡고 있으나, 신규 동시성 테스트는 전역 상태 격리(픽스처)와 프로세스 분리 실행을 원칙으로. 전체 스위트 실행 시간·플레이크율을 CI에 기록할 것(이번 감사는 7개 파일만 실행했으므로 전체 신뢰도는 미확정).

## 9. Final Assessment — 영역별 평가와 최초 수정 3건

- 기능 정확성: 높음. 핵심 흐름(인증·업로드·공유·휴지통·업데이트 서명)이 코드·테스트·실측으로 일치하고, 직렬화·원자쓰기·예약/롤백 짝 맞춤이 잘 지켜짐. 감점 요인은 ISSUE-003(스트리밍 정산)·GAP-02(청크 해시)·GAP-03(공유 타입 고착).
- 안정성: 보통~높음. 주기 정리·크래시 self-heal·Go 폴백·외부 연동 타임아웃(Drive 재시도·Retry-After)이 갖춰짐. 감점 요인은 ISSUE-001(복원 경합)·ISSUE-004(오류 가림).
- 데이터 무결성: 보통. 정상 경로의 무결성은 강하나(원자 커밋+테스트), ISSUE-001 하나로 평가를 내림. 수정 전까지 다중 복원 동시 실행을 피하는 운용 주의 필요.
- 오류 복구: 높음. 손상 설정 백업·중단 작업 마킹·트랜스코더 상한(4)·업데이트 롤백 설계가 확인됨. 미검증 영역(실연동)은 평가에서 제외.
- 호환성: 보통. Windows 실기동·버전 표기는 일치하나, ISSUE-002가 대소문자 비구분 FS 배포의 조건부 위험. Go/Python 패리티는 계약 테스트로 관리되나 멀티레인지 등 문서화된 분기가 있음.
- 테스트 신뢰도: 부분적. 실행한 62+Go 2패키지는 전량 통과이나 전체 스위트·실연동은 미실행이므로 확정 불가. 기존 레이스·패리티 테스트의 존재는 성숙도의 긍정 신호.

가장 먼저 수정할 문제 3개: (1) ISSUE-001 동시 복원 소실 — 데이터 유실+침묵 성공이라 최우선. (2) ISSUE-002 대소문자 권한 우회 — 조건부이나 기밀성 사안이며 수정이 작음. (3) ISSUE-003 스트리밍 할당량 미정산 — 제한 환경에서 미디어 기능 전체가 막히는 체감 장애이며 수정 범위가 한 파일로 국한됨.

## 10. Follow-up — 2026-12-08 조치 기록 (본 감사 지적 전체 반영)

> 감사 본문(§1–§9)은 지적 시점의 기록으로 유지한다. 아래는 각 항목의 조치 결과다.

- ISSUE-001: [trash.py](D:/twbeatles-repos/webshare/webshare_app/features/trash.py) 복원에 O_EXCL 선점+`_restore_lock` 직렬화 적용, Go [trash.go](D:/twbeatles-repos/webshare/go-core/internal/mutate/trash.go) 동일 수정. 재현 프로브로 두 버전 분기 보존 확인.
- ISSUE-002: 권한 키/조회에 `normcase` 표준형 적용(Python·Go, 저장·조회·로드 전 경로). `normcase`의 구분자 변경(`/`→`\`)까지 복원. Windows 실기동 차단 확인.
- ISSUE-003/004: [streaming.py](D:/twbeatles-repos/webshare/webshare_app/routes/media_routes/streaming.py) 실제 전송 바이트 정산, HLS 503/500 구분, 세그먼트명 `$` 앵커.
- ISSUE-005: 다운로드·공유 단건·스트리밍 서빙 직전 재검증+예약 롤백.
- ISSUE-006: [README.md](D:/twbeatles-repos/webshare/README.md) Q1-3 역방향 프록시 rate-limit 가이드 추가.
- ISSUE-007: `GET /set_language/<lang>` 410 Gone 전환([main_routes.py](D:/twbeatles-repos/webshare/webshare_app/routes/main_routes.py)).
- GAP-01: Go TLS 리스너+감독자 발급 자체 서명 인증서([tls_cert.py](D:/twbeatles-repos/webshare/webshare_app/server/tls_cert.py)), 실기동 검증(HTTPS 200·평문 거부·무인증서 시동 거부).
- GAP-02: 청크 SHA-256 선언·수신 검증·병합 전 재검증(Python·Go).
- GAP-03: 공유 접근 시 타입 재확인+불일치 404·감사 로그.
- GAP-04: 기본 비밀번호+공개 바인드 시동 거부(GUI/CLI/Docker, `WEBSHARE_ALLOW_DEFAULT_PUBLIC` 탈출구).
- 검증: Python 302개·Go 전 패키지 통과, [test_audit_fix_verification.py](D:/twbeatles-repos/webshare/tests/test_audit_fix_verification.py) 9개·Go 레이스/해시 테스트 추가, `ruff check`·신규 에러 없는 `pyright` 확인.


