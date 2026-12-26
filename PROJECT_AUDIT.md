# WebShare Pro — 기능·런타임 안정성 감사 보고서

- 감사 기준일: 2026-12-26
- 대상: `C:\twbeatles-repos\webshare` 체크아웃 전체 (Python/Flask + Go 하이브리드)
- 성격: 읽기 전용 감사. 제품 코드는 수정하지 않았고, 이 보고서만 작성했다.
- 판정 기준: Confirmed(재현 테스트 또는 구체적 실행 경로로 확인) / Likely(코드 근거는 강하나 실행 재현에 제약) / Speculative(추가 검증이 필요한 가설). 심각도는 Critical / High / Medium / Low.

## 1. Executive Summary

전체 상태는 **양호한 편이며, 데이터 파괴로 직결되는 치명 결함은 확인되지 않았다**.
핵심 쓰기 경로(청크 업로드 커밋, 휴지통 이동·복원, 공유 다운로드 횟수 차감)에는
원자적 커밋·락·재검증 같은 보호 장치가 이미 들어 있고, 관련 회귀 테스트도 통과한다.
다만 **배포 형태에 따라 문서가 약속한 것과 실제 동작이 다른 지점**과,
**압축 해제·업데이트 검증·멀티 인스턴스** 같은 경계에서 현실적인 위험이 남는다.

중요한 문제(실제 범위 내):

- Docker 이미지에는 Go 코어가 없고 Python 백엔드만 실행된다. 문서는 Go 코어 기본 + 자동 폴백을
  약속하므로, Docker 사용자는 그 혜택과 성능 특성을 받지 못한다. (ISSUE-001, Medium, Confirmed)
- ZIP 압축 해제는 이름 기반 Zip Slip 검사를 하지만, 압축 해제 과정에서 생기는 심볼릭링크를 통한
  경로 이탈은 막지 못한다. 업로드 권한이 있는 계정이 악용할 수 있다. (ISSUE-002, Medium, Likely)
- 자동 업데이트의 설치 후 검사는 Flask 스모크(`--smoke`)만 수행하고 Go 바이너리·설정·정적자산을
  검증하지 않는다. 코드 스스로도 이 공백을 주석으로 인정하고 있다. (ISSUE-003, Medium, Confirmed)
- CI의 Python 테스트는 Windows에서만 돌고, Linux 전용 분기(프로세스 그룹 종료, 대소문자 구분 등)는
  검증되지 않는다. Docker/Linux가 공식 지원 경로라는 점과 충돌한다. (ISSUE-004, Medium, Confirmed)
- 단일 인스턴스 가드가 없다. 같은 공유 폴더를 두 프로세스가 열면 JSON 상태 파일이
  last-writer-wins로 덮어쓰여 휴지통 메타데이터·공유 링크·권한이 유실될 수 있다. (ISSUE-005, Medium, Likely)

데이터 손상 가능성: 단일 인스턴스 정상 운용 전제에서는 낮다. 모든 영속 쓰기가 원자적 쓰기
(임시 파일 + rename)를 사용하고, 휴지통·청크 병합에는 pending-확정 2단계와 self-heal이 있다.
이중 실행·크래시 중 재시작 같은 비정상 운용에서만 유실 창이 열린다.

## 2. Project Understanding

### 목적과 구조

WebShare Pro(v7.4.5)는 로컬 PC를 파일 공유 서버로 바꾸는 셀프호스트 스토리지다.
Go + Python 하이브리드 아키텍처를 쓴다.

- `main.py`: 진입점. `--smoke`, `--apply-update`, GUI(Tkinter 폴백 포함) 분기, 시작 시 임시 정리.
- `webshare_app/app/factory.py` `create_app()`: Flask 팩토리. orjson, secret_key 영속화,
  세션 쿠키, CSRF 전역 검사, IP 허용·차단, 세션 만료, JSON 오류 정규화, STATS 집계.
- `webshare_app/server/`: 실행기. Go 자식 프로세스 우선(`go_process.py`), 실패 시 Python
  스레드 폴백. `docker_entrypoint.py`는 Werkzeug `make_server`로 Python 백엔드를 직접 띄운다.
- `webshare_app/routes/`: 파일(조회·다운로드·변경), 청크 업로드(초기화·전송·확정·취소),
  휴지통, 공유 링크, 미디어(스트리밍·HLS·편집), 관리자(RBAC·감사·유지보수), 메타데이터·태그.
- `webshare_app/features/`: 휴지통, 공유 링크 저장, 권한, 감사 로그, 트랜스코딩(ffmpeg),
  검색 인덱서, WebDAV, 클라우드 동기(Google Drive), 런타임 상태.
- `webshare_app/services/`: 업로드 세션·디스크 예약, 공유 예약·브루트포스 가드, 클라우드 잡.
- `webshare_app/core/`: 설정 매니저, 원자적 JSON 저장, 업데이트 매니페스트 검증(Ed25519)·적용.
- `go-core/`: Go 백엔드(핸들러·업로드·공유·권한·세션·할당량). Python과 계약 테스트로 parity 유지.
- `legacy/`: v4 모놀리스 등 역사적 참조용. 런타임에서 쓰지 않고 lint 범위에서도 제외된다.

### 실행 흐름

1. `main.py` → `cleanup_temp_files()` → `ensure_runtime_initialized()` → GUI 또는 서버 시작.
2. 요청 → `_global_before_request`(IP 검사 → 세션 만료 → CSRF) → 라우트별
   `login_required` + `ensure_mutation_allowed` + `ensure_path_access` + `validate_path`
   → 핵심 로직 → 원자적 파일/JSON 커밋 → 감사 로그·인덱서 갱신.
3. 청크 업로드: init(검증·디스크 예약·세션 생성) → transfer(크기·해시 제한 저장) →
   finalize(청크 집합·크기·해시 전수 재검증 → 병합 → `commit_no_replace` 원자 확정).
4. 공유 다운로드: 락 안 스냅샷 → 비밀번호·타입·경로 검증 → 할당량·디스크 예약 →
   `_reserve_share_download` 원자 차감 → 전송 → 정산·롤백.

### 저장 방식과 외부 의존성

- DB 없음. 상태는 공유 폴더 안 JSON(`.webshare_trash.json`, `.webshare_share_links.json`,
  `.webshare_*.json`) + 설정 파일(`CONFIG_FILE`, 기본 `webshare_config.json`)에 저장한다.
  쓰기는 전부 임시 파일 후 rename 방식이다.
- 외부 의존성: Flask/Werkzeug, Flask-Compress(선택), Pillow, cryptography(Ed25519),
  PySide6(GUI), cachetools, orjson(선택), watchdog(인덱서), ffmpeg(HLS·썸네일),
  Google Drive API(동기화). 네트워크 타임아웃은 업데이트 매니페스트·아티팩트·Drive
  클라이언트에 명시되어 있다(`UPDATE_REQUEST_TIMEOUT_SECONDS`, 60/120초).

## 3. Audit Coverage & Limitations

### 확인한 모듈과 방법

- CodeGraph MCP(`codegraph_explore`)로 진입점·업로드·권한·휴지통·공유·설정·업데이트의
  심볼 원문과 caller/callee·영향 범위를 조회한 뒤, 해당 파일 원문을 직접 읽어 교차 검증했다.
  CodeGraph가 반환한 trimmed 구간은 원문 리드로 메웠다.
- 추적한 핵심 흐름: 로그인·세션 만료·CSRF-IP 게이트(`factory.py`), 일반 업로드·삭제·
  mkdir·unzip(`mutation_handlers.py`), 청크 init/transfer/finalize/cancel,
  다운로드 단일·ZIP(`download_handlers.py`), 휴지통 이동·복원·비우기(`trash.py`,
  `trash_routes.py`), 공유 생성·접근·횟수 예약(`share_routes.py`, `share_service.py`),
  텍스트 편집 크기 제한(`editing.py`), 범위 스트리밍 정산(`streaming.py`),
  설정 로드·저장·검증(`config/manager.py`), 업데이트 검증·적용
  (`update_manifest.py`, `update_installer.py`), ffmpeg 수명주기(`transcoder.py`),
  WebDAV 인증 가드(`webdav_server.py`), 주기 정리(`server/cleanup.py`,
  `helpers/expiry_cleanup.py`), Docker 진입점·빌드 파일.
- 실행한 테스트(운영 데이터 변경 없음, 패키지 추가 설치 없음):
  `tests/test_upload_same_name_race.py` + `tests/test_trash_metadata_race.py` +
  `tests/test_upload_integrity.py` → 요약 기준 9 passed.
  `tests/test_security_hardening_724.py` + `tests/test_audit_fix_verification.py` →
  요약 기준 22 passed. 전체 376개 중 일부이므로 전체 통과를 주장하지 않는다.
  (PowerShell 래퍼가 pytest-asyncio 설정 경고를 stderr로 받아 종료코드 1을 보고했으나,
  pytest 요약줄은 통과였다.)
- Go 측(`go test ./...`, `-race`)은 이번 세션에서 실행하지 않았고, CI가 담당한다.

### 미확인 영역

- 실제 이중 실행·강제 종료·디스크 가득 상황의 재현, ffmpeg·Drive 실연동,
  Go↔Python 실서버 parity(`tests/quality` live harness) 직접 구동.
- `gui/` 전역(표시 버그가 아닌 런타임 안정성 관점에서만 훑음), `mcps/`·`templates/` 세부,
  PyInstaller 번들(`webshare.spec`)의 실제 동결 빌드.
- AGENTS.md·CLAUDE.md·GEMINI.md는 루트에 존재하지 않아 확인할 수 없었다.

## 4. Findings

### [ISSUE-001] Docker 이미지에 Go 코어가 없음 — 문서는 Go 기본을 약속

- 위치: [Dockerfile](C:\twbeatles-repos\webshare\Dockerfile) 전체 / [docker_entrypoint.py](C:\twbeatles-repos\webshare\docker_entrypoint.py) 90-95행 / [README.md](C:\twbeatles-repos\webshare\README.md) 아키텍처·Quick Start 서술
- 심각도 및 우선순위: Medium / 수정 우선순위 1위 후보
- 신뢰도: Confirmed
- 문제 및 발생 조건: `Dockerfile`에 Go 빌드 단계가 없고, `docker_entrypoint.py`가
  `build_composed_wsgi_app()` + Werkzeug `make_server`로 Python 백엔드를 직접 실행한다.
  README는 "기본 백엔드는 Go, 이상 시 1초 만에 Python 자동 폴백"이라고 설명하므로,
  Docker(NAS·서버 권장 경로) 사용자는 문서와 다른 단일 백엔드로 동작한다.
- 실제 영향: 기능 자체는 동작하지만 Go 코어의 성능 특성(Goroutine I/O, RFC 7233 범위 처리)과
  Go↔Python parity 계약의 효력이 Docker 경로에서는 사라진다. 장애는 아니나 문서 불일치이자
  아키텍처 공백이다.
- 코드·테스트 근거: `Dockerfile`(pip 설치만 수행), `docker_entrypoint.py` 90-95행,
  `webshare_app/server/__init__.py` 101-125행의 Go-우선/폴백 로직과 대조된다.
  CI(`ci.yml`)는 Go를 빌드하지만 Docker 이미지는 그 산출물을 쓰지 않는다.
- 반증 검토 및 보호 장치: Python 폴백 자체는 의도된 설계라 크래시는 없다. 문제는 폴백이 아니라
  기본값이 문서와 다르다는 점이다.
- 호출 관계 및 영향 범위: Docker로 배포된 모든 인스턴스. `go-core` 전체와 parity 계약이 영향권이다.
- 권장 수정 방향: 멀티스테이지 빌드로 Go 바이너리를 이미지에 포함하거나,
  포함하지 않기로 했다면 README·릴리스 노트에 Python-only임을 명시한다.
- 회귀 테스트: Docker 빌드 후 컨테이너 안에서 백엔드 식별(`get_server_bind_info`)이 문서와
  일치함을 단언하는 스모크를 추가한다.

### [ISSUE-002] ZIP 압축 해제가 심볼릭링크 경유 경로 이탈을 검사하지 않음

- 위치: [mutation_handlers.py](C:\twbeatles-repos\webshare\webshare_app\routes\file_routes\mutation_handlers.py) 641-712행 (`unzip_file`)
- 심각도 및 우선순위: Medium / 수정 우선순위 1위 후보
- 신뢰도: Likely (코드 경로 확정, 실제 악성 ZIP 실행은 하지 않음)
- 문제 및 발생 조건: 멤버 이름에 대한 Zip Slip 검사는 있으나(`normpath` + prefix 비교),
  `zf.extractall()`은 심볼릭링크 멤버를 그대로 만든다. 링크 생성 이후 멤버가 그 링크를
  경유하면 최종 기록 위치가 `extract_to` 밖이 될 수 있다. 업로드·변경 권한이 있는
  로그인 계정이 조건이다(외부 익명 접근 아님).
- 실제 영향: 서버 프로세스 권한으로 임의 경로에 파일 쓰기 가능. 공유 폴더 밖 설정·토큰 파일이
  노출될 수 있다.
- 코드·테스트 근거: 649-663행 이름 검사 뒤 709행에서 `extractall` 일괄 해제.
  `islink()`·링크 경유 해석이 어디에도 없다. 기존 테스트는 Zip Slip·Zip Bomb 위주이며
  심볼릭링크 케이스는 확인되지 않았다.
- 반증 검토 및 보호 장치: `validate_path`·`ensure_path_access`는 해제 대상 상위 경로에만
  적용되고 멤버 단위 해석은 하지 않으므로 이 공격을 막지 못한다.
- 호출 관계 및 영향 범위: `/unzip/<path>` 단일 진입점. 성공 시 공유 폴더 밖까지 쓸 수 있다.
- 권장 수정 방향: `extractall` 대신 멤버 단위 수동 해제 + 기록 전 `realpath` 재확인,
  또는 심볼릭링크·절대경로·`..` 멤버를 거부한다. 해제 전 총량·비율 검사는 유지한다.
- 회귀 테스트: 심볼릭링크(외부 경로를 가리키는 링크 + 링크 경유 멤버) 포함 ZIP으로
  `unzip_file` 호출 → 400 거부와 대상 밖 파일 미생성을 단언한다.

### [ISSUE-003] 업데이트 설치 후 검사가 Go 바이너리·설정·정적자산을 검증하지 않음

- 위치: [update_installer.py](C:\twbeatles-repos\webshare\webshare_app\core\update_installer.py) 191-252행 (독스트링 201-209행이 공백을 스스로 문서화)
- 심각도 및 우선순위: Medium / 수정 우선순위 2위
- 신뢰도: Confirmed
- 문제 및 발생 조건: `apply_staged_update`의 스모크는 `[target, --smoke]` 실행 하나이며,
  이는 Flask `test_client`의 `/healthz`·`/readyz`·정적 1건만 본다. Go 코어 존재·버전,
  바인드/TLS 설정, 전체 정적자산 조합 실패는 검출되지 않는다. 스모크가 통과하면 커밋이
  확정되므로, 검사를 빠져나간 불량은 롤백 없이 배포된다.
- 실제 영향: 업데이트 후 Go 백엔드 기동 실패 → Python 폴백으로 조용히 성능·동작이 바뀌거나,
  누락된 정적자산으로 UI가 깨진 채 확정될 수 있다.
- 코드·테스트 근거: 독스트링이 "known gap"으로 명시. `test_update_installer.py`는
  서명·해시·롤백을 다루지만 설치 후 조합 검증은 다루지 않는다.
- 반증 검토 및 보호 장치: Ed25519 서명·SHA-256·크기 검사가 위변조는 막는다. 문제는 정품
  아티팩트 내부 조합 실패이며, 이는 서명으로 잡히지 않는다.
- 호출 관계 및 영향 범위: 자동 업데이트를 켠 모든 설치. `main.py --apply-update` 경로.
- 권장 수정 방향: 스모크에 Go 바이너리 존재·버전, 바인드 호스트·TLS 페어 준비,
  핵심 정적자산 목록 검사를 추가하거나 `smoke_runner` 주입을 기본 경로에 연결한다.
- 회귀 테스트: Go 바이너리를 제거한 스테이지드 번들로 `apply_staged_update` 실행 →
  실패 + 백업에서 롤백됨을 단언한다.

### [ISSUE-004] CI의 Python 테스트가 Windows 전용 — POSIX 분기가 미검증

- 위치: [ci.yml](C:\twbeatles-repos\webshare\.github\workflows\ci.yml) 23행·70행 (`windows-latest`) /
  [atomic_io.py](C:\twbeatles-repos\webshare\webshare_app\utils\helpers\atomic_io.py) 31-36행 /
  [trash.py](C:\twbeatles-repos\webshare\webshare_app\features\trash.py) 153-158행 /
  [transcoder.py](C:\twbeatles-repos\webshare\webshare_app\features\transcoder.py) 129-162행
- 심각도 및 우선순위: Medium / 수정 우선순위 3위
- 신뢰도: Confirmed (CI 설정 + 코드 분기 존재로 확인, Linux 실패를 재현한 것은 아님)
- 문제 및 발생 조건: `verify`·`live-parity` 잡이 전부 `windows-latest`에서 돈다.
  반면 코드에는 POSIX 전용 분기가 있다: `os.killpg`/`getpgid`(transcoder),
  `normcase`가 항등이라 Windows와 대소문자 처리 가정이 달라지는 권한 키 정규화,
  "이미 존재하는 디렉터리는 Windows에서 접근 거부"라는 주석에 의존한 `PermissionError` 분기.
  Docker/Linux가 공식 지원 경로이므로 미검증 분기가 실제 운영 경로다.
- 실제 영향: Linux에서 트랜스코더 정리·복원 경로 선점·권한 키 충돌이 Windows와 다르게
  동작할 수 있다. 치명도보다 이식성·재현 난이도가 문제다.
- 코드·테스트 근거: `ci.yml` 23·70행, 상기 POSIX 분기들. `go-race`만 ubuntu에서 돈다.
- 반증 검토 및 보호 장치: 분기마다 `try/except` + 폴백이 있어 크래시 가능성은 낮다.
  그러나 폴백이 "조용히 다른 동작"이면 테스트 없이 발견되지 않는다.
- 호출 관계 및 영향 범위: Linux/Docker 배포 전체. 트랜스코딩·복원·권한 모듈.
- 권장 수정 방향: `verify` 잡을 매트릭스(`windows-latest` + `ubuntu-latest`)로 확장하거나,
  최소한 POSIX 분기를 직접 때리는 단위 테스트를 추가한다.
- 회귀 테스트: ubuntu 러너에서 전체 pytest + 트랜스코더 시작·정지 실경로,
  대소문자만 다른 권한 키 2건의 충돌 테스트를 기대 결과(단일 표준형)와 함께 단언한다.

### [ISSUE-005] 단일 인스턴스 가드 없음 — 동일 폴더 이중 실행 시 상태 유실 가능

- 위치: 전역 탐색 결과(대표 상태: [trash.py](C:\twbeatles-repos\webshare\webshare_app\features\trash.py) 20-33행의 프로세스 내 락, [share_links_store.py](C:\twbeatles-repos\webshare\webshare_app\features\share_links_store.py) 48-64행 저장 경로)
- 심각도 및 우선순위: Medium / 구조 개선
- 신뢰도: Likely (가드 부재는 135개 파일 키워드 탐색으로 확인, 이중 실행 재현은 하지 않음)
- 문제 및 발생 조건: 중복 실행 방지(락파일·네임드 뮤텍스 등)가 코드 어디에도 없다.
  두 프로세스가 같은 공유 폴더를 열면 `.webshare_trash.json`·공유 링크·권한·감사 로그가
  양쪽 메모리에 따로 적재된 뒤 저장 시점에 last-writer-wins로 덮어쓴다.
  `_trash_metadata_lock`·`share_links_lock`은 스레드 한정이라 프로세스 간에는 무력하다.
  원자적 쓰기는 파일 찢어짐을 막을 뿐 내용 유실은 막지 못한다.
- 실제 영향: 휴지통 원본 경로·공유 링크·권한 변경이 조용히 사라질 수 있다. 단일 정상 실행에서는
  발생하지 않으며, EXE 이중 실행·Docker+로컬 병행 같은 운용 실수에서 발현한다.
- 코드·테스트 근거: 키워드 탐색(`single instance`, 뮤텍스·락파일·pidfile 변형) 무일치.
  모든 상태 저장이 프로세스 내 락 + 전체 스냅샷 덮어쓰기 구조다.
- 반증 검토 및 보호 장치: 서버 시작이 실패하면 폴백이 "대체" 실행이지 병행 실행이 아니므로
  정상 경로에서는 단일 프로세스다. 위험은 사용자 유발 병행에 한정된다.
- 호출 관계 및 영향 범위: 공유 폴더를 바라보는 모든 상태 파일 리더·라이터.
- 권장 수정 방향: 시작 시 공유 폴더 단위 파일락 선점 + 선점 실패 시 명확한 에러 종료.
  단기적으로는 시작 로그에 실행 중 인스턴스 감지 경고를 넣는다.
- 회귀 테스트: 같은 폴더로 앱 팩토리 2개를(락 선점 모킹 하에) 초기화 →
  두 번째 초기화가 거부됨을 단언한다. 멀티프로세스 E2E는 환경 의존이라 선택 사항이다.

### [ISSUE-006] 처리되지 않은 예외 경로에서 `active_connections` 카운터 누수

- 위치: [factory.py](C:\twbeatles-repos\webshare\webshare_app\app\factory.py) 196-231행·241-246행
- 심각도 및 우선순위: Low / 안정성 개선
- 신뢰도: Likely (re-raise 코드 확정, Flask 내부 디스패치 의존 부분은 실행 미확인)
- 문제 및 발생 조건: JSON이 아닌 요청에서 예상 밖 예외가 나면 `_handle_unexpected_exception`이
  다시 raise 한다. 이 경우 `after_request`의 감소 로직을 타지 않아 `STATS["active_connections"]`가
  +1씩 남는다. 반복되면 대시보드·모니터링 수치가 실제와 어긋난다.
- 실제 영향: 관측 지표 왜곡. 요청 처리·데이터 경로에는 영향이 없다.
- 코드·테스트 근거: 148-150행 증가, 225-230행 감소, 246행 `raise exc`.
- 반증 검토 및 보호 장치: `MAX_CONTENT_LENGTH` 초과 등 흔한 실패는 `HTTPException` 핸들러가
  잡으므로 이 누수 경로까지 가지 않는다. 빈도가 낮다.
- 호출 관계 및 영향 범위: `/browse` 등 HTML 경로의 미처리 예외. 모니터링 표시만 영향.
- 권장 수정 방향: `teardown_request`에서 감소를 보장하거나, 카운터를 스코프 가드로 묶는다.
- 회귀 테스트: HTML 경로에 강제 예외를 유발하는 테스트 핸들러 → 500 이후
  `STATS["active_connections"]`가 증가 전과 동일함을 단언한다.

### [ISSUE-007] 청크 finalize가 커밋 성공 뒤에도 500을 반환할 수 있음

- 위치: [chunk_finalize.py](C:\twbeatles-repos\webshare\webshare_app\routes\upload_routes\chunk_finalize.py) 243-270행
- 심각도 및 우선순위: Low / 안정성 개선
- 신뢰도: Likely (코드 경로 확정, 커밋 후 실패 유발은 재현하지 않음)
- 문제 및 발생 조건: `commit_no_replace`로 파일이 확정된 뒤(`committed=True`) 후처리에서
  예외가 나면 세션을 completed로 찍고 500(`chunk upload merge failed`)을 반환한다.
  클라이언트는 실패로 보고하지만 파일은 저장되어 있다.
- 실제 영향: 사용자 혼란 + 불필요한 재시도. 재시도 시 세션이 completed라 멱등 성공을
  반환하므로(54-64행) 데이터 중복·유실은 없다.
- 코드·테스트 근거: 253-262행. 커밋 후 실패 지점이 `_finish_upload_session_success`
  (락·`rmtree(ignore_errors)` 위주)라 발생 확률은 낮다.
- 반증 검토 및 보호 장치: 멱등 재완료 경로가 있어 최종 상태는 수렴한다.
- 호출 관계 및 영향 범위: 대용량 청크 업로드 완료 호출 1건.
- 권장 수정 방향: 커밋 이후 후처리를 커밋 확정과 분리하고, 커밋 성공이 확정적이면 200 + 경고로
  응답하거나 에러 본문에 `committed: true`를 포함한다.
- 회귀 테스트: 후처리(`indexer.update_event`)에 예외를 주입한 finalize → 파일 존재 +
  재호출 시 멱등 200을 단언한다.

### [ISSUE-008] 루트에 남은 운영 잔재와 비밀값 파일

- 위치: [webshare_config.json](C:\twbeatles-repos\webshare\webshare_config.json) / [.gitignore](C:\twbeatles-repos\webshare\.gitignore) 6행·93행
- 심각도 및 우선순위: Low / 즉시 정리(삭제 없이 문서화·가드)
- 신뢰도: Confirmed
- 문제 및 발생 조건: 루트 `webshare_config.json`에 pbkdf2 비밀번호 해시·`secret_key`와 함께
  pytest 임시 경로가 `folder`로 박혀 있다. 과거 테스트 실행이 레포 설정을 덮어쓴 흔적이다.
  `webshare_config.json` 자체는 gitignore(6행)라 커밋되지는 않았다 — 유출이 아니라 위생 문제다.
- 실제 영향: 현재 `conftest.py`가 `CONFIG_FILE`를 tmp로 돌리므로(83-96행) 재발은 막혀 있다.
  잔재 파일이 개발자 실수로 커밋·공유될 여지만 남는다.
- 코드·테스트 근거: 파일 실재 + `.gitignore` 내용 + `conftest.py` 83-96행.
- 반증 검토 및 보호 장치: gitignore로 커밋 유출은 차단되어 있다. `webshare-core.exe`·
  `testprobe.exe`는 루트가 아니라 `go-core/`에 있으며, gitignore + spec 필수 산출물이므로
  정상이다(초안의 "루트 exe" 표현은 검증 과정에서 정정했다).
- 호출 관계 및 영향 범위: 개발 체크아웃 위생. 운영 동작에는 영향 없다.
- 권장 수정 방향: 파일을 직접 지우지 않고(감사 원칙상 운영 데이터 불변), 기여 문서에
  "루트 설정·바이너리는 로컬 전용, 커밋 금지"를 명시하고 `.gitignore`에 루트 `*.exe`
  예방 규칙 + `check_packaging_artifacts.py`에 루트 산출물 금지 검사를 추가한다.
- 회귀 테스트: `check_packaging_artifacts.py`의 루트 exe 금지 검사(신규 `check_no_root_executables`).
  조치 상태: 구현 완료(본 세션).

### 검증된 보호 장치 (오탐 방지를 위해 확인한 사항)

- 동명 업로드 동시 커밋: `commit_no_replace`의 O_EXCL 선점으로 덮어쓰기 없이 `name_N` 확정.
  `tests/test_upload_same_name_race.py` 통과로 확인했다.
- 휴지통 lost-update·동시 복원 덮어쓰기: 메타데이터 RLock + `_claim_restore_path` 플레이스홀더.
  `tests/test_trash_metadata_race.py` 통과로 확인했다.
- 청크 무결성: 크기 상한(`_save_chunk_with_limits`), 선택적 SHA-256(수신·병합 전 재검증),
  소유권 바인딩, 디스크 예약. `tests/test_upload_integrity.py` 통과로 확인했다.
- 공유 횟수 차감: `_reserve_share_download` 원자 차감 + 실패 시 롤백, capped 링크는 매번 영속화.
- 다운로드 TOCTOU: 전송 직전 `validate_path` 재검증(`download_handlers.py` 96-106행,
  `share_routes.py` 386-394행).
- 경로 탈출: `validate_path`가 `realpath` + `commonpath`로 검증하고, `.webshare*`·숨김 경로는
  `is_protected_system_path`가 차단한다. XFF는 신뢰 프록시일 때만 반영된다.
- 로그인 브루트포스: IP 차단 + 공유 비밀번호 시도 차단 + WebDAV 인증 차단이 각각 분리 저장된다.
  `tests/test_security_hardening_724.py` 통과로 확인했다.
- 감사 로그·다운로드 트래커·로그인 시도는 크기 상한·주기 영속·만료 정리가 있다.
  무제한 메모리 증가 경로는 확인되지 않았다.

## 5. Potential Functional Gaps

### 확인된 공백 (Confirmed)

- Docker 경로의 Go 백엔드 부재 (ISSUE-001). 문서와 구현 중 하나를 고쳐야 한다.
- 업데이트 설치 후 조합 검증 부재 (ISSUE-003). 코드가 스스로 인정한 공백이다.
- Linux CI 공백 (ISSUE-004). 지원 플랫폼과 검증 범위가 어긋난다.

### 가능성 높은 공백 (Likely)

- 멀티 인스턴스 동시성 (ISSUE-005). 스냅샷 덮어쓰기 구조 + 프로세스 간 락 부재의 조합은
  유실로 이어지기 쉽다. 재현은 하지 않았으나 코드 근거가 강하다.
- 바이럴 공유 링크의 capped 차감은 다운로드마다 전체 링크 저장(`save_share_links`)을
  수행한다. 인기 링크에서 직렬화 병목이 될 수 있으나 측정하지 않았다.

### 검증 필요 가설 (Speculative — 확인된 버그와 분리)

- `.upload_temp`·`.webshare_transcode` 같은 작업 디렉터리가 폴더 용량·쿼터 집계에 포함되는지
  여부는 확인하지 않았다. 포함된다면 대용량 업로드 중 용량 표시가 왜곡될 수 있다.
- 클라우드 동기화에서 로컬·원격 동시 편집 시 충돌 정책의 실제 동작은 잡 엔진을 깊게 추적하지
  않아 단정하지 않는다.
- 장시간 무중단 운영에서 `TRANSCODE_SESSIONS`·세션 딕셔너리의 정리 주기와 실제 메모리 사용량은
  측정하지 않았다(정리 로직은 존재한다).

## 6. Documentation Mismatches

- Docker 백엔드: README의 "Go 기본 + Python 자동 폴백" 서술과 실제 Python-only 이미지의 불일치
  (ISSUE-001). `Dockerfile`에 Go 언급이 없고, README의 Docker 주의문도 "Go 프로세스 미사용"을
  밝히면서 상위 아키텍처 그림과는 어긋난다.
- 에이전트·기여 규칙 문서 부재: 루트에 AGENTS.md·CLAUDE.md·GEMINI.md가 없다.
  이번 감사는 요청된 파일을 찾지 못해 루트 문서·코드 관례에서 직접 규칙을 도출했다.
  반복 감사·자동화 기여를 위해 최소한의 루트 규칙 문서가 필요하다.
- 명시적으로 불일치가 아닌 것: README 인코딩(바이트 확인 결과 정상 UTF-8, 터미널 렌더링 문제),
  Python 3.15 표기(로컬 3.15.3·CI 3.15로 일치), "10GB 업로드"와 `MAX_CONTENT_LENGTH`
  10GB의 일치, 기본 비밀번호 경고와 `deployment_guard`의 일치.

## 7. Recommended Fix Plan

### 즉시 수정 (작고 독립적)

- ISSUE-008: `.gitignore`에 루트 `*.exe` 추가 + 기여 문서에 로컬 산출물 규칙 명시. 난이도 하.
- ISSUE-006: `teardown_request`에서 카운터 감소 보장. 난이도 하. ISSUE-007과 함께 처리 가능.
- ISSUE-007: 커밋 확정 후 응답에 `committed` 상태 포함. 난이도 하.

### 안정성 개선 (ISSUE-002 → ISSUE-003 → ISSUE-004 순, 서로 독립)

- ISSUE-002: unzip 멤버 단위 해제 + `realpath` 재확인. 난이도 중. 선행 조건 없음.
- ISSUE-003: 스모크에 Go·설정·정적자산 검사 추가. 난이도 중. ISSUE-001 결정(Go 포함 여부)에
  따라 검사 범위가 달라지므로 ISSUE-001 방향 확정 후 착수한다.
- ISSUE-004: CI 매트릭스에 `ubuntu-latest` 추가. 난이도 하~중(러너 시간 증가가 비용).

### 구조 개선 (의존 순서 있음)

- ISSUE-001: Docker 멀티스테이지 Go 빌드 vs 문서 정정 중 선택. 난이도 중. 선택이 ISSUE-003의
  검사 범위와 ISSUE-004의 Linux 테스트 의미를 바꾼다.
- ISSUE-005: 공유 폴더 파일락 선점. 난이도 중. ISSUE-001 이후 Docker+로컬 병행 시나리오와
  함께 설계해야 하므로 마지막에 둔다.

## 8. Test Recommendations

- 단위: unzip 심볼릭링크 거부, `commit_no_replace`·`_claim_restore_path`의 POSIX 분기,
  finalize 커밋 후 실패 응답, `active_connections` 감소 보장, 권한 키 대소문자 충돌.
- 통합: 이중 앱 팩토리의 파일락 거부, 업데이트 스모크의 Go-제거 번들 롤백,
  capped 공유 링크의 동시 다운로드 횟수 상한(`_reserve_share_download` 경합).
- E2E: Docker 이미지에서 백엔드 종류 단언 스모크(ISSUE-001 회귀 방지),
  디스크 가득·ffmpeg 부재·Drive API 장애 시 사용자 메시지 경로.
- 동시성: 청크·복원·공유 경합 테스트는 이미 존재하므로 유지하고, Linux 러너에서도 돌린다.
- 플랫폼별: `ubuntu-latest`에서 전체 pytest 1회 + 트랜스코더 시작·정지 실경로.
  타이밍 의존 테스트(live harness·watcher)는 재시도·타임아웃 예산을 명시하고 flaky 추적용
  격리 라벨을 권장한다.

## 9. Final Assessment

- 기능 정확성: 핵심 경로(인증·권한·업로드·휴지통·공유·설정·업데이트 서명)는 명세대로 동작한다.
  근거는 코드 추적과 31개(9+22) 회귀 테스트 통과다. 전체 376개를 다 돌리지 않았으므로
  "전체 통과"는 주장하지 않는다.
- 안정성: 단일 인스턴스·정상 입력 전제에서 높다. 원자적 쓰기·락·예약·롤백이 촘촘하다.
  이중 실행(ISSUE-005)과 unzip 심볼릭링크(ISSUE-002)가 가장 현실적인 흔들림이다.
- 데이터 무결성: 정상 운용에서 유실 창이 사실상 없다. 휴지통 pending-확정·self-heal,
  청크 해시 재검증, 공유 횟수 원자 차감이 이를 뒷받침한다. 비정상 운용(이중 실행)에서만
  last-writer-wins 유실이 열린다.
- 오류 복구: Go→Python 폴백, 업데이트 롤백, 할당량 롤백, 멱등 재완료가 갖춰져 있다.
  다만 업데이트 스모크 범위(ISSUE-003)와 finalize 응답(ISSUE-007)은 복구 판단 정보를
  덜 준다.
- 호환성: Windows 검증은 강하고 Linux는 약하다(ISSUE-004). Docker가 공식 경로인 만큼
  이 비대칭이 가장 먼저 메워야 할 검증 부채다.
- 테스트 신뢰도: 경쟁·무결성·보안 회귀 테스트가 실효성 있게 짜여 있고 이번 실행에서도
  통과했다. live parity·perf·GUI는 CI 영역으로 남겨두었고 직접 실행하지 않았다.

가장 먼저 수정할 문제 최대 3개:

1. ISSUE-002 unzip 심볼릭링크 검증 공백 — 권한 보유자의 서버 권한 파일 쓰기로 이어질 수 있는
   유일한 현실적 보안 경로다.
2. ISSUE-001 Docker Go 부재 — 문서와 구현 중 하나가 거짓인 상태이므로, 방향 결정이 다른
   수정(스모크·CI)의 전제가 된다.
3. ISSUE-004 Linux CI 공백 — 공식 지원 경로의 미검증 분기를 그대로 두는 것은 재현 어려운
   운영 장애를 예약하는 일이다.

## 10. 조치 기록 (2026-12-26 세션)

사용자 승인에 따라 8개 이슈를 전부 구현했다(제품 코드 수정, 커밋은 하지 않음).
ISSUE-001은 "Go 포함", ISSUE-005는 "시작 거부" 방향으로 확정했다.

- ISSUE-008: `.gitignore` 루트 `*.exe` 예방 규칙, `check_packaging_artifacts.py` 루트 exe
  금지 검사, `CONTRIBUTING.md` 신설. 감사 초안의 "루트 exe" 표현은 검증 과정에서 정정했다
  (`webshare-core.exe`·`testprobe.exe`는 `go-core/`의 정상 산출물).
- ISSUE-006: `after_request` 감소를 `teardown_request`로 이동(미처리 예외 경로 누수 해소).
- ISSUE-007: 커밋 후 실패 응답에 `committed: true`+`filename` 포함, 세션 확정 재시도 방어.
- ISSUE-002: 심볼릭링크 멤버 사전 거부 + 멤버 단위 수동 해제(`realpath` 재확인).
- ISSUE-003: 동결 번들 스모크에 Go 바이너리 존재 검사 추가(소스 실행은 제외).
- ISSUE-001: `Dockerfile` 멀티스테이지 Go 빌드(`/app/webshare-core`), 진입점을
  `start_server()` 슈퍼바이저 경로로 전환, `.dockerignore` 신설, 한/영 README 갱신.
  Docker 기본값이 Go가 되므로 Python 전용 기능(클라우드 동기화·HLS 등)은
  `WEBSHARE_SERVER_BACKEND=python`으로 실행한다. 구 Python-직접 동작을 고정한 테스트 3건을
  새 계약으로 갱신했다(그 중 1건은 이미 구 동작과 어긋나 실패 중이었다).
- ISSUE-005: `webshare_app/core/instance_lock.py` 신설(OS 파일락, 프로세스 내 멱등),
  `main.py`·`docker_entrypoint.py` 시작 시 선점, 실패 시 시작 거부.
- ISSUE-004: `ci.yml`에 `verify-linux`(ubuntu) 잡 추가(Go 빌드·pyright·fast 스위트·Qt 의존성 포함).

검증: `ruff check .` 통과, `pyright` 0 errors, CI fast 서브셋 349 passed·2 skipped,
신규 `tests/test_project_audit_fixes.py` 8개 포함. 미검증 항목: Docker 이미지 빌드
(로컬 데몬 미기동으로 미수행 — 데몬 있는 환경에서 `docker build` 필요),
ubuntu CI 잡(원격 CI 실행 필요).
