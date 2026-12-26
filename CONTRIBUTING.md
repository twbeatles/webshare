# Contributing to WebShare Pro

## Quick start

- Python 3.15, Go 1.27+ (for `go-core`).
- `python -m pip install -r requirements-dev.txt`
- `cd go-core && go build -o webshare-core.exe ./cmd/webshare-core`

## Gates (run before reporting done)

- Fast tests: `python -m pytest -q --ignore=tests/test_milestone_b_parity.py --ignore=tests/test_milestone_c_contract.py --ignore=tests/test_milestone_def_contract.py`
- Types: `python -m pyright`
- Lint: `ruff check .`
- Packaging: `python scripts/check_packaging_artifacts.py`
- Go: `cd go-core && go vet ./... && go test ./...`

## Local-only artifacts (never commit)

- `webshare_config.json` — local runtime config, may hold password hashes and
  the Flask `secret_key`. Tests redirect it to a tmp dir via `conftest.py`;
  never copy a tmp-filled config back to the repo.
- Repo-root `*.exe` (e.g. manual `go build` outputs) — keep them under
  `go-core/` or delete them. `check_packaging_artifacts.py` fails when they
  sit at the root.
- `shared_files/`, `.webshare_*.json`, logs, `dist/`, `.pytest_tmp/`.

## Notes

- `legacy/` is historical reference only: do not import from it.
- The Docker image builds the Go core with a multi-stage build; the final
  image serves it via the normal supervisor path (no Python-only fallback).
