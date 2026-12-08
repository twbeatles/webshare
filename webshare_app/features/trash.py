"""
WebShare Pro - Trash and Versioning
휴지통 및 버전 관리
"""

import json
import os
import re
import shutil
import tempfile
import threading
import uuid
from datetime import datetime

from config import TRASH_AUTO_DELETE_DAYS, TRASH_FOLDER_NAME, conf
from utils.log_manager import logger

TRASH_METADATA_FILE = ".webshare_trash.json"

# 메타데이터 load→수정→save를 직렬화한다. 동시 삭제/복원이 서로의 항목을
# 덮어써 원본 경로 정보를 잃는 lost-update를 막는다 (audit ISSUE-004).
_trash_metadata_lock = threading.RLock()


def _update_trash_metadata(mutator) -> bool:
    """락 안에서 메타데이터를 다시 읽고, mutator(entries)가 True를 반환하면 저장한다."""
    with _trash_metadata_lock:
        metadata = _load_trash_metadata()
        entries = metadata.setdefault("entries", {})
        if not mutator(entries):
            return False
        _save_trash_metadata(metadata)
        return True


def extract_original_name_from_trash(trash_name: str) -> str:
    """
    휴지통 파일명에서 원본 파일명 추출.
    형식: YYYYMMDD_HHMMSS_원본파일명 (legacy) 또는
    YYYYMMDD_HHMMSS_uuid32_원본파일명 (move_to_trash 현행).
    """
    modern = re.match(r"^\d{8}_\d{6}_[0-9a-fA-F]{32}_(.+)$", trash_name)
    if modern:
        return modern.group(1)
    legacy = re.match(r"^\d{8}_\d{6}_(.+)$", trash_name)
    if legacy:
        return legacy.group(1)
    return trash_name


def _trash_metadata_path() -> str:
    return os.path.join(conf.get("folder"), TRASH_METADATA_FILE)


def _load_trash_metadata() -> dict:
    path = _trash_metadata_path()
    if not os.path.exists(path):
        return {"entries": {}}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except Exception:
        return {"entries": {}}

    entries = raw.get("entries", {}) if isinstance(raw, dict) else {}
    if isinstance(entries, list):
        entries = {
            str(item.get("trash_name", "") or item.get("id", "")): item
            for item in entries
            if isinstance(item, dict)
        }
    if not isinstance(entries, dict):
        entries = {}
    return {"entries": entries}


def _save_trash_metadata(metadata: dict):
    base_dir = conf.get("folder")
    os.makedirs(base_dir, exist_ok=True)
    path = _trash_metadata_path()
    fd, temp_path = tempfile.mkstemp(
        dir=base_dir, prefix=".webshare_trash_", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(metadata, handle, ensure_ascii=False, indent=2)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def clear_trash_metadata():
    """휴지통 비우기용: 메타데이터 파일을 다른 writer와 직렬화해 삭제한다."""
    with _trash_metadata_lock:
        path = _trash_metadata_path()
        if os.path.exists(path):
            os.remove(path)


def get_trash_metadata_entry(trash_name: str) -> dict:
    metadata = _load_trash_metadata()
    entry = metadata.get("entries", {}).get(os.path.basename(str(trash_name or "")), {})
    return dict(entry) if isinstance(entry, dict) else {}


def _next_available_trash_path(trash_dir: str, trash_name: str) -> tuple[str, str]:
    candidate_name = trash_name
    candidate_path = os.path.join(trash_dir, candidate_name)
    counter = 1
    stem, ext = os.path.splitext(trash_name)
    while os.path.exists(candidate_path):
        candidate_name = f"{stem}_{counter}{ext}"
        candidate_path = os.path.join(trash_dir, candidate_name)
        counter += 1
    return candidate_name, candidate_path


def _next_available_restore_path(path: str) -> str:
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    counter = 1
    while os.path.exists(f"{stem}_{counter}{ext}"):
        counter += 1
    return f"{stem}_{counter}{ext}"


# 복원 경로 선점+이동을 직렬화하는 프로세스 내 락. 존재 확인과 이동 사이의
# 경합을 막는다 (ISSUE-001: 동시 복원이 같은 경로를 계산해 한 버전을 덮어씀).
_restore_lock = threading.Lock()


def _claim_restore_path(path: str, is_dir: bool) -> str:
    """O_EXCL 플레이스홀더로 복원 경로를 선점한다. 호출자는 _restore_lock 보유.

    같은 원본명을 둔 동시 복원이 서로 다른 확정 경로를 받도록 보장한다.
    디렉터리 복원 시에는 플레이스홀더 파일을 제거한 뒤 이동한다 (락 안에서
    수행되므로 프로세스 내 경합은 없다).
    """
    directory = os.path.dirname(path) or "."
    stem, ext = os.path.splitext(os.path.basename(path))
    for counter in range(10000):
        candidate_name = (
            os.path.basename(path) if counter == 0 else f"{stem}_{counter}{ext}"
        )
        candidate = os.path.join(directory, candidate_name)
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            continue
        except PermissionError:
            # Windows는 이미 존재하는 디렉터리(또는 삭제 보류 중인 이름)를
            # 접근 거부로 보고한다: 점유된 것으로 간주하고 다음 후보로.
            if os.path.lexists(candidate):
                continue
            raise
        os.close(fd)
        if is_dir:
            try:
                os.remove(candidate)
            except OSError:
                continue
        return candidate
    raise FileExistsError(f"no available restore name for {path}")


def auto_cleanup_trash() -> int:
    """휴지통 자동 비우기 (오래된 파일 삭제)"""
    base_dir = conf.get("folder")
    trash_dir = os.path.join(base_dir, TRASH_FOLDER_NAME)

    if not os.path.exists(trash_dir):
        return 0

    deleted_count = 0
    now = datetime.now()
    max_age_days = conf.get("trash_auto_delete_days") or TRASH_AUTO_DELETE_DAYS

    # 주기 정리 시점에 self-heal을 함께 수행 (크래시 잔해 복구)
    try:
        self_heal_trash_metadata()
    except Exception:
        pass

    removed_items = []

    try:
        for item in os.listdir(trash_dir):
            item_path = os.path.join(trash_dir, item)
            # 타임스탬프에서 삭제 시간 추출 (형식: YYYYMMDD_HHMMSS_파일명)
            try:
                timestamp_str = item[:15]  # YYYYMMDD_HHMMSS
                deleted_time = datetime.strptime(timestamp_str, "%Y%m%d_%H%M%S")
                age_days = (now - deleted_time).days

                if age_days >= max_age_days:
                    if os.path.isdir(item_path):
                        shutil.rmtree(item_path)
                    else:
                        os.remove(item_path)
                    removed_items.append(item)
                    deleted_count += 1
                    logger.add(f"휴지통 자동 삭제: {item} ({age_days}일 경과)")
            except (ValueError, OSError):
                continue
    except Exception as e:
        logger.add(f"휴지통 자동 비우기 오류: {e}", "ERROR")

    def _drop_removed(entries):
        dropped = [entries.pop(item, None) is not None for item in removed_items]
        return any(dropped)

    if removed_items:
        try:
            _update_trash_metadata(_drop_removed)
        except Exception as exc:
            logger.add(f"휴지통 metadata 저장 실패: {exc}", "ERROR")

    return deleted_count


def self_heal_trash_metadata() -> int:
    """
    휴지통 self-heal: 메타데이터에 없는 휴지통 파일을 재등록하고,
    휴지통 파일이 없는 고아 메타데이터 항목을 정리한다.
    move/restore 크래시 윈도우의 잔해를 복구한다. 재등록한 파일 수를 반환.
    """
    base_dir = conf.get("folder")
    trash_dir = os.path.join(base_dir, TRASH_FOLDER_NAME)
    if not os.path.isdir(trash_dir):
        return 0

    with _trash_metadata_lock:
        return _self_heal_trash_metadata_locked(trash_dir)


def _self_heal_trash_metadata_locked(trash_dir: str) -> int:
    metadata = _load_trash_metadata()
    entries = metadata.setdefault("entries", {})
    healed = 0
    changed = False

    try:
        present = set(os.listdir(trash_dir))
    except OSError:
        return 0

    for item in sorted(present):
        if item in entries or item.startswith("."):
            continue
        # 휴지통 명명 규칙에 맞는 파일만 재등록 (잡파일 제외)
        if not re.match(r"^\d{8}_\d{6}_.+$", item):
            continue
        item_path = os.path.join(trash_dir, item)
        entries[item] = {
            "id": "",
            "original_rel_path": extract_original_name_from_trash(item),
            "trash_name": item,
            "deleted_at": datetime.now().isoformat(),
            "is_dir": os.path.isdir(item_path),
            "healed": True,
        }
        healed += 1
        changed = True
        logger.add(f"휴지통 self-heal 등록: {item}")

    for trash_name in list(entries.keys()):
        if trash_name not in present:
            entries.pop(trash_name, None)
            changed = True
            logger.add(f"휴지통 고아 메타데이터 정리: {trash_name}")

    if changed:
        try:
            _save_trash_metadata(metadata)
        except Exception as exc:
            logger.add(f"휴지통 self-heal 저장 실패: {exc}", "ERROR")
    return healed


def move_to_trash(file_path: str) -> tuple:
    """파일을 휴지통으로 이동 (경로 검증 포함, pending-확정 2단계 기록)"""
    from utils.file_utils import validate_path

    base_dir = conf.get("folder")

    # 경로 검증: base_dir 내부 파일만 휴지통으로 이동 가능
    valid, validated_path, error = validate_path(
        base_dir,
        os.path.relpath(file_path, base_dir) if os.path.isabs(file_path) else file_path,
    )
    if not valid:
        logger.add(f"휴지통 이동 거부 (경로 검증 실패): {file_path}", "WARN")
        return False, "유효하지 않은 경로입니다"

    if not os.path.exists(validated_path):
        return False, "파일을 찾을 수 없습니다"

    trash_dir = os.path.join(base_dir, TRASH_FOLDER_NAME)
    os.makedirs(trash_dir, exist_ok=True)

    filename = os.path.basename(validated_path)
    original_rel_path = os.path.relpath(validated_path, base_dir).replace("\\", "/")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    entry_id = uuid.uuid4().hex
    trash_name, trash_path = _next_available_trash_path(
        trash_dir, f"{timestamp}_{entry_id}_{filename}"
    )

    # 1단계: pending 항목 선기록 (이동 전 크래시 시 self-heal이 정리)
    def _add_pending(entries):
        entries[trash_name] = {
            "id": entry_id,
            "original_rel_path": original_rel_path,
            "trash_name": trash_name,
            "deleted_at": datetime.now().isoformat(),
            "is_dir": False,
            "pending": True,
        }
        return True

    def _drop_entry(entries):
        return entries.pop(trash_name, None) is not None

    try:
        _update_trash_metadata(_add_pending)
    except Exception as e:
        logger.add(f"휴지통 이동 실패: {e}", "ERROR")
        return False, "휴지통으로 이동하는 중 오류가 발생했습니다."

    # 2단계: 실제 이동
    try:
        shutil.move(validated_path, trash_path)
    except Exception as e:
        try:
            _update_trash_metadata(_drop_entry)
        except Exception:
            pass
        logger.add(f"휴지통 이동 실패: {e}", "ERROR")
        return False, "휴지통으로 이동하는 중 오류가 발생했습니다."

    # 3단계: 확정 기록 (실패 시 이동을 되돌려 halfway 커밋 금지)
    def _confirm_entry(entries):
        entry = entries.get(trash_name, {})
        if not isinstance(entry, dict):
            entry = {}
        entry.update(
            {
                "id": entry_id,
                "original_rel_path": original_rel_path,
                "trash_name": trash_name,
                "deleted_at": datetime.now().isoformat(),
                "is_dir": os.path.isdir(trash_path),
            }
        )
        entry.pop("pending", None)
        entries[trash_name] = entry
        return True

    try:
        _update_trash_metadata(_confirm_entry)
        logger.add(f"휴지통 이동: {filename}")
        return True, trash_name
    except Exception as e:
        try:
            shutil.move(trash_path, validated_path)
        except Exception:
            pass
        try:
            _update_trash_metadata(_drop_entry)
        except Exception:
            pass
        logger.add(f"휴지통 이동 실패: {e}", "ERROR")
        return False, "휴지통으로 이동하는 중 오류가 발생했습니다."


def restore_from_trash(trash_name: str, restore_path: str | None = None) -> tuple:
    """
    휴지통에서 파일 복원.

    Args:
        trash_name: 휴지통 내 파일명 (YYYYMMDD_HHMMSS_원본파일명)
        restore_path: 복원 경로 (None이면 기본 폴더로 복원)

    Returns:
        tuple: (success: bool, result_path_or_error: str)
    """
    from utils.file_utils import validate_path

    base_dir = conf.get("folder")
    trash_dir = os.path.join(base_dir, TRASH_FOLDER_NAME)
    safe_trash_name = os.path.basename(str(trash_name or ""))
    trash_path = os.path.join(trash_dir, safe_trash_name)

    if not os.path.exists(trash_path):
        return False, "파일을 찾을 수 없습니다"

    metadata = _load_trash_metadata()
    entry = metadata.get("entries", {}).get(safe_trash_name, {})
    original_rel_path = ""
    if isinstance(entry, dict):
        original_rel_path = str(entry.get("original_rel_path", "") or "").strip("/")

    # 원본 파일명 추출 (metadata가 없는 legacy 항목 호환)
    original_name = extract_original_name_from_trash(safe_trash_name)

    if restore_path is None:
        target_rel_path = original_rel_path or original_name
        valid, validated_path, error = validate_path(base_dir, target_rel_path)
        if not valid:
            logger.add(
                f"휴지통 복원 거부 (유효하지 않은 원본 경로): {target_rel_path}", "WARN"
            )
            return False, "유효하지 않은 복원 파일명입니다"
        restore_path = validated_path
    else:
        # 경로 탐색 공격 방지: restore_path가 base_dir 내부인지 검증
        valid, validated_path, error = validate_path(base_dir, restore_path)
        if not valid:
            logger.add(f"휴지통 복원 거부 (경로 검증 실패): {restore_path}", "WARN")
            return False, "유효하지 않은 복원 경로입니다"
        restore_path = validated_path

    restore_dir = os.path.dirname(restore_path) or base_dir
    os.makedirs(restore_dir, exist_ok=True)

    # pop+save를 먼저 수행: 이동 후 크래시 시 고아 메타데이터가 남지 않고,
    # 저장 후 크래시 시 파일은 휴지통에 남으므로 self-heal이 재등록한다.
    popped = {}

    def _pop_entry(entries):
        entry_obj = entries.pop(safe_trash_name, None)
        if entry_obj is None:
            return False
        popped["entry"] = entry_obj
        return True

    try:
        _update_trash_metadata(_pop_entry)
    except Exception as e:
        logger.add(f"휴지통 복원 실패: {e}", "ERROR")
        return False, "휴지통에서 복원하는 중 오류가 발생했습니다."
    removed_entry = popped.get("entry")

    claimed_path = ""
    is_dir = False
    try:
        is_dir = os.path.isdir(trash_path) and not os.path.islink(trash_path)
        # 경로 선점부터 이동까지 직렬화: 같은 원본명의 동시 복원이 같은
        # 경로를 계산해 덮어쓰는 것을 막는다 (ISSUE-001).
        with _restore_lock:
            claimed_path = _claim_restore_path(restore_path, is_dir)
            shutil.move(trash_path, claimed_path)
        logger.add(f"휴지통 복원: {original_name}")
        return True, claimed_path
    except Exception as e:
        # 이동 실패 시 우리가 만든 빈 플레이스홀더만 정리한다.
        if claimed_path and not is_dir:
            try:
                if os.path.isfile(claimed_path) and os.path.getsize(claimed_path) == 0:
                    os.remove(claimed_path)
            except OSError:
                pass
        if removed_entry is not None:

            def _put_back(entries):
                entries[safe_trash_name] = removed_entry
                return True

            try:
                _update_trash_metadata(_put_back)
            except Exception:
                pass
        logger.add(f"휴지통 복원 실패: {e}", "ERROR")
        return False, "휴지통에서 복원하는 중 오류가 발생했습니다."
