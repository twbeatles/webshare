"""Media streaming endpoints (range streaming, HLS)."""

import mimetypes
import os
import re

from flask import abort, jsonify, request, send_file, session

from config import conf
from security.auth import login_required
from utils.file_utils import get_file_type, get_real_ip, validate_path
from utils.helpers import (
    add_recent_file,
    reserve_combined_download_quota,
    rollback_download_quota,
    settle_download_quota,
)
from utils.log_manager import logger
from utils.request_policy import ensure_path_access
from webshare_app.services.media_service import _recent_owner_key

from ._common import media_bp


def _settling_file_stream(abs_path, byte_start, content_length, reservation):
    """Yield file bytes and settle the quota reservation on completion.

    미디어 스트리밍 할당량은 예약 후 버려졌으나(ISSUE-003) 이제 실제 전송
    바이트로 정산한다: 범위 탐색 연발·HLS 연속 재생·중단 스트림이 일일
    한도를 조기 소진하지 않는다.
    """
    delivered = 0
    try:
        with open(abs_path, "rb") as handle:
            handle.seek(byte_start)
            remaining = content_length
            while remaining > 0:
                data = handle.read(min(1024 * 1024, remaining))
                if not data:
                    break
                remaining -= len(data)
                delivered += len(data)
                yield data
    finally:
        try:
            settle_download_quota(reservation, delivered)
        except Exception:
            pass


# ==========================================


@media_bp.route("/stream/<path:filepath>")
@login_required()
def stream_media(filepath):
    """HTTP Range 요청을 지원하는 미디어 스트리밍"""
    from flask import current_app

    ok, message, status_code = ensure_path_access(filepath, "read")
    if not ok:
        return jsonify({"error": message}), status_code

    is_valid, full_path, error = validate_path(conf.get("folder"), filepath)
    if not is_valid or not os.path.isfile(full_path):
        return abort(404)

    file_size = os.path.getsize(full_path)
    mime_type, _ = mimetypes.guess_type(full_path)
    if not mime_type:
        mime_type = "application/octet-stream"

    client_ip = get_real_ip()
    range_header = request.headers.get("Range")

    if range_header:
        # Range 요청 파싱
        byte_start = 0
        byte_end = file_size - 1

        # First spec only: multi-range answers a single 206 like a plain
        # byte range (documented divergence from Go multipart serving).
        match = re.match(r"bytes=(\d*)-(\d*)\s*$", range_header.split(",")[0].strip())
        if match:
            if match.group(1):
                byte_start = int(match.group(1))
            elif match.group(2):
                byte_start = max(0, file_size - int(match.group(2)))
                byte_end = file_size - 1
            else:
                match = None
            if match is not None and match.group(1) and match.group(2):
                byte_end = int(match.group(2))

        byte_end = min(byte_end, file_size - 1)
        content_length = byte_end - byte_start + 1
        if content_length <= 0:
            unsatisfiable = current_app.response_class(status=416)
            unsatisfiable.headers["Content-Range"] = f"bytes */{file_size}"
            return unsatisfiable
        allowed, limit_msg, quota_reservation = reserve_combined_download_quota(
            session.get("session_id", ""),
            client_ip,
            False,
            projected_bytes=content_length,
            direct_hold=True,
        )
        if not allowed:
            return jsonify({"error": limit_msg}), 429
        # 서빙 직전 재확인 (ISSUE-005)
        if not os.path.isfile(full_path):
            try:
                rollback_download_quota(quota_reservation)
            except Exception:
                pass
            return abort(404)
        if byte_start == 0:
            add_recent_file(
                filepath,
                os.path.basename(full_path),
                get_file_type(os.path.splitext(full_path)[1]),
                owner_key=_recent_owner_key(),
            )

        response = current_app.response_class(
            _settling_file_stream(
                full_path, byte_start, content_length, quota_reservation
            ),
            status=206,
            mimetype=mime_type,
            direct_passthrough=True,
        )
        response.headers["Content-Range"] = f"bytes {byte_start}-{byte_end}/{file_size}"
        response.headers["Content-Length"] = content_length
        response.headers["Accept-Ranges"] = "bytes"
        return response
    else:
        allowed, limit_msg, quota_reservation = reserve_combined_download_quota(
            session.get("session_id", ""),
            client_ip,
            False,
            projected_bytes=file_size,
            direct_hold=True,
        )
        if not allowed:
            return jsonify({"error": limit_msg}), 429
        # 서빙 직전 재확인 (ISSUE-005)
        if not os.path.isfile(full_path):
            try:
                rollback_download_quota(quota_reservation)
            except Exception:
                pass
            return abort(404)
        add_recent_file(
            filepath,
            os.path.basename(full_path),
            get_file_type(os.path.splitext(full_path)[1]),
            owner_key=_recent_owner_key(),
        )

        # 전체 파일 스트리밍 (실제 전송 바이트로 정산)
        response = current_app.response_class(
            _settling_file_stream(full_path, 0, file_size, quota_reservation),
            mimetype=mime_type,
            direct_passthrough=True,
        )
        response.headers["Content-Length"] = file_size
        response.headers["Accept-Ranges"] = "bytes"
        return response


# ==========================================
# HLS 트랜스코딩 스트리밍 (v7.2.3)
# ==========================================


@media_bp.route("/stream/hls/<path:filepath>/index.m3u8")
@login_required()
def stream_hls_playlist(filepath):
    """HLS 플레이리스트 반환 (트랜스코딩 시작)"""
    from features.transcoder import get_transcoder

    ok, message, status_code = ensure_path_access(filepath, "read")
    if not ok:
        return jsonify({"error": message}), status_code

    is_valid, full_path, error = validate_path(conf.get("folder"), filepath)
    if not is_valid or not os.path.exists(full_path):
        return abort(404)

    try:
        client_ip = get_real_ip()
        transcoder = get_transcoder(full_path)

        # 파일이 생성될 때까지 잠시 대기
        for _ in range(20):
            if os.path.exists(transcoder.playlist_path):
                playlist_size = os.path.getsize(transcoder.playlist_path)
                allowed, limit_msg, quota_reservation = reserve_combined_download_quota(
                    session.get("session_id", ""),
                    client_ip,
                    False,
                    projected_bytes=playlist_size,
                    direct_hold=True,
                )
                if not allowed:
                    return jsonify({"error": limit_msg}), 429
                # 플레이리스트는 원자 전송되므로 즉시 전액 정산한다.
                settle_download_quota(quota_reservation, playlist_size)
                add_recent_file(
                    filepath,
                    os.path.basename(full_path),
                    get_file_type(os.path.splitext(full_path)[1]),
                    owner_key=_recent_owner_key(),
                )
                return send_file(
                    transcoder.playlist_path, mimetype="application/vnd.apple.mpegurl"
                )
            import time

            time.sleep(0.5)

        return abort(503, description="Transcoding timeout")
    except Exception as exc:
        from features.transcoder import TranscodeBusyError

        if isinstance(exc, TranscodeBusyError):
            return abort(503, description="Too many concurrent transcodings")
        logger.add(f"트랜스코딩 오류: {exc}", "ERROR")
        return abort(500)


@media_bp.route("/stream/hls/<path:filepath>/<segment>")
@login_required()
def stream_hls_segment(filepath, segment):
    """HLS 세그먼트 반환"""
    from features.transcoder import get_transcoder

    # 세그먼트 파일명 검증
    if not re.match(r"segment_\d+\.ts$", segment):
        return abort(404)

    ok, message, status_code = ensure_path_access(filepath, "read")
    if not ok:
        return jsonify({"error": message}), status_code

    is_valid, full_path, _ = validate_path(conf.get("folder"), filepath)
    if not is_valid:
        return abort(404)

    try:
        # 세션 찾기 (이미 생성되어 있어야 함)
        transcoder = get_transcoder(full_path)
    except Exception as exc:
        from features.transcoder import TranscodeBusyError

        if isinstance(exc, TranscodeBusyError):
            return abort(503, description="Too many concurrent transcodings")
        logger.add(f"트랜스코더 조회 오류: {exc}", "ERROR")
        return abort(500)

    seg_path = os.path.join(transcoder.output_dir, segment)
    if not os.path.isfile(seg_path):
        return abort(404)

    try:
        file_size = os.path.getsize(seg_path)
    except OSError as exc:
        logger.add(f"세그먼트 크기 확인 실패: {exc}", "ERROR")
        return abort(500)

    # 대역폭 제한 확인
    client_ip = get_real_ip()
    allowed, limit_msg, quota_reservation = reserve_combined_download_quota(
        session.get("session_id", ""),
        client_ip,
        False,
        projected_bytes=file_size,
        direct_hold=True,
    )
    if not allowed:
        # HLS는 429를 받으면 재생이 멈출 수 있음.
        # 하지만 정책상 차단해야 함.
        return jsonify({"error": limit_msg}), 429

    try:
        # 세그먼트는 원자 전송되므로 즉시 전액 정산한다.
        settle_download_quota(quota_reservation, file_size)
        return send_file(seg_path, mimetype="video/MP2T")
    except Exception as exc:
        logger.add(f"세그먼트 전송 오류: {exc}", "ERROR")
        return abort(500)
