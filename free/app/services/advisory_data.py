"""
FortiOS 권고 데이터(취약점·알려진 문제) 묶음 — 서명 확인과 최신화.

앱에는 빌드할 때의 스냅샷(app/data/vuln_db.json)이 들어 있다. 그 뒤에 나온
권고는 **서명된 데이터 묶음(.apodata)** 으로 받는다(2026-12-01 Jayden).

- 두는 곳: APO 폴더의 `updates` 폴더(app_update.py 참조). 인터넷망은 버튼이 받아
  두고, 폐쇄망은 같은 파일을 복사해 넣는다 — 둘 다 같은 길로 읽힌다.
- 받는 곳: apo-public 의 고정 릴리스 `advisory-data` 에 올린 파일 하나.
  사용자 PC 가 Fortinet 사이트를 직접 긁지 않는다 — 사이트 구조가 바뀌면 그날
  모든 사용자의 갱신이 깨지고, 고칠 방법이 새 exe 뿐이 된다.
- **버튼을 누를 때만** 접속한다. 보내는 것은 없다(공개 파일 하나를 GET).
- 폐쇄망: 같은 파일을 다른 PC 에서 받아 '파일로 가져오기'로 넣는다.
- 받은 파일은 **서명을 확인한 뒤에만** 쓴다. 공개키는 앱에 들어 있고 개인키는
  발행 PC 에만 있다 — 파일을 바꿔치기해도 엉터리 권고가 화면에 뜨지 않는다.
- **판정 규칙·설정 문법은 여기로 오지 않는다.** 그것은 코드이고, 조용히 바뀌면
  같은 설정이 어느 날 다른 판정을 받는다(보고서의 규칙 해시가 깨진다). 새 버전으로
  묶어 내보낸다 — 이 모듈은 '새 버전이 있다'고 알려 주기만 한다.

묶음 형식(JSON 텍스트):
    {"apo_advisory_pack": 1, "payload": "<base64(db JSON)>", "signature": "<base64>"}
서명: RSASSA-PKCS1-v1_5 / SHA-256, payload 의 바이트에 대해.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime
from pathlib import Path

from ._data_pubkey import E as _PUB_E, N as _PUB_N

PACK_URL = ("https://github.com/yonguncho/apo-public/releases/download/"
            "advisory-data/apo-advisory-data.apodata")
MAX_PACK_BYTES = 20 * 1024 * 1024
PACK_NAME = "apo-advisory-data.apodata"

_SHA256_DIGEST_INFO = bytes.fromhex('3031300d060960864801650304020105000420')


class PackError(ValueError):
    """화면에 그대로 보여도 되는 문장. 값이 낀 문장은 key·값도 실어 화면이 번역한다."""

    def __init__(self, msg: str, key: str = "", **values):
        super().__init__(msg)
        self.key, self.values = key, values

    def payload(self) -> dict:
        return {"error": str(self), **({"error_key": self.key, **self.values} if self.key else {})}


def _rsa_verify(message: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5(SHA-256) 검증 — 내장 모듈만 쓴다.

    license_checker 의 같은 함수와 **키만 다르다.** 라이선스 검증 코드를 건드리지
    않으려고(민감 경로) 따로 둔다."""
    k = (_PUB_N.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, 'big')
    if s >= _PUB_N:
        return False
    em = pow(s, _PUB_E, _PUB_N).to_bytes(k, 'big')
    digest = hashlib.sha256(message).digest()
    pad_len = k - 3 - len(_SHA256_DIGEST_INFO) - len(digest)
    if pad_len < 8:
        return False
    expected = (b'\x00\x01' + b'\xff' * pad_len + b'\x00'
                + _SHA256_DIGEST_INFO + digest)
    return hmac.compare_digest(em, expected)


def _parse_date(value) -> datetime | None:
    """날짜를 **시간대 없는 UTC** 로 돌려준다. 시간대가 붙은 값('…+09:00')과 없는 값을
    섞어 비교하면 TypeError 가 나 HTML 500 이 됐다(리뷰 게이트 v139)."""
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is not None:
        from datetime import timezone
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def verify_pack(raw: bytes) -> dict:
    """묶음 바이트 → 권고 DB(dict). 서명이 맞지 않거나 모양이 틀리면 PackError."""
    if not raw or len(raw) > MAX_PACK_BYTES:
        raise PackError("This is not an APO advisory data file.")
    try:
        outer = json.loads(raw.decode("utf-8-sig"))
        payload = base64.b64decode(outer["payload"], validate=True)
        signature = base64.b64decode(outer["signature"], validate=True)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise PackError("This is not an APO advisory data file.") from None
    if not isinstance(outer, dict) or outer.get("apo_advisory_pack") != 1:
        raise PackError("This is not an APO advisory data file.")
    if not _rsa_verify(payload, signature):
        # 바꿔치기·손상 — 무엇이 들었든 읽지 않는다
        raise PackError("The advisory data file's signature does not match — "
                        "it was not published by APO or it was altered. "
                        "Nothing was changed.")
    try:
        db = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise PackError("The advisory data file is damaged. Nothing was changed.") from None
    # **종류는 서명된 내용 안에 있어야 한다.** 바깥 표식만 보면, 두 종류의 모양을
    # 다 만족하는 내용 하나를 표식만 바꿔 다른 종류로 쓸 수 있다(재비판 R21).
    if (not isinstance(db, dict) or db.get("kind") != "apo-advisory-data"
            or not isinstance(db.get("cves"), list)
            or not isinstance(db.get("bugs"), dict) or not _parse_date(db.get("generated_at"))):
        raise PackError("The advisory data file is damaged. Nothing was changed.")
    return db


def _user_dir() -> Path:
    root = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CONFIG_HOME")
    return (Path(root) if root else Path.home()) / "APO"


def updates_dirs() -> list[Path]:
    """업데이트 폴더 후보. 앞의 것이 기본이다.

    1) APO 폴더/updates — 사용자에게 알려 주는 곳(폐쇄망에서 파일을 넣는 곳)
    2) 사용자 폴더/APO/updates — APO 폴더에 쓸 수 없을 때(Program Files 등) 받는 곳
    """
    if os.environ.get("APO_UPDATES_DIR"):
        return [Path(os.environ["APO_UPDATES_DIR"])]
    import sys
    if getattr(sys, "frozen", False):
        return [Path(sys.executable).parent / "updates", _user_dir() / "updates"]
    return [Path(__file__).resolve().parents[2] / "updates", _user_dir() / "updates"]


def writable_updates_dir() -> Path:
    """받은 파일을 둘 곳 — 쓸 수 있는 첫 후보."""
    for d in updates_dirs():
        # 지난번에 못 지운 시험 파일(백신이 잠시 잡았던 것)을 먼저 치운다 — 쌓이지 않게
        if d.is_dir():
            for old in d.glob(".apo-write-test-*"):
                try:
                    old.unlink()
                except OSError:
                    pass
        try:
            d.mkdir(parents=True, exist_ok=True)
            # 요청마다 다른 이름 — 화면 새로고침과 다운로드가 겹치면 같은 이름의 시험 파일을
            # 서로 지워, 쓸 수 있는 폴더를 못 쓴다고 판단했다(재비판 R32)
            import uuid
            probe = d / f".apo-write-test-{uuid.uuid4().hex}"
            probe.write_bytes(b"")
        except OSError:
            continue
        try:
            probe.unlink()
        except OSError:
            pass        # 쓸 수는 있다 — 백신이 잠시 잡아 못 지운 것뿐. 다음 후보로 넘어가 또 만들지 않는다(R33)
        return d
    raise PackError("Could not save the advisory data on this PC.")


def stored_pack() -> dict | None:
    """updates 폴더들에 있는 권고 데이터 중 서명이 맞는 가장 새 것. 없으면 None."""
    best = None
    for d in updates_dirs():
        for p in sorted(d.glob("*.apodata")) if d.is_dir() else []:
            try:
                db = verify_pack(p.read_bytes())
            except (OSError, PackError):
                continue
            if best is None or (_parse_date(db.get("generated_at")) or datetime.min) > \
                    (_parse_date(best.get("generated_at")) or datetime.min):
                best = db
    return best


def pick(bundled: dict) -> tuple[dict, str]:
    """앱 내장 스냅샷과 받은 묶음 중 **더 새 것**. (db, 'bundled'|'downloaded')."""
    got = stored_pack()
    b_at = _parse_date(bundled.get("generated_at")) or datetime.min
    if got and (_parse_date(got.get("generated_at")) or datetime.min) > b_at:
        return got, "downloaded"
    return bundled, "bundled"


def install(raw: bytes, current: dict) -> dict:
    """확인한 묶음을 저장한다. 지금 쓰는 것보다 오래됐으면 바꾸지 않는다
    (예전 서명 파일로 되돌리는 것을 막는다)."""
    db = verify_pack(raw)
    new_at = _parse_date(db.get("generated_at"))
    cur_at = _parse_date(current.get("generated_at")) or datetime.min
    if new_at <= cur_at:
        return {"installed": False, "generated_at": current.get("generated_at"),
                "reason": "already_current"}
    d = writable_updates_dir()
    tmp = d / (PACK_NAME + ".tmp")
    tmp.write_bytes(raw)
    os.replace(tmp, d / PACK_NAME)            # 쓰다 끊겨도 반쪽 파일이 남지 않게
    return {"installed": True, "generated_at": db.get("generated_at")}


def fetch_pack(timeout: float = 30.0) -> bytes:
    """고정 주소에서 묶음을 받는다. 보내는 것은 없다."""
    import requests
    try:
        r = requests.get(PACK_URL, timeout=timeout, stream=True,
                         headers={"User-Agent": "APO-advisory-update"})
    except requests.RequestException:
        raise PackError("Could not reach the update server. Check the internet "
                        "connection, or copy the updates folder from a PC that has it.") from None
    if r.status_code != 200:
        raise PackError(f"The update server answered {r.status_code}. Try again later.",
                        key="update_server_status", n=r.status_code)
    import urllib3
    try:
        data = r.raw.read(MAX_PACK_BYTES + 1, decode_content=True)
    except urllib3.exceptions.HTTPError:
        raise PackError("Could not reach the update server. Check the internet "
                        "connection, or copy the updates folder from a PC that has it.") from None
    finally:
        r.close()
    if len(data) > MAX_PACK_BYTES:
        raise PackError("This is not an APO advisory data file.")
    return data
