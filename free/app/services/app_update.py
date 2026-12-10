"""
APO 업데이트 — 인터넷망과 폐쇄망이 **같은 폴더**로 동작한다 (2026-12-01 Jayden).

    APO 폴더(APO.exe 가 있는 곳)\\updates\\
        apo-advisory-data.apodata     ← FortiOS 권고 데이터(서명)
        APO-v139.exe                  ← 새 버전
        apo-release.apomanifest       ← 새 버전의 서명된 확인서(버전·SHA-256·크기)

- 인터넷망: 설정 → 업데이트의 버튼이 이 폴더에 파일을 받아 둔다.
- 폐쇄망: 인터넷 PC 의 updates 폴더를 통째로 복사해 넣는다. 그 뒤는 똑같다.
- APO 는 시작할 때와 '폴더 다시 확인'을 누를 때 이 폴더를 본다. 서명이 맞는
  파일만 쓴다 — 확인서의 SHA-256 과 다른 exe 는 실행하지 않는다.
- 새 버전은 **APO 폴더에** 복사해서 실행한다. 장비 보관소·라이선스·설정이 모두
  exe 옆에 있으므로 그대로 이어진다(updates 폴더에서 바로 실행하면 그것들을 못 찾는다).
- **자동으로 접속하지 않는다.** 인터넷 접속은 버튼을 누를 때뿐이다.

확인서 형식은 권고 데이터 묶음과 같은 서명 봉투를 쓰되 표식이 다르다
(`apo_release_manifest`). 데이터 묶음을 확인서로 돌려쓸 수 없다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

from . import advisory_data as _ad

MANIFEST_NAME = "apo-release.apomanifest"
MANIFEST_URL = ("https://github.com/yonguncho/apo-public/releases/latest/download/"
                + MANIFEST_NAME)
EXE_URL = "https://github.com/yonguncho/apo-public/releases/download/{tag}/{file}"
MAX_EXE_BYTES = 200 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024


UpdateError = _ad.PackError        # 같은 문장 규칙(key·값으로 번역)


_EXE_NAME = re.compile(r"APO-v\d{1,5}\.exe")


def _ver_num(v: str) -> int | None:
    t = str(v or "").strip().lower().lstrip("v").split("-")[0]
    return int(t) if t.isdigit() else None


def verify_manifest(raw: bytes) -> dict:
    """서명된 확인서 → {version, release_date, file, sha256, size}."""
    if not raw or len(raw) > MAX_MANIFEST_BYTES:
        raise UpdateError("This is not an APO release file.")
    try:
        outer = json.loads(raw.decode("utf-8-sig"))
        payload = base64.b64decode(outer["payload"], validate=True)
        signature = base64.b64decode(outer["signature"], validate=True)
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise UpdateError("This is not an APO release file.") from None
    if not isinstance(outer, dict) or outer.get("apo_release_manifest") != 1:
        raise UpdateError("This is not an APO release file.")
    if not _ad._rsa_verify(payload, signature):
        raise UpdateError("The release file's signature does not match — it was not "
                          "published by APO or it was altered.")
    try:
        m = json.loads(payload.decode("utf-8"))
        # 파일 이름은 정확히 APO-vNNN.exe — 드라이브 상대경로(C:x.exe)·ADS(a.exe:b)·
        # 장치 이름·셸 문자가 끼어들 틈을 남기지 않는다(재비판 R21).
        ok = (isinstance(m, dict) and m.get("kind") == "apo-release"
              and _ver_num(m.get("version")) is not None
              and isinstance(m.get("file"), str) and bool(_EXE_NAME.fullmatch(m["file"]))
              and m["file"] == f"APO-{m['version']}.exe"
              and isinstance(m.get("sha256"), str) and len(m["sha256"]) == 64
              and isinstance(m.get("size"), int) and 0 < m["size"] <= MAX_EXE_BYTES)
        date.fromisoformat(str(m.get("release_date")))
    except (ValueError, UnicodeDecodeError, TypeError):
        ok = False
    if not ok:
        raise UpdateError("The release file is damaged.")
    return m


_HASH_CACHE: dict = {}


def _sha256(path: Path, fresh: bool = False) -> str:
    """같은 파일(경로·크기·수정 시각)이면 다시 읽지 않는다 — 설정 화면을 열 때마다
    100 MB 를 해시하지 않게(재비판 R21). 내용이 바뀌면 보통 수정 시각이 바뀐다.

    **실행 직전에는 fresh=True** — 복사(copy2)는 수정 시각을 그대로 옮기므로 크기·시각이
    같은 다른 파일이 캐시를 지나갈 수 있다(재비판 R31)."""
    st = path.stat()
    k = (str(path), st.st_size, st.st_mtime_ns)
    if not fresh and k in _HASH_CACHE:
        return _HASH_CACHE[k]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    _HASH_CACHE[k] = h.hexdigest()
    return _HASH_CACHE[k]


def local_release(current_version: str) -> dict:
    """updates 폴더에 **지금보다 새 버전**이 준비돼 있는가.

    반환: {"ready": bool, ...}. 준비되지 않은 이유(확인서만 있고 exe 가 없다,
    exe 가 확인서와 다르다)도 말한다 — 폐쇄망에서 한 파일만 옮긴 경우다."""
    mine = _ver_num(current_version) or 0
    best = None
    problem = ""
    # 화면이 번역하도록 문장 대신 키와 값도 싣는다(값이 낀 문장은 사전 키가 될 수 없다)
    problem_key, problem_file = "", ""
    for d in _ad.updates_dirs():
        mp = d / MANIFEST_NAME
        if not mp.is_file():
            continue
        try:
            m = verify_manifest(mp.read_bytes())
        except (OSError, UpdateError) as exc:
            problem, problem_key = str(exc), "manifest_invalid"
            continue
        if (_ver_num(m["version"]) or 0) <= mine:
            continue
        exe = d / m["file"]
        if not exe.is_file():
            problem = f"{m['file']} is missing from the updates folder — copy it next to {MANIFEST_NAME}."
            problem_key, problem_file = "exe_missing", m["file"]
            continue
        try:
            mismatch = exe.stat().st_size != m["size"] or _sha256(exe) != m["sha256"]
        except OSError:
            # 탐색기가 아직 복사 중이거나 백신이 잡고 있다 — HTML 500 대신 이유를 말한다(R31)
            problem = (f"{m['file']} could not be read — it may still be copying, or another "
                       "program is using it. Try again in a moment.")
            problem_key, problem_file = "exe_unreadable", m["file"]
            continue
        if mismatch:
            problem = f"{m['file']} does not match its release file (SHA-256). Download it again."
            problem_key, problem_file = "exe_mismatch", m["file"]
            continue
        if best is None or _ver_num(m["version"]) > _ver_num(best["version"]):
            best = {**m, "path": str(exe)}
    if best:
        return {"ready": True, **best, "entitlement_ends": _entitlement_end(),
                "after_entitlement": _after_entitlement(best["release_date"])}
    return {"ready": False, "problem": problem, "problem_key": problem_key,
            "problem_file": problem_file}


def _entitlement_end() -> str | None:
    try:
        from .license_checker import update_window_end
        d = update_window_end()
        return d.isoformat() if d else None
    except Exception:
        return None


def _after_entitlement(release_date: str) -> bool:
    end = _entitlement_end()
    return bool(end and date.fromisoformat(release_date) > date.fromisoformat(end))


def _offline():
    return UpdateError("Could not reach the update server. Check the internet "
                       "connection, or copy the updates folder from a PC that has it.")


def _get(url: str, timeout: float, stream: bool = False, allow_404: bool = False):
    import requests
    try:
        r = requests.get(url, timeout=timeout, stream=stream,
                         headers={"User-Agent": "APO-update"})
    except requests.RequestException:
        raise _offline() from None
    if allow_404 and r.status_code == 404:
        return None
    if r.status_code != 200:
        raise UpdateError(f"The update server answered {r.status_code}. Try again later.",
                          key="update_server_status", n=r.status_code)
    return r


def download_release(current_version: str) -> dict:
    """최신 확인서를 받아 지금보다 새 버전이면 exe 까지 updates 폴더에 받는다."""
    import requests
    # 최신 릴리스에 확인서가 없으면(확인서를 붙이기 전의 릴리스) '새 버전 정보 없음' —
    # 오류가 아니다. 빨간 오류를 띄우면 권고 데이터는 잘 받았는데 실패처럼 보인다.
    import urllib3
    r = _get(MANIFEST_URL, 30, stream=True, allow_404=True)
    if r is None:
        return {"newer": False, "latest": None}
    try:
        raw = r.raw.read(MAX_MANIFEST_BYTES + 1, decode_content=True)
    except (requests.RequestException, urllib3.exceptions.HTTPError):
        # 몸통을 읽다 끊기면 urllib3 오류가 난다(requests 오류가 아니다 — 재비판 R22)
        raise _offline() from None
    finally:
        r.close()
    m = verify_manifest(raw)
    if (_ver_num(m["version"]) or 0) <= (_ver_num(current_version) or 0):
        return {"newer": False, "latest": m["version"]}
    # 손으로 넣은 **더 새** 버전이 이미 준비돼 있으면 그 확인서를 덮어쓰지 않는다
    # (덮어쓰면 그 exe 는 확인서를 잃고 화면은 더 옛 버전을 권한다 — 재비판 R31)
    have = local_release(current_version)
    if have.get("ready") and (_ver_num(have["version"]) or 0) >= (_ver_num(m["version"]) or 0):
        return {"newer": True, "latest": have["version"], "already_ready": True}
    d = _ad.writable_updates_dir()
    exe = d / m["file"]
    if not (exe.is_file() and exe.stat().st_size == m["size"] and _sha256(exe) == m["sha256"]):
        r = _get(EXE_URL.format(tag=m["version"], file=m["file"]), 120, stream=True)
        tmp = d / (m["file"] + ".part")
        h, n = hashlib.sha256(), 0
        try:
            with open(tmp, "wb") as f:
                for chunk in r.iter_content(1 << 20):
                    n += len(chunk)
                    if n > m["size"]:
                        break
                    h.update(chunk)
                    f.write(chunk)
            if n != m["size"] or h.hexdigest() != m["sha256"]:
                raise UpdateError("The downloaded file did not match its signed release file. "
                                  "Nothing was changed — try again.")
            os.replace(tmp, exe)
        except (requests.RequestException, urllib3.exceptions.HTTPError):
            raise _offline() from None
        finally:
            r.close()
            # 끊기거나 디스크가 차도 반쪽 파일(최대 200 MB)을 남기지 않는다
            if tmp.exists():
                tmp.unlink(missing_ok=True)
    (d / MANIFEST_NAME).write_bytes(raw)        # 확인서는 exe 를 다 받은 뒤에 둔다
    return {"newer": True, "latest": m["version"]}


def app_dir() -> Path | None:
    """APO 폴더(exe 가 있는 곳). 개발 실행이면 None — 교체할 exe 가 없다."""
    return Path(sys.executable).parent if getattr(sys, "frozen", False) else None


def apply_release(current_version: str) -> dict:
    """준비된 새 버전을 APO 폴더에 놓고, 지금 APO 가 끝난 뒤 그것을 실행한다."""
    rel = local_release(current_version)
    if not rel.get("ready"):
        # 화면을 그린 뒤 폴더가 바뀌었을 수 있다 — 화면이 번역하도록 키와 파일 이름을 싣는다
        if rel.get("problem_key"):
            raise UpdateError(rel["problem"], key=rel["problem_key"], file=rel.get("problem_file", ""))
        raise UpdateError(rel.get("problem") or "No newer version is in the updates folder.")
    target_dir = app_dir()
    if target_dir is None:
        raise UpdateError("Restarting into a new version works only in the APO app (APO.exe).")
    src = Path(rel["path"])
    dst = target_dir / rel["file"]
    if src.resolve() != dst.resolve():
        try:
            shutil.copy2(src, dst)
        except OSError:
            raise UpdateError(f"Could not copy {rel['file']} into the APO folder. Close other "
                              "programs using it, or copy it there yourself and run it.",
                              key="update_copy_failed", file=rel["file"]) from None
    try:
        same = _sha256(dst, fresh=True) == rel["sha256"]
    except OSError:
        same = False
    if not same:
        raise UpdateError("The copied file does not match its signed release file. Nothing was started.")
    launch(dst)
    return {"started": rel["version"], "file": rel["file"]}


WAIT_ENV = "APO_WAIT_FOR_PORT"
REPLACES_ENV = "APO_REPLACES"


def launch(exe: Path) -> None:
    """새 버전을 **곧바로** 띄운다 — cmd 를 거치지 않는다.

    예전에는 `cmd /c "timeout … & start "" "<경로>""` 를 리스트로 넘겼는데, Python 이
    안쪽 따옴표를 `\"` 로 바꾸고 cmd 는 그것을 모른다. 새 버전은 뜨지 않고 지금 APO
    만 꺼졌다(재비판 R21 실측). 경로에 `%`·`&`·`^` 가 있어도 cmd 가 해석하지 않게,
    프로그램을 직접 실행한다.

    같은 포트를 쓰므로 새 버전은 **포트가 빌 때까지 기다렸다가** 뜬다(WAIT_ENV —
    run.py 가 읽는다). PyInstaller 로 만든 프로그램이 다른 PyInstaller 프로그램을
    띄울 때는 환경을 초기화해야 새 쪽이 옛 쪽의 임시 폴더를 쓰지 않는다.
    """
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("_PYI", "_MEIPASS"))}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    env[WAIT_ENV] = "30"
    # 새 버전이 무엇을 대신하는가 — 그것이 그 폴더의 APO.exe 일 때만 APO.exe 를 바꾼다
    # (사용자가 직접 넣은 더 새 APO.exe 를 덮어쓰지 않게 — 재비판 R23).
    env[REPLACES_ENV] = str(Path(sys.executable).resolve())
    # **자기 콘솔 창을 갖고 뜬다.** APO 는 콘솔 창이 곧 '실행 중' 표시이자 끄는 곳이다.
    # DETACHED_PROCESS 로 띄웠더니 창이 없어 작업 관리자로만 끌 수 있었고, 시작 오류도
    # 보이지 않았다(재비판 R22).
    flags = (getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
             | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
    subprocess.Popen([str(exe)], cwd=str(exe.parent), env=env, creationflags=flags,
                     close_fds=True)


def adopt_as_main_exe(me: Path, seconds: float = 15.0) -> bool:
    """'새 버전으로 다시 시작'으로 뜬 뒤, 같은 폴더의 APO.exe 를 자기로 바꾼다 — 바로가기가
    APO.exe 를 가리키면 다음에도 새 버전이 뜨게(재비판 R22: 계속 옛 버전이 떴다).

    **포트가 비었다고 파일이 풀린 것은 아니다.** 옛 exe 의 PyInstaller 시작 프로세스는
    임시 폴더를 지우느라 1초 남짓 더 살아 있어 APO.exe 가 잠겨 있다(재비판 R23 실측).
    잠시 되풀이해 보고, 끝내 안 되면 임시 파일을 지우고 False."""
    main = me.parent / "APO.exe"
    if me.name.lower() == "apo.exe" or not main.is_file():
        return False
    tmp = me.parent / "APO.exe.new"
    end = time.monotonic() + seconds
    try:
        shutil.copy2(me, tmp)
        while True:
            try:
                os.replace(tmp, main)
                return True
            except PermissionError:
                if time.monotonic() >= end:
                    return False
                time.sleep(0.5)
    except OSError:
        return False
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


class PortBusy(RuntimeError):
    """앞의 APO 가 포트를 놓지 않았다."""


def after_restart(port: int, me: Path) -> list[str]:
    """exe 가 시작할 때 부른다(run.py). '새 버전으로 다시 시작'으로 뜬 것이 아니면 아무것도
    하지 않는다. 그렇게 뜬 것이면 앞의 APO 가 끝나기를 기다리고, 대신한 것이 이 폴더의
    APO.exe 였으면 APO.exe 를 자기로 바꾼다. 화면(콘솔)에 남길 문장을 돌려준다.

    표시값은 **읽자마자 지운다** — 남겨 두면 이 APO 가 여는 브라우저·자식 프로세스가
    물려받아, 거기서 실행한 APO 도 '재시작된 것'으로 착각한다(재비판 R23)."""
    raw = os.environ.pop(WAIT_ENV, None)
    replaces = os.environ.pop(REPLACES_ENV, None)
    if raw is None:
        return []
    try:
        secs = float(raw)
        if not (1.0 <= secs <= 120.0):        # nan·inf·음수도 여기서 걸린다
            secs = 30.0
    except ValueError:
        secs = 30.0
    if not wait_until_port_free(port, secs):
        raise PortBusy(port)
    if not replaces:
        return []
    old = Path(replaces)
    if old.name.lower() != "apo.exe" or old.parent.resolve() != me.parent.resolve():
        return []                             # APO.exe 가 아닌 것을 대신했다 — 건드리지 않는다
    print("[APO] Updating APO.exe to this version...", flush=True)
    if adopt_as_main_exe(me):
        return ["APO.exe now starts this version."]
    return ["Could not replace APO.exe with this version (it is in use or read-only). "
            "Start this file directly, or replace APO.exe yourself."]


def wait_until_port_free(port: int, seconds: float) -> bool:
    """이 포트에 붙을 수 있을 때까지 기다린다(먼저 떠 있던 APO 가 끝나기를)."""
    end = time.monotonic() + seconds
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            if time.monotonic() >= end:
                return False
            time.sleep(0.3)
        finally:
            s.close()


# APO 가 자기 이름(버전)을 답하는 주소 — server.py 의 @app.get("/version")
VERSION_PATH = "/version"


def port_owner(port: int) -> str:
    """이 포트를 누가 쓰는가: "free" | "apo" | "slow" | "other".

    포트에 붙어 보기만 하면 다른 프로그램도 'APO 가 이미 떠 있다'로 보인다(재비판 R24).
    붙을 수 없으면 **그 포트에 APO 인지 물어본다** — /version 이 APO 의 이름을 답한다.
    짧게 한 번 더 시도한다: Windows 는 방금 닫힌 포트를 아주 잠깐 '사용 중'이라 한다.

    - **프록시를 거치지 않는다.** 회사 PC 의 시스템 프록시·HTTP_PROXY 는 127.0.0.1 도
      프록시로 보내, 떠 있는 APO 가 '다른 프로그램'으로 보였다(재비판 R25).
    - **답이 늦으면 "slow".** 큰 파일을 분석 중인 APO 는 몇 초 늦게 답한다. 그때
      '다른 프로그램'이라며 끝내는 것은 틀린 안내지만, 말없이 멈춘 다른 프로그램일 수도
      있다 — run.py 가 브라우저를 열되 창을 남겨 두 경우를 다 말한다(재비판 R26)."""
    if wait_until_port_free(port, 1.0):
        return "free"
    import json as _json
    import socket
    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}{VERSION_PATH}", timeout=5) as r:
            body = _json.loads(r.read(4096).decode("utf-8", "replace"))
        # APO 의 답은 {"version": "v<N>-YYYY-MM-DD", "frozen": …} — 'v' 로 시작하는 버전만 보면
        # 다른 프로그램의 {"version": "v1.2.3"} 도 APO 로 보였다(재비판 R29)
        is_apo = (isinstance(body, dict) and "frozen" in body
                  and re.fullmatch(r"v\d+-\d{4}-\d{2}-\d{2}", str(body.get("version", ""))))
        return "apo" if is_apo else "other"
    except (socket.timeout, TimeoutError):
        return "slow"
    except urllib.error.URLError as e:
        return "slow" if isinstance(e.reason, (socket.timeout, TimeoutError)) else "other"
    except Exception:
        return "other"


def startup_owner(port: int, restarted: bool) -> str:
    """exe 가 서버를 띄우기 직전에 부른다(run.py): "free" 면 띄우고, "apo"·"slow" 면 떠 있는
    APO 를 열고, "other" 면 다른 프로그램이라 알린다.

    재시작으로 뜬 경우는 after_restart 가 방금 포트가 빈 것을 확인했지만, APO.exe 를
    바꾸는 동안(최대 15초) 사용자가 APO 를 또 실행했을 수 있다 — 한 번 더 본다(재비판 R25).
    비어 있으면 되묻지 않는다(R24: 되묻는 사이의 짧은 '사용 중'에 새 버전이 끝났다)."""
    if restarted and wait_until_port_free(port, 0):
        return "free"
    return port_owner(port)


def busy_port_plan(owner: str, port: int, restarted: bool) -> dict:
    """포트가 차 있을 때 무엇을 말하고 어떻게 끝낼지(run.py 가 그대로 따른다).

    경우마다 **아는 것만** 말한다(재비판 R27·R28): 늦게 답한 것은 APO 인지 모르고,
    업데이트로 뜬 새 버전이 못 떴다는 것은 누가 포트를 쥐었든 알려야 한다. 안내가 있으면
    창을 남긴다 — 바로 닫으면 아무도 못 읽는다(R26).
    돌려주는 값: lines(콘솔 문장), open_browser, wait(Enter 대기), code(종료 코드)."""
    url = f"http://127.0.0.1:{port}"
    lines: list[str] = []
    if owner == "apo":
        lines.append(f"APO is already running - opening {url}")
    elif owner == "slow":
        lines.append(f"Port {port} is in use and did not answer quickly - opening {url} "
                     "in case it is a busy APO.")
        lines.append("If the page does not open, another program is using the port - "
                     "close it, or start APO with a different port (set APO_PORT).")
    else:
        lines.append(f"Port {port} is used by another program. Close that program, or "
                     "start APO with a different port (set APO_PORT).")
    if restarted:
        lines.append(f"This new version did not start because port {port} is already in use. "
                     "Close what is using it, then start this file again.")
    return {
        "lines": lines,
        "open_browser": owner in ("apo", "slow"),
        "wait": owner != "apo" or restarted,
        "code": 4 if owner == "other" else 0,
    }
