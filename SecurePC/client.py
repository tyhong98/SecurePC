"""에이전트 ↔ 관리 서버 통신.

- register: 등록 토큰으로 서버에 단말을 등록하고 단말 키를 받습니다.
- upload:   진단 결과(JSON)를 서버로 보냅니다. 실패하면 다음 poll 때 다시 보냅니다.
- poll:     5분마다 서버의 원격 명령(지금 진단, 진단 시각 변경)을 가져와 실행합니다.

단말 키는 SYSTEM과 Administrators만 읽을 수 있는 폴더에 저장합니다.
서버가 보내는 명령은 정해진 목록만 실행하며, 임의의 명령은 실행하지 않습니다.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import logging
import os
import re
import ssl
import subprocess
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urlparse

log = logging.getLogger("SecurePC")
TIMEOUT = 20
ALLOWED_COMMANDS = {"scan_now", "set_schedule"}


class ServerError(Exception):
    pass


# ================================================================= 설정 파일
def config_dir(data_dir: Path) -> Path:
    return data_dir / "config"


def config_path(data_dir: Path) -> Path:
    return config_dir(data_dir) / "server.json"


def load_config(data_dir: Path) -> dict:
    try:
        d = json.loads(config_path(data_dir).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(data_dir: Path, cfg: dict):
    d = config_dir(data_dir)
    d.mkdir(parents=True, exist_ok=True)
    _restrict(d)
    tmp = d / "server.json.tmp"
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, config_path(data_dir))


def _restrict(path: Path):
    """단말 키 폴더: SYSTEM, Administrators만 접근."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return
    try:
        subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F",
                        "*S-1-5-32-544:(OI)(CI)F", "/Q"], capture_output=True, timeout=60,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        pass


def machine_id(cfg: dict) -> str:
    """Windows MachineGuid (재설치해도 같은 단말로 인식). 없으면 임의 ID."""
    if cfg.get("machine_id"):
        return cfg["machine_id"]
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return str(winreg.QueryValueEx(k, "MachineGuid")[0])
    except (ImportError, OSError):
        return str(uuid.uuid4())


# ===================================================================== HTTP
def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if not re.match(r"https?://", url):
        url = "http://" + url
    p = urlparse(url)
    if not p.hostname:
        raise ServerError(f"서버 주소가 올바르지 않습니다: {url}")
    return url


def _is_loopback(url: str) -> bool:
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def request(cfg: dict, method: str, path: str, body: dict | None = None, auth=True):
    url = cfg["server"] + path
    if urlparse(url).scheme == "http" and not _is_loopback(url) and not cfg.get("allow_http"):
        raise ServerError("다른 PC의 서버에는 HTTPS로만 연결합니다 (--allow-http로 예외 허용)")
    headers = {"User-Agent": "SecurePC", "Accept": "application/json"}
    data = None
    if body is not None:
        data = gzip.compress(json.dumps(body, ensure_ascii=False, default=str).encode("utf-8"))
        headers.update({"Content-Type": "application/json", "Content-Encoding": "gzip"})
    if auth:
        headers["Authorization"] = f"Bearer {cfg['device_id']}.{cfg['device_key']}"
    handlers = []
    if _is_loopback(url):
        handlers.append(urllib.request.ProxyHandler({}))   # 같은 PC는 프록시를 거치지 않음
    if url.startswith("https"):
        ctx = ssl.create_default_context(cafile=cfg.get("ca") or None)
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8"))
            err, detail = str(body.get("error", "")), str(body.get("message", ""))[:300]
        except (ValueError, OSError, AttributeError):
            err = detail = ""
        msg = {"unauthorized": "단말 인증 실패 (다시 등록하세요)", "blocked": "관리자가 이 단말을 차단했습니다",
               "pending": "관리자 승인 대기 중입니다", "invalid_token": "등록 토큰이 올바르지 않습니다"}.get(err)
        exc = ServerError(msg or detail or f"서버 오류 HTTP {e.code} {err}".strip())
        exc.status = e.code
        raise exc from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        raise ServerError(f"서버에 연결할 수 없습니다 ({cfg['server']}): {reason}") from None


def download(cfg: dict, path: str, max_size: int) -> bytes:
    """단말 인증으로 파일을 내려받습니다 (자동 업데이트 패키지)."""
    url = cfg["server"] + path
    if urlparse(url).scheme == "http" and not _is_loopback(url) and not cfg.get("allow_http"):
        raise ServerError("다른 PC의 서버에는 HTTPS로만 연결합니다")
    headers = {"User-Agent": "SecurePC", "Authorization": f"Bearer {cfg['device_id']}.{cfg['device_key']}"}
    handlers = []
    if _is_loopback(url):
        handlers.append(urllib.request.ProxyHandler({}))
    if url.startswith("https"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cfg.get("ca") or None)))
    try:
        with urllib.request.build_opener(*handlers).open(urllib.request.Request(url, headers=headers),
                                                         timeout=TIMEOUT * 4) as resp:
            data = resp.read(max_size + 1)
    except (urllib.error.URLError, OSError) as e:
        raise ServerError(f"내려받기 실패: {getattr(e, 'reason', e)}") from None
    if len(data) > max_size:
        raise ServerError("내려받은 파일이 너무 큽니다")
    return data


# ================================================================== 기능
def register(data_dir: Path, server: str, token: str, version: str, hostname: str,
             ca: str | None = None, allow_http=False) -> dict:
    cfg = load_config(data_dir)
    cfg.update({"server": normalize_url(server), "ca": ca or cfg.get("ca"), "allow_http": allow_http})
    cfg["machine_id"] = machine_id(cfg)
    res = request(cfg, "POST", "/api/v1/enroll", {
        "token": token, "machine_id": cfg["machine_id"], "hostname": hostname, "agent_version": version,
    }, auth=False)
    cfg.update({"device_id": res["device_id"], "device_key": res["device_key"], "status": res.get("status"),
                "uploaded": []})
    save_config(data_dir, cfg)
    return cfg


def registered(cfg: dict) -> bool:
    return bool(cfg.get("server") and cfg.get("device_id") and cfg.get("device_key"))


def upload_file(data_dir: Path, cfg: dict, path: Path) -> bool:
    payload = json.loads(path.read_text(encoding="utf-8"))
    gen = payload.get("meta", {}).get("generated_at")
    request(cfg, "POST", "/api/v1/report", payload)
    done = [g for g in cfg.get("uploaded", []) if g != gen][-50:] + [gen]
    cfg["uploaded"] = done
    save_config(data_dir, cfg)
    return True


def sync(data_dir: Path, cfg: dict, limit=30) -> int:
    """아직 보내지 않은 보고서를 보냅니다 (오래된 것부터, 최근 limit개)."""
    reports = sorted((data_dir / "reports").glob("security_report_*.json"))[-limit:]
    sent = set(cfg.get("uploaded", []))
    n = 0
    for p in reports:
        try:
            gen = json.loads(p.read_text(encoding="utf-8")).get("meta", {}).get("generated_at")
        except (OSError, ValueError):
            continue
        if gen and gen not in sent:
            upload_file(data_dir, cfg, p)
            n += 1
    return n


def poll(data_dir: Path, cfg: dict, run_scan, set_schedule, on_response=None) -> list[str]:
    """서버 명령을 가져와 실행합니다. run_scan() -> bool, set_schedule(HH:MM) -> int(코드).

    on_response(res): 명령 응답 전체를 받아 위험 수용 상태·업데이트 정보를 처리합니다 (선택).
    """
    done = []
    try:
        sync(data_dir, cfg)
    except ServerError as e:
        log.warning(f"보고서 전송 보류: {e}")
    params = {}
    if re.fullmatch(r"\d\d:\d\d", str(cfg.get("schedule") or "")):
        params["schedule"] = cfg["schedule"]
    if cfg.get("agent_version"):
        params["v"] = cfg["agent_version"]   # 자동 업데이트 대상 판단용
    q = ("?" + "&".join(f"{k}={v}" for k, v in params.items())) if params else ""
    res = request(cfg, "GET", "/api/v1/commands" + q)
    if on_response:
        on_response(res)
    for cmd in res.get("commands") or []:
        ctype, args, cid = cmd.get("type"), cmd.get("args") or {}, int(cmd.get("id"))
        result, ok, extra = "", False, {}
        if ctype not in ALLOWED_COMMANDS:
            result = "지원하지 않는 명령이라 실행하지 않았습니다"
        elif ctype == "scan_now":
            ok = run_scan()
            result = "진단 완료" if ok else "진단 실패 (agent.log 확인)"
        elif ctype == "set_schedule":
            t = str(args.get("time", ""))
            if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t) and set_schedule(t) == 0:
                ok, result, extra = True, f"매일 {t}로 변경", {"schedule": t}
                cfg["schedule"] = t
                save_config(data_dir, cfg)
            else:
                result = "진단 시각 변경 실패"
        log.info(f"원격 명령 {ctype}: {result}")
        done.append(f"{ctype}: {result}")
        try:
            request(cfg, "POST", f"/api/v1/commands/{cid}", {"status": "done" if ok else "failed",
                                                             "result": result, **extra})
        except ServerError as e:
            log.warning(f"명령 결과 전송 실패: {e}")
    # 명령으로 진단했다면 결과도 바로 보냅니다
    try:
        sync(data_dir, cfg)
    except ServerError:
        pass
    return done
