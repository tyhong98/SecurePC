"""Windows PC 보안 진단 에이전트.

명령:
  scan        보안 진단을 실행하고 보고서를 저장합니다 (기본 명령)
  install     매일 자동 진단하도록 작업 스케줄러에 등록합니다 (SYSTEM 권한)
  uninstall   작업 스케줄러 등록을 해제합니다
  status      자동 진단 등록 상태와 마지막 실행 결과를 보여 줍니다
  register    관리 서버에 이 PC를 등록합니다 (관리자)
  poll        관리 서버로 결과를 보내고 원격 명령을 확인합니다 (1분마다 자동 실행)
  unregister  관리 서버 연결을 해제합니다
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from checks import (CHECKS, ERROR, FAIL, NA, PASS, STATUS_LABEL, WARN, Result, apply_exceptions,
                    collect_services, collect_sysinfo, run_check, summarize)
from collector import Collector, CollectorError
from report import render, render_dashboard
import client

VERSION = "0.6.3"
APP_NAME = "SecurePC"
TASK_PATH = "\\SecurePC\\"
TASK_NAME = "DailyScan"
POLL_TASK = "ServerSync"
LOCAL_SERVER = "http://127.0.0.1:8470"
KEEP_REPORTS = 30
KEEP_HISTORY = 400
APP_DIR = Path(__file__).resolve().parent
# 자동 업데이트 설치본(0.6.0+)은 <설치>\app\<버전>\에서 실행되고, 고정 진입점(shim)은 <설치>\agent\입니다
VERSIONED = APP_DIR.parent.name == "app"
INSTALL_DIR = APP_DIR.parent.parent if VERSIONED else APP_DIR.parent
ENTRY_DIR = INSTALL_DIR / "agent" if VERSIONED else APP_DIR
log = logging.getLogger(APP_NAME)


def data_dir() -> Path:
    """설치본(Program Files)은 ProgramData에, 그 외에는 실행 폴더 옆에 저장합니다."""
    pf = [os.environ.get(k) for k in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
    if any(p and str(APP_DIR).lower().startswith(p.lower()) for p in pf):
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_NAME
    return APP_DIR


def user_dir() -> Path:
    """관리자 권한이 없을 때 쓰는 사용자별 폴더."""
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / APP_NAME


def _writable(d: Path) -> bool:
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / f".write_test_{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
        return True
    except OSError:
        return False


def harden_data_dir():
    """ProgramData 폴더를 SYSTEM/Administrators만 쓸 수 있게 합니다 (사용자는 읽기만).

    SYSTEM으로 실행되는 에이전트가 쓰는 폴더에 일반 사용자가 파일을 만들 수 있으면
    링크를 이용한 권한 상승 공격에 악용될 수 있습니다.
    """
    d = data_dir()
    if os.name != "nt" or d == APP_DIR:
        return
    try:
        (d / "reports").mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["icacls", str(d), "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX", "/Q"],
            capture_output=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        pass


def setup_logging(quiet: bool):
    log.setLevel(logging.INFO)
    # 로그 파일을 열 수 없어도 (예: 관리자 권한 없음) 프로그램은 계속 실행합니다.
    for d in (data_dir(), user_dir()):
        try:
            d.mkdir(parents=True, exist_ok=True)
            fh = logging.FileHandler(d / "agent.log", encoding="utf-8")
        except OSError:
            continue
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(fh)
        break
    if not quiet:
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(ch)


# ===================================================================== scan
def run(c, workers: int = 6, progress=print, exceptions: list[dict] | None = None):
    started = time.time()
    is_admin = c.is_admin()
    progress("시스템 정보 수집 중...")
    sysinfo = collect_sysinfo(c)
    if getattr(c, "is_system", lambda: False)():
        sysinfo["run_as"] = "SYSTEM (자동 진단)"
        sysinfo["user_settings_of"] = getattr(c, "hkcu_user", "") or "로그인한 사용자 없음"
    try:
        software = c.installed_software()
    except Exception:
        software = []

    progress(f"보안 항목 {len(CHECKS)}개 점검 중...")
    results = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(run_check, cd, c, is_admin) for cd in CHECKS]
        for fut in as_completed(futures):
            res = fut.result()
            results.append(res)
            progress(f"  [{STATUS_LABEL[res.status]:^5}] {res.id} {res.title}")
    results.sort(key=lambda r: r.id)
    services = collect_services(c)
    apply_exceptions(results, exceptions or [])   # 관리자가 승인한 위험 수용 (서버에서 받은 목록)
    summary = summarize(results)
    meta = {
        "version": VERSION,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": socket.gethostname(),
        "is_admin": is_admin,
        "elapsed": time.time() - started,
    }
    return results, summary, sysinfo, software, meta, services


def save(out_dir: Path, results, summary, sysinfo, software, meta, services=None, html=True):
    out_dir.mkdir(parents=True, exist_ok=True)
    digits = re.sub(r"\D", "", meta.get("generated_at", "")) or datetime.now().strftime("%Y%m%d%H%M%S")
    stamp = f"{digits[:8]}_{digits[8:14]}"
    host = re.sub(r"[^\w.-]", "_", meta["hostname"])
    base = out_dir / f"security_report_{host}_{stamp}"
    n = 2
    while base.with_suffix(".json").exists():
        base = out_dir / f"security_report_{host}_{stamp}_{n}"
        n += 1
    payload = {
        "meta": meta, "summary": summary, "system": sysinfo, "services": services or {},
        "results": [r.to_dict() for r in results], "software": software,
    }
    json_path = base.with_suffix(".json")
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    shutil.copyfile(json_path, out_dir / "latest.json")
    html_path = None
    if html:
        html_path = base.with_suffix(".html")
        html_path.write_text(render(results, summary, sysinfo, software, meta, services), encoding="utf-8")
        shutil.copyfile(html_path, out_dir / "latest.html")
    history = update_history(out_dir, meta, summary, results, html_path or json_path)
    (out_dir / "dashboard.html").write_text(render_dashboard(history, results, summary, meta), encoding="utf-8")
    _prune(out_dir)
    return json_path, html_path


def _history_entry(meta, summary, results, report_name) -> dict:
    def st(r):
        status, acc = (r["status"], r.get("accepted")) if isinstance(r, dict) else (r.status, r.accepted)
        return "ACCEPTED" if acc and status in (FAIL, WARN) else status

    def rid(r):
        return r["id"] if isinstance(r, dict) else r.id

    return {
        "time": meta["generated_at"], "score": summary["score"], "grade": summary["grade"],
        "counts": summary["counts"], "report": report_name, "version": meta.get("version"),
        "fail": [rid(r) for r in results if st(r) == FAIL],
        "warn": [rid(r) for r in results if st(r) == WARN],
        "accepted": [rid(r) for r in results if st(r) == "ACCEPTED"],
    }


def load_history(out_dir: Path) -> list[dict]:
    path = out_dir / "history.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
    except (OSError, ValueError):
        pass
    # 처음이면 남아 있는 보고서 JSON으로 이력을 만듭니다
    history = []
    for f in sorted(out_dir.glob("security_report_*.json")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            history.append(_history_entry(d["meta"], d["summary"], d["results"], f.with_suffix(".html").name))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return history


def update_history(out_dir: Path, meta, summary, results, report_path: Path) -> list[dict]:
    history = [h for h in load_history(out_dir)
               if h.get("report") != report_path.name and h.get("time") != meta["generated_at"]]
    history.append(_history_entry(meta, summary, results, report_path.name))
    history.sort(key=lambda h: h.get("time", ""))
    history = history[-KEEP_HISTORY:]
    (out_dir / "history.json").write_text(json.dumps(history, ensure_ascii=False, indent=1), encoding="utf-8")
    return history


def _prune(out_dir: Path):
    for ext in ("json", "html"):
        old = sorted(out_dir.glob(f"security_report_*.{ext}"))[:-KEEP_REPORTS]
        for f in old:
            try:
                f.unlink()
            except OSError:
                pass


# ============================================================== 위험 수용 동기화
def exceptions_path(dd: Path) -> Path:
    return dd / "exceptions.json"


def load_exceptions(dd: Path) -> list[dict]:
    """서버에서 받은 위험 수용 목록 (SYSTEM이 쓰고, 사용자는 읽기만 합니다)."""
    try:
        d = json.loads(exceptions_path(dd).read_text(encoding="utf-8"))
        items = d.get("items") if isinstance(d, dict) else None
        return [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []
    except (OSError, ValueError):
        return []


def sync_exceptions(dd: Path, res: dict) -> bool:
    """poll 응답의 위험 수용 상태를 저장하고, 바뀌었으면 최신 보고서와 대시보드를 다시 만듭니다.

    응답에 'exceptions' 키가 없으면(0.5.x 서버) 아무것도 바꾸지 않습니다. 빈 목록과 구분합니다.
    """
    if not isinstance(res, dict) or not isinstance(res.get("exceptions"), list):
        return False
    rev = str(res.get("exceptions_rev") or "")
    path = exceptions_path(dd)
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(old, dict) and old.get("rev") == rev and rev:
            return False
    except (OSError, ValueError):
        pass
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"rev": rev, "synced": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                               "items": res["exceptions"]}, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    rerender_latest(dd / "reports", load_exceptions(dd))
    log.info("위험 수용 상태가 바뀌어 최신 보고서를 다시 만들었습니다.")
    return True


def rerender_latest(out_dir: Path, exceptions: list[dict]) -> bool:
    """다시 진단하지 않고 최신 결과에 위험 수용을 반영해 latest.*, dashboard.html, 이력을 갱신합니다."""
    latest = out_dir / "latest.json"
    try:
        payload = json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    fields = ("id", "category", "title", "severity", "status", "detail", "remediation", "data")
    results = [Result(**{k: r.get(k) for k in fields}) for r in payload.get("results") or []
               if isinstance(r, dict) and r.get("status") in STATUS_LABEL]
    apply_exceptions(results, exceptions)
    summary = summarize(results)
    meta = payload.get("meta") or {}
    payload.update({"summary": summary, "results": [r.to_dict() for r in results]})
    tmp = latest.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, latest)
    sysinfo, software, services = payload.get("system") or {}, payload.get("software") or [], payload.get("services")
    (out_dir / "latest.html").write_text(render(results, summary, sysinfo, software, meta, services), encoding="utf-8")
    history = load_history(out_dir)
    if history and history[-1].get("time") == meta.get("generated_at"):
        history[-1] = _history_entry(meta, summary, results, history[-1].get("report", ""))
        (out_dir / "history.json").write_text(json.dumps(history, ensure_ascii=False, indent=1), encoding="utf-8")
    (out_dir / "dashboard.html").write_text(render_dashboard(history, results, summary, meta), encoding="utf-8")
    return True


def cmd_scan(args) -> int:
    try:
        c = Collector(offline=args.offline)
    except CollectorError as e:
        log.error(f"오류: {e}")
        return 2
    admin = c.is_admin()
    if admin:
        harden_data_dir()
    else:
        log.warning("※ 관리자 권한이 아닙니다. 일부 항목은 '점검 불가'로 표시됩니다.\n")

    progress = (lambda m: None) if args.quiet else print
    results, summary, sysinfo, software, meta, services = run(c, args.workers, progress,
                                                              exceptions=load_exceptions(data_dir()))
    out_dir = Path(args.output) if args.output else data_dir() / "reports"
    if not args.output and not _writable(out_dir):
        out_dir = user_dir() / "reports"
        log.warning(f"※ {data_dir()}에 쓸 권한이 없어 보고서를 {out_dir}에 저장합니다.")
    json_path, html_path = save(out_dir, results, summary, sysinfo, software, meta, services,
                                html=not args.json_only)

    cnt = summary["counts"]
    log.info(f"진단 완료: {summary['score']}점 (등급 {summary['grade']}) · 취약 {cnt[FAIL]} · 주의 {cnt[WARN]}"
             f" · 양호 {cnt[PASS]} · 점검 불가 {cnt[ERROR]} · 해당 없음 {cnt[NA]} · {json_path}")
    if not args.quiet:
        print("\n" + "=" * 56)
        print(f" 보안 점수: {summary['score']}점 (등급 {summary['grade']})")
        print(f" 취약 {cnt[FAIL]} · 주의 {cnt[WARN]} · 양호 {cnt[PASS]} · 점검 불가 {cnt[ERROR]} · 해당 없음 {cnt[NA]}")
        print("=" * 56)
        for r in results:
            if r.status == FAIL:
                print(f" ✗ [{r.id}] {r.title}: {r.detail.splitlines()[0]}")
        print(f"\nJSON: {json_path}")
        if html_path:
            print(f"HTML: {html_path}")
    upload_after_scan(json_path, quiet=args.quiet)
    if html_path and not args.no_open and not args.quiet:
        webbrowser.open(html_path.resolve().as_uri())
    return 0


def upload_after_scan(json_path: Path, quiet=False):
    cfg = client.load_config(data_dir())
    if not client.registered(cfg):
        return
    try:
        client.upload_file(data_dir(), cfg, json_path)
        msg = f"관리 서버로 결과를 보냈습니다: {cfg['server']}"
    except (client.ServerError, OSError, ValueError) as e:
        msg = f"※ 관리 서버 전송 실패 (1분 안에 다시 시도합니다): {e}"
    log.info(msg) if not quiet else log.debug(msg)


# ======================================================= 작업 스케줄러 (에이전트)
def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _run_ps(script: str) -> str:
    c = Collector()
    return c.powershell(script)


def cmd_install(args) -> int:
    return install_daily(args.time)


def install_daily(at: str) -> int:
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        log.error("시간은 HH:MM 형식으로 입력하세요 (예: 09:00).")
        return 2
    python = Path(sys.executable)
    agent = ENTRY_DIR / "agent.py"
    arguments = f'-E -s "{agent}" scan --quiet'
    script = (
        f"$a=New-ScheduledTaskAction -Execute {_ps_quote(python)} -Argument {_ps_quote(arguments)} "
        f"-WorkingDirectory {_ps_quote(ENTRY_DIR)};"
        f"$t=New-ScheduledTaskTrigger -Daily -At {_ps_quote(at)};"
        "$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries "
        "-DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew;"
        "$p=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;"
        f"Register-ScheduledTask -TaskPath {_ps_quote(TASK_PATH)} -TaskName {_ps_quote(TASK_NAME)} "
        "-Action $a -Trigger $t -Settings $s -Principal $p "
        "-Description 'SecurePC 일일 보안 진단' -Force | Out-Null"
    )
    try:
        _run_ps(script)
    except CollectorError as e:
        log.error(f"작업 스케줄러 등록 실패 (관리자 권한 필요): {e}")
        return 1
    harden_data_dir()
    try:
        import exreq
        exreq.ensure_requests_dir(data_dir(), log)
    except OSError as e:
        log.warning(f"요청 폴더 준비 실패: {e}")
    cfg = client.load_config(data_dir())
    cfg["schedule"] = at
    try:
        client.save_config(data_dir(), cfg)
    except OSError:
        pass
    log.info(f"자동 진단 등록 완료: 매일 {at} (PC가 꺼져 있었다면 켜진 뒤 실행)")
    log.info(f"보고서 위치: {data_dir() / 'reports'}")
    return 0


def cmd_uninstall(args) -> int:
    remove_poll_task()
    script = (
        f"$t=Get-ScheduledTask -TaskPath {_ps_quote(TASK_PATH)} -TaskName {_ps_quote(TASK_NAME)} "
        "-ErrorAction SilentlyContinue; if ($t) { $t | Unregister-ScheduledTask -Confirm:$false; 'removed' }"
    )
    try:
        out = _run_ps(script)
    except CollectorError as e:
        log.error(f"작업 스케줄러 해제 실패 (관리자 권한 필요): {e}")
        return 1
    log.info("자동 진단 등록을 해제했습니다." if "removed" in out else "등록된 자동 진단이 없습니다.")
    return 0


TASK_RESULTS = {0: "성공", 1: "실패 (agent.log 확인)", 0x41301: "실행 중", 0x41303: "아직 실행 안 됨",
                0x41306: "사용자가 중지함", 0x8004131F: "이미 실행 중이라 건너뜀"}


def _int_or_none(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def cmd_status(args) -> int:
    script = (
        f"$t=Get-ScheduledTask -TaskPath {_ps_quote(TASK_PATH)} -TaskName {_ps_quote(TASK_NAME)} "
        "-ErrorAction SilentlyContinue; if (-not $t) { 'NOT_INSTALLED'; return }; $i=$t | Get-ScheduledTaskInfo; "
        "$f={ param($d) if ($d -and $d.Year -gt 2000) { $d.ToString('yyyy-MM-dd HH:mm') } else { '' } }; "
        "'STATE=' + $t.State; 'LAST=' + (& $f $i.LastRunTime); 'CODE=' + $i.LastTaskResult; "
        "'NEXT=' + (& $f $i.NextRunTime); 'AT=' + (($t.Triggers | ForEach-Object { "
        "if ($_.StartBoundary) { ([datetime]$_.StartBoundary).ToString('HH:mm') } }) -join ',')"
    )
    try:
        out = _run_ps(script)
    except CollectorError as e:
        print(f"확인 실패: {e}")
        return 1
    if "NOT_INSTALLED" in out:
        print("자동 진단이 등록되어 있지 않습니다. (등록: 관리자 권한으로 SecurePC install)")
        if not Collector().is_admin():
            print("※ 관리자 권한이 아니면 등록된 작업이 보이지 않을 수 있습니다. 관리자 PowerShell에서 다시 확인하세요.")
        return 1
    info = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    code = _int_or_none(info.get("CODE"))
    states = {"Ready": "대기 중", "Running": "실행 중", "Disabled": "사용 안 함", "Queued": "대기열"}
    print(f"자동 진단: 매일 {info.get('AT') or '?'} (SYSTEM 권한) · 상태: "
          f"{states.get(info.get('STATE', ''), info.get('STATE', ''))}")
    if code == 0x41303 or not info.get("LAST"):
        print("마지막 자동 진단: 아직 실행된 적 없음 (직접 실행한 진단은 아래 '최근 보고서'에 반영됩니다)")
    else:
        result = TASK_RESULTS.get(code, f"오류 코드 0x{(code or 0) & 0xFFFFFFFF:08X} (agent.log 확인)")
        print(f"마지막 자동 진단: {info['LAST']} · 결과: {result}")
    print(f"다음 자동 진단: {info.get('NEXT') or '-'}")
    latest = data_dir() / "reports" / "latest.json"
    try:
        s = json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        s = None
    if s:
        print(f"최근 보고서: {s['meta']['generated_at']} · {s['summary']['score']}점 "
              f"(등급 {s['summary']['grade']}) · {latest.with_suffix('.html')}")
    cfg = client.load_config(data_dir())
    if client.registered(cfg):
        print(f"관리 서버: {cfg['server']} (단말 ID {cfg['device_id']})")
    elif config_unreadable():
        print("관리 서버: 확인하려면 관리자 권한으로 실행하세요")
    else:
        print("관리 서버: 연결 안 됨 (등록: SecurePC register --server 주소 --token 토큰)")
    return 0


def config_unreadable() -> bool:
    p = client.config_path(data_dir())
    try:
        return p.exists() and not os.access(p, os.R_OK)
    except OSError:
        return True


# ===================================================================== 관리 서버
POLL_MINUTES = 1          # 0.6.2: 5분 → 1분 (정책·업데이트를 더 빨리 받음)


def install_poll_task() -> int:
    python = Path(sys.executable)
    pyw = python.with_name("pythonw.exe")
    exe = pyw if pyw.exists() else python
    arguments = f'-E -s "{ENTRY_DIR / "agent.py"}" poll --quiet'
    script = (
        f"$a=New-ScheduledTaskAction -Execute {_ps_quote(exe)} -Argument {_ps_quote(arguments)} "
        f"-WorkingDirectory {_ps_quote(ENTRY_DIR)};"
        "$t1=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) "
        f"-RepetitionInterval (New-TimeSpan -Minutes {POLL_MINUTES});"
        "$t2=New-ScheduledTaskTrigger -AtStartup; $t2.Delay='PT2M';"
        "$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries "
        "-DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew;"
        "$p=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;"
        f"Register-ScheduledTask -TaskPath {_ps_quote(TASK_PATH)} -TaskName {_ps_quote(POLL_TASK)} "
        "-Action $a -Trigger @($t1,$t2) -Settings $s -Principal $p "
        f"-Description 'SecurePC 관리 서버 동기화 ({POLL_MINUTES}분마다)' -Force | Out-Null"
    )
    try:
        _run_ps(script)
    except CollectorError as e:
        log.error(f"서버 동기화 작업 등록 실패: {e}")
        return 1
    allow_user_sync()
    return 0


def allow_user_sync():
    """로그인한 사용자가 트레이의 '지금 정책 가져오기'로 동기화 작업을 바로 실행할 수 있게 합니다.
    작업 보안 설명자에 Authenticated Users 읽기·실행(GRGX)만 추가합니다 (작업 내용 변경은 불가)."""
    if os.name != "nt":
        return
    script = (
        "$s=New-Object -ComObject Schedule.Service;$s.Connect();"
        f"$t=$s.GetFolder({_ps_quote(TASK_PATH.rstrip(chr(92)) or chr(92))}).GetTask({_ps_quote(POLL_TASK)});"
        "$sd=$t.GetSecurityDescriptor(4);"           # DACL_SECURITY_INFORMATION
        "if($sd -notmatch 'GRGX;;;AU'){$t.SetSecurityDescriptor($sd+'(A;;GRGX;;;AU)',0)}"
    )
    try:
        _run_ps(script)
    except CollectorError as e:
        log.warning(f"사용자 동기화 권한 설정 실패 (1분 주기 동기화는 계속 동작): {e}")


def mark_synced(dd: Path):
    """마지막 서버 동기화 시각 (트레이가 '지금 정책 가져오기' 결과를 알리는 데 씁니다)."""
    import exreq
    try:
        exreq._write_json_atomic(dd / "last_sync.json", {"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                                          "version": VERSION})
    except OSError:
        pass


def remove_poll_task():
    try:
        _run_ps(f"Get-ScheduledTask -TaskPath {_ps_quote(TASK_PATH)} -TaskName {_ps_quote(POLL_TASK)} "
                "-ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false")
    except CollectorError:
        pass


def local_token() -> str | None:
    """같은 PC에 설치된 관리 서버의 등록 토큰."""
    p = data_dir() / "server" / "enroll_token.txt"
    try:
        return p.read_text(encoding="utf-8").strip() or None
    except PermissionError:
        log.error("관리 서버 등록 토큰을 읽을 수 없습니다(권한 거부): %s. 관리자 권한으로 실행하세요.", p)
        return None
    except OSError:
        return None


def cmd_register(args) -> int:
    server = args.server or LOCAL_SERVER
    token = args.token or local_token()
    if not token:
        log.error("등록 토큰이 필요합니다: --token 토큰 (관리자 페이지 > 설정에서 확인)")
        return 2
    harden_data_dir()
    cfg = None
    for attempt in range(args.retry + 1):
        try:
            cfg = client.register(data_dir(), server, token, VERSION, socket.gethostname(),
                                  ca=args.ca, allow_http=args.allow_http)
            break
        except client.ServerError as e:
            if attempt >= args.retry:
                log.error(f"등록 실패: {e}")
                return 1
            time.sleep(3)
    log.info(f"관리 서버에 등록했습니다: {cfg['server']} (단말 ID {cfg['device_id']}"
             f"{', 승인 대기' if cfg.get('status') == 'pending' else ''})")
    if os.name == "nt" and install_poll_task() == 0:
        log.info("1분마다 서버와 동기화합니다 (원격 명령 확인, 결과 재전송).")
    try:
        n = client.sync(data_dir(), cfg)
        if n:
            log.info(f"기존 진단 보고서 {n}개를 서버로 보냈습니다.")
    except client.ServerError as e:
        log.warning(f"기존 보고서 전송 보류: {e}")
    return 0


def cmd_unregister(args) -> int:
    remove_poll_task()
    p = client.config_path(data_dir())
    try:
        cfg = client.load_config(data_dir())
        for k in ("device_id", "device_key", "server", "status", "uploaded"):
            cfg.pop(k, None)
        client.save_config(data_dir(), cfg)
    except OSError as e:
        log.error(f"해제 실패 (관리자 권한 필요): {e}")
        return 1
    log.info(f"관리 서버 연결을 해제했습니다. ({p})")
    return 0


def _scan_subprocess() -> bool:
    try:
        r = subprocess.run([sys.executable, "-E", "-s", str(ENTRY_DIR / "agent.py"), "scan", "--quiet"],
                           timeout=3600, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _on_poll_response(res: dict):
    """poll 응답의 추가 정보 처리 (위험 수용 상태, 자동 업데이트)."""
    try:
        sync_exceptions(data_dir(), res)
    except (OSError, ValueError, TypeError) as e:
        log.warning(f"위험 수용 상태 저장 실패: {e}")
    if isinstance(res, dict) and isinstance(res.get("update"), dict):
        _POLL_STATE["update"] = res["update"]


_POLL_STATE: dict = {}


# ===================================================================== 자동 업데이트
def apply_update(cfg: dict, offer: dict) -> tuple[str, str]:
    """서버가 제안한 업데이트를 받아 검증하고 설치합니다. (상태, 메시지)를 돌려줍니다."""
    import updater
    if not VERSIONED:
        return "skipped", "자동 업데이트를 지원하지 않는 설치 구조입니다 (설치 파일로 설치하세요)"
    version = str(offer.get("version") or "")
    try:
        if updater.vtuple(version) <= updater.vtuple(VERSION):
            return "skipped", f"이미 {VERSION}입니다"
        size = int(offer.get("size") or 0)
        if not 0 < size <= updater.MAX_PACKAGE:
            raise updater.UpdateError("업데이트 크기가 올바르지 않습니다")
        data = client.download(cfg, f"/api/v1/update/{version}", updater.MAX_PACKAGE)
        if hashlib.sha256(data).hexdigest() != str(offer.get("sha256") or "").lower():
            raise updater.UpdateError("내려받은 파일의 해시가 서버 정보와 다릅니다")
        manifest, files = updater.verify_package(data, updater.load_pubkeys(), VERSION)
        if manifest["version"] != version:
            raise updater.UpdateError("패키지 버전이 서버 정보와 다릅니다")
        updater.install(INSTALL_DIR, manifest, files, sys.executable)
    except (updater.UpdateError, client.ServerError, OSError, ValueError) as e:
        log.error(f"자동 업데이트 실패 ({VERSION} → {version}): {e}")
        return "failed", str(e)[:300]
    log.info(f"자동 업데이트 완료: {VERSION} → {version}")
    _run_post_update()
    return "installed", f"{VERSION} → {version}"


def _run_post_update():
    """새 버전의 post-update를 실행합니다 (예약 작업 갱신, 관리 서버·트레이 재시작 등)."""
    try:
        subprocess.run([sys.executable, "-E", "-s", str(ENTRY_DIR / "agent.py"), "post-update"], timeout=300,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as e:
        log.warning(f"업데이트 후 작업 실패: {e}")


def _process_exception_requests(cfg: dict):
    """트레이에서 사용자가 남긴 예외 요청을 서버로 보냅니다 (SYSTEM)."""
    import exreq
    dd = data_dir()
    if exreq.ensure_requests_dir(dd, log) is None:
        return
    exreq.process_queue(dd, lambda payload: client.request(cfg, "POST", "/api/v1/exceptions", payload), log)


def cmd_request_exception(args) -> int:
    """관리자 명령으로 예외를 요청합니다: SecurePC request-exception CHECK_ID --reason ... [--days 90|0]"""
    import exreq
    cfg = client.load_config(data_dir())
    if not client.registered(cfg):
        print("관리 서버에 등록되어 있지 않습니다.")
        return 1
    try:
        payload = exreq.validate({"request_uuid": (u := os.urandom(16).hex()), "check_id": args.check_id.upper(),
                                  "reason": args.reason, "days": args.days}, u)
    except ValueError as e:
        print(e)
        return 2
    payload["requester"] = f"{os.environ.get('USERDOMAIN', '')}\\{os.environ.get('USERNAME', '')} (관리자 명령)"
    try:
        res = client.request(cfg, "POST", "/api/v1/exceptions", payload)
    except client.ServerError as e:
        print(f"요청 실패: {e}")
        return 1
    print(f"{payload['check_id']} 예외 요청을 보냈습니다 (요청 번호 {res.get('id')}). 관리자 페이지에서 승인을 기다립니다.")
    return 0


def cmd_post_update(args) -> int:
    """업데이트 직후 새 코드로 한 번 실행됩니다. 버전별 마이그레이션은 여기에 추가합니다."""
    try:
        import exreq
        exreq.ensure_requests_dir(data_dir(), log)   # 0.6.1: 트레이 예외 요청 폴더
    except OSError as e:
        log.warning(f"요청 폴더 준비 실패: {e}")
    if os.name == "nt" and client.load_config(data_dir()).get("server"):
        install_poll_task()                          # 0.6.2: 동기화 간격 1분 + 사용자 실행 권한
    else:
        allow_user_sync()                            # 0.6.2: 트레이 '지금 정책 가져오기'
    if os.name == "nt":
        # 이 PC에 관리 서버가 있으면 새 코드로 다시 시작합니다
        _run_ps("if (Get-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server' -ErrorAction SilentlyContinue) {"
                "Stop-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server';"
                "Start-Sleep -Seconds 2; Start-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server'}")
    log.info(f"업데이트 후 작업 완료 ({VERSION})")
    return 0


def cmd_selftest(args) -> int:
    """업데이트 전환 전 검사: 모든 모듈을 불러오고 점수 계산을 해 봅니다."""
    import importlib
    for mod in ("checks", "collector", "report", "client", "updater", "server", "exreq"):
        importlib.import_module(mod)
    from checks import Result
    r = [Result("T-1", "t", "t", "high", FAIL, "d", "f")]
    summarize(r)
    render(r, summarize(r), {}, [], {"generated_at": "selftest", "elapsed": 0})
    if args.expect and args.expect != VERSION:
        print(f"버전 불일치: 기대 {args.expect}, 실제 {VERSION}")
        return 1
    print(f"selftest ok {VERSION}")
    return 0


def _update_status_report(cfg: dict):
    """업데이트·롤백 결과를 서버에 알리고, 정상 동작이 확인되면 새 버전을 확정합니다."""
    if not VERSIONED:
        return
    import updater
    root = updater.app_root(INSTALL_DIR)
    events = []
    rb = root / "rolled_back"
    if rb.exists():
        try:
            info = json.loads(rb.read_text(encoding="utf-8"))
            events.append(("rolled_back", f"{info.get('from')} 실행 오류로 {info.get('to')}(으)로 되돌림"))
            rb.unlink()
        except (OSError, ValueError):
            pass
    pending = root / "pending_boot"
    if pending.exists():
        updater.confirm_boot(INSTALL_DIR)
        events.append(("confirmed", f"{VERSION} 정상 동작 확인"))
    for status, msg in events:
        try:
            client.request(cfg, "POST", "/api/v1/update-result", {"status": status, "version": VERSION, "message": msg})
        except client.ServerError:
            pass


def cmd_poll(args) -> int:
    cfg = client.load_config(data_dir())
    if not client.registered(cfg):
        if not args.quiet:
            print("관리 서버에 등록되어 있지 않습니다.")
        return 0
    try:
        cfg = dict(cfg, agent_version=VERSION)
        _process_exception_requests(cfg)
        done = client.poll(data_dir(), cfg, _scan_subprocess, install_daily, on_response=_on_poll_response)
        _update_status_report(cfg)   # 서버와 통신에 성공했으므로 새 버전을 확정합니다
        mark_synced(data_dir())
        offer = _POLL_STATE.pop("update", None)
        if offer:
            status, msg = apply_update(cfg, offer)
            try:
                client.request(cfg, "POST", "/api/v1/update-result",
                               {"status": status, "version": str(offer.get("version")), "message": msg})
            except client.ServerError:
                pass
    except client.ServerError as e:
        log.warning(f"서버 동기화 실패: {e}")
        return 1
    if not args.quiet:
        print("\n".join(done) or "대기 중인 명령이 없습니다.")
    return 0


# ===================================================================== main
def build_parser():
    ap = argparse.ArgumentParser(prog="SecurePC", description="Windows PC 보안 진단 에이전트")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command")

    def scan_opts(p):
        p.add_argument("-o", "--output", help="보고서 저장 폴더")
        p.add_argument("--no-open", action="store_true", help="완료 후 보고서를 브라우저로 열지 않음")
        p.add_argument("--json-only", action="store_true", help="HTML 없이 JSON만 저장")
        p.add_argument("--offline", action="store_true", help="인터넷 조회(.NET 최신 패치 확인) 안 함")
        p.add_argument("--quiet", action="store_true", help="화면 출력 없이 실행 (자동 진단용)")
        p.add_argument("--workers", type=int, default=6, help="동시 점검 개수 (기본 6)")

    scan_opts(sub.add_parser("scan", help="보안 진단 실행 (기본)"))
    p = sub.add_parser("install", help="매일 자동 진단 등록 (관리자)")
    p.add_argument("--time", default="09:00", help="매일 실행 시각 HH:MM (기본 09:00)")
    sub.add_parser("uninstall", help="자동 진단 등록 해제 (관리자)")
    sub.add_parser("status", help="자동 진단 상태 확인")
    p = sub.add_parser("register", help="관리 서버에 등록 (관리자)")
    p.add_argument("--server", help=f"서버 주소 (기본 {LOCAL_SERVER})")
    p.add_argument("--token", help="등록 토큰 (같은 PC의 서버면 생략 가능)")
    p.add_argument("--ca", help="서버 인증서를 확인할 CA 인증서 파일 (자체 서명 인증서용)")
    p.add_argument("--allow-http", action="store_true", help="다른 PC의 서버에 HTTP로 연결 허용 (비권장)")
    p.add_argument("--retry", type=int, default=0, help="연결 실패 시 재시도 횟수 (3초 간격)")
    p = sub.add_parser("poll", help="서버 동기화 (원격 명령 확인)")
    p.add_argument("--quiet", action="store_true")
    sub.add_parser("unregister", help="관리 서버 연결 해제 (관리자)")
    p = sub.add_parser("selftest", help=argparse.SUPPRESS)
    p.add_argument("--expect")
    sub.add_parser("post-update", help=argparse.SUPPRESS)
    p = sub.add_parser("request-exception", help="위험 수용(예외) 요청 (관리자)")
    p.add_argument("check_id", help="진단 항목 (예: ACC-01)")
    p.add_argument("--reason", required=True, help="사유 (10자 이상)")
    p.add_argument("--days", type=int, default=90, help="기간(일). 0 = 영구 (기본 90)")
    scan_opts(ap)  # 명령 없이 옵션만 주면 scan
    return ap


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    command = args.command or "scan"
    setup_logging(quiet=getattr(args, "quiet", False))
    try:
        return {"scan": cmd_scan, "install": cmd_install, "uninstall": cmd_uninstall,
                "status": cmd_status, "register": cmd_register, "poll": cmd_poll,
                "unregister": cmd_unregister, "selftest": cmd_selftest,
                "post-update": cmd_post_update, "request-exception": cmd_request_exception}[command](args)
    except Exception:
        log.exception("예기치 않은 오류")
        return 1


if __name__ == "__main__":
    sys.exit(main())
