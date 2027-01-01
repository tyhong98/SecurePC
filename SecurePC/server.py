"""SecurePC 관리 서버.

에이전트가 보낸 진단 결과를 모아 관리자 웹 페이지(대시보드, 단말 관리)로 보여 줍니다.
Python 표준 라이브러리만 사용하므로 에이전트에 내장된 Python으로 실행됩니다.

  python server.py init                 DB와 등록 토큰 생성
  python server.py run [--port 8470]    서버 실행 (기본 127.0.0.1:8470)
  python server.py token                등록 토큰 출력
  python server.py reset-admin          관리자 계정 초기화 (다시 /setup 가능)
  python server.py install-task         Windows 시작 시 자동 실행 등록 (관리자)
  python server.py uninstall-task       자동 실행 해제

다른 PC의 에이전트를 받으려면 --host 0.0.0.0 과 --cert/--key(HTTPS)를 함께 지정하세요.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime, timedelta
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR))
# 자동 업데이트 설치본(0.6.0+): 코드는 <설치>\app\<버전>\, 고정 진입점은 <설치>\agent\
VERSIONED = APP_DIR.parent.name == "app"
INSTALL_DIR = APP_DIR.parent.parent if VERSIONED else APP_DIR.parent
ENTRY_DIR = INSTALL_DIR / "agent" if VERSIONED else APP_DIR

from checks import (ACCEPTED, CHECKS, ERROR, FAIL, NA, PASS, SEVERITY_LABEL, STATUS_LABEL, WARN, Result,  # noqa: E402
                    apply_exceptions, effective_status, summarize)
from report import CSS as REPORT_CSS, render as render_report  # noqa: E402

VERSION = "0.6.3"
APP_NAME = "SecurePC"
DEFAULT_PORT = 8470
SESSION_HOURS = 8
MAX_BODY = 8 * 1024 * 1024
KEEP_PAYLOADS = 30          # 단말별 상세 보고서 보관 개수 (요약 이력은 계속 보관)
POLL_SECONDS = 300
TITLES = {cd.id: cd.title for cd in CHECKS}
SEVERITY = {cd.id: cd.severity for cd in CHECKS}
COMMANDS = {"scan_now": "지금 진단", "set_schedule": "진단 시각 변경"}


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def e(v) -> str:
    return escape("" if v is None else str(v), quote=True)


def default_data_dir() -> Path:
    pf = [os.environ.get(k) for k in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
    if any(p and str(APP_DIR).lower().startswith(p.lower()) for p in pf):
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_NAME / "server"
    return APP_DIR / "server_data"


# ======================================================================= 보안
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    n = 600_000
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, n)
    return f"pbkdf2_sha256${n}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(n))
        return hmac.compare_digest(calc.hex(), dk)
    except (ValueError, TypeError):
        return False


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def restrict_acl(path: Path):
    """Windows: SYSTEM과 Administrators만 접근 (DB와 토큰 보호)."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
        except OSError:
            pass
        return
    try:
        r = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F",
                            "*S-1-5-32-544:(OI)(CI)F", "/Q"], capture_output=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode:
            print(f"경고: {path} 권한 설정 실패 (icacls 코드 {r.returncode})", file=sys.stderr)
    except (OSError, subprocess.SubprocessError) as ex:
        print(f"경고: {path} 권한 설정 실패: {ex}", file=sys.stderr)


# ======================================================================= DB
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS admins(username TEXT PRIMARY KEY, pw TEXT NOT NULL, created TEXT);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, username TEXT, csrf TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY, machine_id TEXT UNIQUE, hostname TEXT, key_hash TEXT, status TEXT,
  grp TEXT DEFAULT '', os TEXT, ip TEXT, user TEXT, agent_version TEXT, schedule TEXT,
  first_seen TEXT, last_seen TEXT, last_report TEXT, score INTEGER, grade TEXT,
  fail INTEGER, warn INTEGER, fail_ids TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  generated_at TEXT, received TEXT, score INTEGER, grade TEXT, counts TEXT, fail_ids TEXT, payload BLOB,
  UNIQUE(device_id, generated_at));
CREATE TABLE IF NOT EXISTS commands(
  id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  type TEXT, args TEXT, status TEXT, created TEXT, updated TEXT, created_by TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, time TEXT, actor TEXT, action TEXT, detail TEXT, ip TEXT);
CREATE INDEX IF NOT EXISTS ix_reports_dev ON reports(device_id, generated_at);
CREATE INDEX IF NOT EXISTS ix_cmd_dev ON commands(device_id, status);
CREATE TABLE IF NOT EXISTS exceptions(
  id INTEGER PRIMARY KEY, device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  check_id TEXT NOT NULL, req_status TEXT, req_detail TEXT, reason TEXT NOT NULL,
  requester TEXT, requester_sid TEXT, request_uuid TEXT, source TEXT, status TEXT NOT NULL,
  created TEXT, decided TEXT, decided_by TEXT, decision_note TEXT, expires TEXT, updated TEXT,
  UNIQUE(device_id, request_uuid));
CREATE UNIQUE INDEX IF NOT EXISTS ux_exc_active ON exceptions(device_id, check_id) WHERE status IN ('pending','approved');
CREATE INDEX IF NOT EXISTS ix_exc_status ON exceptions(status);
CREATE TABLE IF NOT EXISTS update_notes(version TEXT PRIMARY KEY, note TEXT, updated TEXT, by TEXT);
CREATE TABLE IF NOT EXISTS update_history(id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT, actor TEXT, action TEXT,
  version TEXT, grp TEXT, note TEXT);
"""
SCHEMA_VERSION = 4


def migrate(c):
    """기존 DB에 새 열을 추가합니다 (PRAGMA user_version으로 관리)."""
    ver = c.execute("PRAGMA user_version").fetchone()[0]
    if ver < 2:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(devices)")}
        if "accepted" not in cols:
            c.execute("ALTER TABLE devices ADD COLUMN accepted INTEGER DEFAULT 0")
    if ver < 3:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(devices)")}
        for col in ("update_version", "update_status", "update_msg", "update_time"):
            if col not in cols:
                c.execute(f"ALTER TABLE devices ADD COLUMN {col} TEXT DEFAULT ''")
    if ver < 4:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(exceptions)")}
        if "req_days" not in cols:   # 요청한 기간 (일, 0 = 영구, NULL = 지정 안 함)
            c.execute("ALTER TABLE exceptions ADD COLUMN req_days INTEGER")
    if ver < SCHEMA_VERSION:
        c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


class DB:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.tx() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
            migrate(c)
            if not self.setting(c, "enroll_token"):
                self.set_setting(c, "enroll_token", secrets.token_urlsafe(24))
            if self.setting(c, "auto_approve") is None:
                self.set_setting(c, "auto_approve", "1")
            if self.setting(c, "stale_days") is None:
                self.set_setting(c, "stale_days", "3")

    @contextmanager
    def tx(self):
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    @staticmethod
    def setting(c, key, default=None):
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    @staticmethod
    def set_setting(c, key, value):
        c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, str(value)))

    @staticmethod
    def audit(c, actor, action, detail="", ip=""):
        c.execute("INSERT INTO audit(time,actor,action,detail,ip) VALUES(?,?,?,?,?)",
                  (now(), actor, action, detail[:500], ip))


# ==================================================================== 보고서 저장
def store_report(c, device_id: int, payload: dict, ip: str) -> bool:
    meta, summary = payload.get("meta") or {}, payload.get("summary") or {}
    results = payload.get("results") or []
    gen = str(meta.get("generated_at") or now())[:19]
    if not isinstance(results, list) or "score" not in summary:
        raise ValueError("보고서 형식이 올바르지 않습니다")
    dev = c.execute("SELECT last_report FROM devices WHERE id=?", (device_id,)).fetchone()
    is_latest = not dev["last_report"] or gen >= dev["last_report"]
    parsed = payload_results(payload)
    if is_latest:
        resolve_fixed(c, device_id, parsed)
    fail_ids = [r.get("id") for r in results if isinstance(r, dict) and r.get("status") == FAIL]
    counts = summary.get("counts") or {}
    score, grade, accepted = summary.get("score"), summary.get("grade"), 0
    if exception_rows(c, device_id):
        # 위험 수용이 있으면 서버가 점수를 다시 계산합니다 (단말이 보낸 accepted 값은 믿지 않음)
        _, s, fail_ids = score_results(c, device_id, parsed)
        score, grade, counts, accepted = s["score"], s["grade"], s["counts"], s["counts"].get(ACCEPTED, 0)
    blob = gzip.compress(json.dumps(payload, ensure_ascii=False).encode())
    cur = c.execute(
        "INSERT OR IGNORE INTO reports(device_id,generated_at,received,score,grade,counts,fail_ids,payload) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (device_id, gen, now(), int(score or 0), str(grade or ""), json.dumps(counts), json.dumps(fail_ids), blob))
    if not cur.rowcount:
        return False
    if is_latest:
        sysinfo = payload.get("system") or {}
        c.execute(
            "UPDATE devices SET last_report=?, score=?, grade=?, fail=?, warn=?, fail_ids=?, accepted=?, os=?, user=?, "
            "ip=?, agent_version=?, hostname=COALESCE(?, hostname) WHERE id=?",
            (gen, int(score or 0), grade, int(counts.get(FAIL, 0)), int(counts.get(WARN, 0)), json.dumps(fail_ids),
             accepted, " ".join(str(x) for x in (sysinfo.get("os"), sysinfo.get("display_version")) if x) or None,
             sysinfo.get("user"), sysinfo.get("ipv4") or ip, meta.get("version"),
             sysinfo.get("computer_name") or meta.get("hostname"), device_id))
    # 오래된 상세 보고서 본문은 지우고 요약만 남깁니다
    c.execute("UPDATE reports SET payload=NULL WHERE device_id=? AND payload IS NOT NULL AND id NOT IN "
              "(SELECT id FROM reports WHERE device_id=? ORDER BY generated_at DESC LIMIT ?)",
              (device_id, device_id, KEEP_PAYLOADS))
    return True


def load_payload(row) -> dict | None:
    if not row or row["payload"] is None:
        return None
    return json.loads(gzip.decompress(row["payload"]).decode())


def payload_results(payload: dict) -> list[Result]:
    fields = {"id", "category", "title", "severity", "status", "detail", "remediation", "data"}
    out = []
    for r in payload.get("results") or []:
        if isinstance(r, dict) and r.get("status") in STATUS_LABEL and r.get("severity") in SEVERITY_LABEL:
            out.append(Result(**{k: r.get(k) for k in fields}))
    return out


# ================================================================ 위험 수용 (예외)
EXC_KO = {"pending": "승인 대기", "approved": "승인됨", "rejected": "반려", "expired": "만료", "revoked": "취소",
          "resolved": "해소", "cancelled": "철회"}
EXC_DEFAULT_DAYS, EXC_MAX_DAYS = 90, 3650
EXC_PERIODS = [30, 90, 180, 365, 730, 0]     # 선택지 (0 = 영구)


def parse_days(v, default=EXC_DEFAULT_DAYS):
    """기간 입력 → 일수 (0 = 영구). 잘못된 값은 default."""
    sv = str(v if v is not None else "").strip()
    if sv in ("0", "permanent", "영구"):
        return 0
    try:
        return min(max(int(sv), 1), EXC_MAX_DAYS)
    except ValueError:
        return default


def days_label(days) -> str:
    if days is None or days == "":
        return "지정 안 함"
    d = int(days)
    if d == 0:
        return "영구"
    return f"{d // 365}년" if d % 365 == 0 else f"{d}일"


def until_for(days: int):
    """만료일 (영구면 None)."""
    return None if days == 0 else (date.today() + timedelta(days=days)).isoformat()


def until_label(until) -> str:
    return f"{until}까지" if until else "영구"


def period_select(name="days", selected=EXC_DEFAULT_DAYS) -> str:
    sel = selected if selected in EXC_PERIODS else EXC_DEFAULT_DAYS
    return (f'<select name="{name}" title="수용 기간">' + "".join(
        f'<option value="{d}" {"selected" if d == sel else ""}>{days_label(d)}</option>' for d in EXC_PERIODS)
        + "</select>")
EXC_REASON_MIN, EXC_REASON_MAX = 10, 1000
EXC_MAX_PENDING = 20            # 단말당 대기 중인 요청 상한
EXC_RETRY_HOURS = 24            # 반려 후 같은 항목 재요청 제한


def today_str() -> str:
    return date.today().isoformat()


def clean_text(v, limit) -> str:
    """제어 문자(줄바꿈 제외)를 지우고 길이를 제한합니다."""
    t = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", "", str(v or "").replace("\r\n", "\n")).strip()
    return t[:limit]


def exception_rows(c, device_id) -> list[dict]:
    """점수 계산에 쓰는 승인된 예외 (apply_exceptions 형식)."""
    return [{"id": r["id"], "check_id": r["check_id"], "status": "approved", "until": r["expires"],
             "by": r["decided_by"], "note": r["decision_note"], "req_status": r["req_status"]}
            for r in c.execute("SELECT * FROM exceptions WHERE device_id=? AND status='approved'", (device_id,))]


def score_results(c, device_id, results: list[Result]):
    apply_exceptions(results, exception_rows(c, device_id))
    s = summarize(results)
    return results, s, [r.id for r in results if effective_status(r) == FAIL]


def latest_results(c, device_id) -> list[Result] | None:
    row = c.execute("SELECT payload FROM reports WHERE device_id=? AND payload IS NOT NULL "
                    "ORDER BY generated_at DESC LIMIT 1", (device_id,)).fetchone()
    payload = load_payload(row)
    return payload_results(payload) if payload else None


def refresh_device_score(c, device_id):
    """예외 승인·취소·만료 뒤 단말의 현재 점수를 최신 보고서로 다시 계산합니다 (과거 보고서 점수는 그대로)."""
    results = latest_results(c, device_id)
    if results is None:
        return
    _, s, fail_ids = score_results(c, device_id, results)
    cnt = s["counts"]
    c.execute("UPDATE devices SET score=?, grade=?, fail=?, warn=?, fail_ids=?, accepted=? WHERE id=?",
              (s["score"], s["grade"], cnt.get(FAIL, 0), cnt.get(WARN, 0), json.dumps(fail_ids),
               cnt.get(ACCEPTED, 0), device_id))


def resolve_fixed(c, device_id, results: list[Result]):
    """최신 결과에서 양호/해당 없음이 된 항목의 예외(대기·승인)를 '해소'로 닫습니다."""
    status = {r.id: r.status for r in results}
    for x in c.execute("SELECT id, check_id FROM exceptions WHERE device_id=? AND status IN ('pending','approved')",
                       (device_id,)).fetchall():
        if status.get(x["check_id"]) in (PASS, NA):
            c.execute("UPDATE exceptions SET status='resolved', updated=? WHERE id=?", (now(), x["id"]))
            DB.audit(c, "system", "위험 수용 해소 (조치됨)", f"단말 {device_id} {x['check_id']}")


def expire_exceptions(c):
    rows = c.execute("SELECT id, device_id, check_id FROM exceptions WHERE status='approved' "
                     "AND expires IS NOT NULL AND expires < ?", (today_str(),)).fetchall()
    for r in rows:
        c.execute("UPDATE exceptions SET status='expired', updated=? WHERE id=?", (now(), r["id"]))
        DB.audit(c, "system", "위험 수용 만료", f"단말 {r['device_id']} {r['check_id']}")
    for dev in {r["device_id"] for r in rows}:
        refresh_device_score(c, dev)


def device_exception_state(c, device_id) -> list[dict]:
    """단말에 내려보내는 예외 상태 (진행 중 + 최근 30일 안에 결정된 건)."""
    since = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    rows = c.execute("SELECT * FROM exceptions WHERE device_id=? AND (status IN ('pending','approved') OR updated>=?) "
                     "ORDER BY id", (device_id, since)).fetchall()
    return [{"id": r["id"], "check_id": r["check_id"], "status": r["status"], "until": r["expires"],
             "by": r["decided_by"], "note": r["decision_note"], "req_status": r["req_status"],
             "request_uuid": r["request_uuid"], "reason": r["reason"], "updated": r["updated"],
             "req_days": r["req_days"], "created": r["created"], "decided": r["decided"],
             "source": r["source"]} for r in rows]


def pending_exception_count(c) -> int:
    return c.execute("SELECT COUNT(*) FROM exceptions e JOIN devices d ON d.id=e.device_id "
                     "WHERE e.status='pending'").fetchone()[0]


def csv_safe(v):
    """CSV 수식 주입 방지: = + - @ 탭 CR로 시작하는 외부 문자열 앞에 '를 붙입니다."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


# ======================================================================= HTML
ADMIN_CSS = """
.nav{background:#0f172a;color:#e2e8f0}
.nav .in{max-width:1240px;margin:0 auto;padding:0 20px;display:flex;align-items:center;gap:22px;height:56px}
.nav .brand{display:flex;align-items:center;gap:10px;font-weight:700;color:#fff;text-decoration:none;margin-right:12px}
.nav .brand img{width:28px;height:28px}
.nav a{color:#cbd5e1;text-decoration:none;font-size:15px}.nav a.on,.nav a:hover{color:#fff}
.nav .sp{flex:1}.nav form{margin:0}
.nbadge{background:#e53e3e;color:#fff;border-radius:999px;padding:1px 7px;font-size:12px;font-weight:700}
.reason{white-space:pre-wrap;word-break:break-word;max-width:420px}
.tabs{display:flex;gap:8px;margin-bottom:12px}.tabs a{padding:5px 12px;border:1px solid var(--line);border-radius:8px;text-decoration:none}
.tabs a.on{background:#0f172a;color:#fff;border-color:#0f172a}
.exc-st{display:inline-block;border-radius:999px;padding:2px 9px;font-size:12px;font-weight:700;background:#e2e8f0;color:#334155}
.exc-pending{background:#fefcbf;color:#744210}.exc-approved{background:#e6fffa;color:#234e52}.exc-rejected{background:#fed7d7;color:#822727}
.exc-form{display:flex;flex-wrap:wrap;gap:6px;align-items:center}.exc-form input[type=number]{width:70px}
.nav button{background:none;border:1px solid #334155;color:#cbd5e1;border-radius:8px;padding:5px 12px;cursor:pointer;font:inherit;font-size:14px}
.wrap{max-width:1240px}
.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.kpi b{display:block;font-size:30px;line-height:1.1}.kpi span{color:var(--muted);font-size:13px}
.kpi.alert b{color:var(--fail)}.kpi.warn b{color:var(--warn)}
.cols{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px}
.hbar{display:grid;grid-template-columns:minmax(0,1fr) 140px 44px;gap:10px;align-items:center;font-size:14px;padding:5px 0}
.hbar .t{height:10px;background:var(--line);border-radius:5px;overflow:hidden}.hbar .t i{display:block;height:100%}
.hbar a{color:var(--ink);text-decoration:none}.hbar a:hover{color:var(--accent);text-decoration:underline}
table.list td a{color:var(--accent);text-decoration:none}table.list td a:hover{text-decoration:underline}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:middle}
.st-approved{background:var(--pass)}.st-pending{background:var(--warn)}.st-blocked{background:var(--fail)}
.stale{color:var(--fail);font-size:12px}
.score{font-weight:700}.g-A,.g-B{color:var(--pass)}.g-C{color:var(--warn)}.g-D,.g-F{color:var(--fail)}
form.inline{display:inline-flex;gap:6px;align-items:center;margin:0 8px 8px 0}
input,select{font:inherit;font-size:15px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:#fff}
button.btn,a.btn{font:inherit;font-size:14px;padding:7px 14px;border-radius:8px;border:1px solid var(--ink);background:var(--ink);
 color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.btn.ghost,a.btn.ghost{background:#fff;color:var(--ink);border-color:var(--line)}
button.btn.danger{background:var(--fail);border-color:var(--fail)}
.filters form{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.flash{background:#ecfdf3;border:1px solid #a7e3bd;color:#14532d;border-radius:10px;padding:10px 14px;margin-bottom:16px}
.flash.err{background:#fdeeee;border-color:#f1b5b5;color:#8a1c1c}
.login{max-width:380px;margin:80px auto}.login label{display:block;font-size:13px;color:var(--muted);margin:12px 0 4px}
.login input{width:100%}.login button{width:100%;margin-top:18px}
code.tok{background:#f1f5f9;border:1px solid var(--line);border-radius:6px;padding:4px 8px;word-break:break-all}
.cmd-queued,.cmd-sent{color:var(--warn)}.cmd-done{color:var(--pass)}.cmd-failed{color:var(--fail)}
.nbadge[hidden]{display:none}
.toasts{position:fixed;top:64px;right:16px;z-index:1000;display:flex;flex-direction:column;gap:8px}
.toast{background:#0f172a;color:#fff;border-radius:10px;padding:12px 14px;box-shadow:0 8px 24px rgba(15,23,42,.25);
 max-width:360px;font-size:14px;display:flex;gap:10px;align-items:flex-start}
.toast a{color:#93c5fd}.toast b{display:block;margin-bottom:2px}
.toast button{background:none;border:0;color:#cbd5e1;font-size:16px;cursor:pointer;padding:0 0 0 4px}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.cols{grid-template-columns:1fr}}
"""

APP_JS = """
document.addEventListener('submit',ev=>{const f=ev.target,m=f.dataset.confirm;if(m&&!confirm(m)){ev.preventDefault();return;}
const ts=f.dataset.confirmSelect;if(ts){const sel=f.querySelector('select[name='+ts+']'),g=f.querySelector('select[name=group]');
const msg=sel.value?(sel.value+' 버전을 '+(g&&g.value?'그룹 '+g.value+'(과 서버 PC)':'모든 단말')+'에 배포할까요?'):'자동 업데이트 배포를 중지할까요?';
if(!confirm(msg)){ev.preventDefault();return;}}
if(f.dataset.upload){ev.preventDefault();const file=f.querySelector('input[type=file]').files[0],o=f.querySelector('.upmsg');
if(!file)return;o.textContent='올리는 중...';fetch(f.dataset.upload,{method:'POST',credentials:'same-origin',
headers:{'Content-Type':'application/octet-stream','X-CSRF-Token':f.dataset.csrf},body:file})
.then(r=>r.json()).then(j=>{o.textContent=j.message||'';if(j.ok)setTimeout(()=>location.reload(),800);})
.catch(()=>{o.textContent='올리지 못했습니다';});}});
(function(){const badge=document.getElementById('exc-badge');if(!badge)return;
const KEY='spc.lastExcId';let box=null,stopped=false,timer=null;
const getSeen=()=>{try{return parseInt(localStorage.getItem(KEY)||'',10);}catch(_){return NaN;}};
const setSeen=v=>{try{localStorage.setItem(KEY,String(v));}catch(_){}};
function toast(title,text){if(!box){box=document.createElement('div');box.className='toasts';document.body.appendChild(box);}
const t=document.createElement('div');t.className='toast';const m=document.createElement('div');
const b=document.createElement('b');b.textContent=title;const s=document.createElement('span');s.textContent=text;
const a=document.createElement('a');a.href='/exceptions?tab=pending';a.textContent=' 확인하기';
m.appendChild(b);m.appendChild(s);m.appendChild(a);const x=document.createElement('button');x.type='button';
x.textContent='×';x.setAttribute('aria-label','닫기');x.addEventListener('click',()=>t.remove());
t.appendChild(m);t.appendChild(x);box.appendChild(t);setTimeout(()=>t.remove(),15000);
try{if(document.visibilityState!=='visible'&&window.Notification&&Notification.permission==='granted')
new Notification('SecurePC · '+title,{body:text});}catch(_){}}
function check(){if(stopped)return;const seen=getSeen();
fetch('/api/admin/pending-summary'+(isNaN(seen)?'':'?since='+seen),{credentials:'same-origin',
headers:{'Accept':'application/json'},cache:'no-store'})
.then(r=>{if(r.status===401){stopped=true;throw 0;}return r.json();}).then(j=>{
badge.textContent=j.count?String(j.count):'';badge.hidden=!j.count;
const cur=getSeen(),items=(j.items||[]).filter(i=>isNaN(cur)||i.id>cur);
if(items.length>3)toast('새 위험 수용 요청 '+items.length+'건','승인을 기다리는 요청이 '+j.count+'건 있습니다.');
else items.reverse().forEach(i=>toast('새 위험 수용 요청',i.pc+' · '+i.check_id+' '+(i.title||'')));
const lid=j.latest_id==null?0:j.latest_id;if(isNaN(cur)||lid>cur)setSeen(lid);schedule(20000);})
.catch(()=>schedule(60000));}
function schedule(ms){clearTimeout(timer);if(!stopped)timer=setTimeout(()=>{
if(document.visibilityState==='visible')check();else schedule(ms);},ms);}
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')check();});
document.addEventListener('click',ev=>{const n=ev.target.closest&&ev.target.closest('[data-notify]');
if(n&&window.Notification)Notification.requestPermission().then(p=>{n.textContent=p==='granted'?'브라우저 알림 켜짐':'브라우저 알림이 허용되지 않았습니다';});});
check();})();
"""


def svg_trend(points: list[tuple[str, float]], height=220, width=1000) -> str:
    if not points:
        return '<p class="sub">아직 데이터가 없습니다.</p>'
    w, h, pl, pr, pt, pb = width, height, 36, 16, 26, 28
    n = len(points)

    def x(i):
        return pl + (w - pl - pr) * (i / (n - 1) if n > 1 else 0.5)

    def y(v):
        return pt + (h - pt - pb) * (1 - v / 100)

    grid = "".join(f'<line x1="{pl}" x2="{w - pr}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#e3e6ec"/>'
                   f'<text x="{pl - 8}" y="{y(v) + 4:.1f}" text-anchor="end" font-size="12" fill="#5d6678">{v}</text>'
                   for v in (25, 50, 75, 100))
    line = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, (_, v) in enumerate(points))
    dots = "".join(f'<circle cx="{x(i):.1f}" cy="{y(v):.1f}" r="3.5" fill="#2b6cb0"><title>{e(lbl)} · {v:.0f}점</title></circle>'
                   for i, (lbl, v) in enumerate(points))
    last = points[-1]
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="점수 추이">{grid}'
            f'<polyline points="{line}" fill="none" stroke="#2b6cb0" stroke-width="2.5"/>{dots}'
            f'<text x="{x(n - 1):.1f}" y="{y(last[1]) - 10:.1f}" text-anchor="{"end" if n > 1 else "middle"}" font-size="14" '
            f'font-weight="700" fill="#1d2330">{last[1]:.0f}점</text>'
            f'<text x="{pl}" y="{h - 6}" font-size="12" fill="#5d6678">{e(points[0][0])}</text>'
            f'<text x="{w - pr}" y="{h - 6}" font-size="12" fill="#5d6678" text-anchor="end">{e(last[0])}</text></svg>')


def grade_cls(g) -> str:
    return f"g-{e(g)}" if g else ""


STATUS_KO = {"approved": "정상", "pending": "승인 대기", "blocked": "차단"}


# ===================================================================== 핸들러
class Handler(BaseHTTPRequestHandler):
    server_version = "SecurePCServer"
    sys_version = ""

    # ------------------------------------------------------------ 공통 응답
    def log_message(self, fmt, *args):
        if "/api/admin/pending-summary" in (getattr(self, "path", "") or ""):
            return   # 20초마다 오는 알림 확인은 접속 로그에 남기지 않습니다
        if not getattr(self.server, "quiet", False):
            sys.stderr.write(f"{now()} {self.client_address[0]} {fmt % args}\n")

    def _headers(self, status, ctype, extra=None, csp=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp or (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'"))
        for k, v in (extra or {}).items():
            self.send_header(k, v)

    def send_body(self, status, ctype, body: bytes, extra=None, csp=None):
        self._headers(status, ctype, extra, csp)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def html(self, body: str, status=200, extra=None, csp=None):
        self.send_body(status, "text/html; charset=utf-8", body.encode("utf-8"), extra, csp)

    def json(self, obj, status=200):
        self.send_body(status, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode())

    def redirect(self, url, extra=None):
        self._headers(303, "text/plain", {"Location": url, **(extra or {})})
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ------------------------------------------------------------ 요청 읽기
    @property
    def ip(self) -> str:
        return self.client_address[0]

    def is_local(self) -> bool:
        try:
            return ipaddress.ip_address(self.ip).is_loopback
        except ValueError:
            return False

    def body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise PayloadTooLarge()
        return self.rfile.read(n) if n else b""

    def form(self) -> dict:
        data = parse_qs(self.body().decode("utf-8", "replace"), keep_blank_values=True)
        self._form_list = data          # 같은 이름이 여러 개인 값 (체크박스 목록)
        return {k: v[0] for k, v in data.items()}

    def json_body(self) -> dict:
        raw = self.body()
        if self.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
            if len(raw) > MAX_BODY * 4:
                raise PayloadTooLarge()
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON 객체가 필요합니다")
        return data

    # ------------------------------------------------------------ 세션
    def session(self):
        ck = SimpleCookie(self.headers.get("Cookie") or "")
        tok = ck.get("spc_session")
        if not tok:
            return None
        with self.server.db.tx() as c:
            row = c.execute("SELECT * FROM sessions WHERE token_hash=?", (sha256(tok.value),)).fetchone()
            if not row or row["expires"] < time.time():
                return None
            return dict(row)

    def cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.server.tls else ""
        return f"spc_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def host_allowed(self) -> bool:
        """DNS 리바인딩 방지: 이 PC 전용(127.0.0.1)으로 열었으면 Host가 이 PC 주소일 때만 응답."""
        allowed = self.server.allowed_hosts
        if allowed is None:
            return True
        host = (self.headers.get("Host") or "").strip().lower()
        name = host[1:].split("]")[0] if host.startswith("[") else host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in allowed

    def check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin or origin == "null":
            return origin is None
        return urlparse(origin).netloc == self.headers.get("Host")

    # ------------------------------------------------------------ 라우팅
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def dispatch(self, method):
        url = urlparse(self.path)
        self.query = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path.rstrip("/") or "/"
        if not self.host_allowed():
            return self.send_body(421, "text/plain; charset=utf-8", "허용되지 않은 Host입니다".encode())
        try:
            for m, pattern, fn, kind in ROUTES:
                if m != method:
                    continue
                mt = re.fullmatch(pattern, path)
                if not mt:
                    continue
                if kind == "agent":
                    dev = self.device_auth()
                    if dev is None:
                        return
                    return fn(self, dev, *mt.groups())
                if kind == "admin_api":
                    # 관리자 화면의 새 요청 알림 (읽기 전용 JSON, 세션 없으면 401)
                    sess = self.session()
                    if not sess:
                        return self.json({"error": "unauthorized"}, 401)
                    self.sess = sess
                    return fn(self, *mt.groups())
                if kind in ("admin", "admin_raw"):
                    with self.server.db.tx() as c:
                        has_admin = c.execute("SELECT 1 FROM admins LIMIT 1").fetchone()
                    if not has_admin:
                        return self.redirect("/setup")
                    sess = self.session()
                    if not sess:
                        return self.redirect("/login") if method == "GET" else self.html("세션이 만료되었습니다", 403)
                    if kind == "admin_raw":
                        # 파일 업로드: 본문은 그대로 두고 CSRF는 헤더로 확인합니다
                        if not (hmac.compare_digest(self.headers.get("X-CSRF-Token") or "", sess["csrf"])
                                and self.check_origin()):
                            return self.json({"ok": False, "message": "요청을 확인할 수 없습니다 (CSRF)"}, 403)
                        self.sess = sess
                        return fn(self, *mt.groups())
                    if method == "POST":
                        f = self.form()
                        self.form_list = getattr(self, "_form_list", {})
                        if not (hmac.compare_digest(f.get("_csrf", ""), sess["csrf"]) and self.check_origin()):
                            return self.html("요청을 확인할 수 없습니다 (CSRF)", 403)
                        self.f = f
                    self.sess = sess
                    return fn(self, *mt.groups())
                return fn(self, *mt.groups())
            if path.startswith("/api/"):
                return self.json({"error": "not_found"}, 404)
            return self.html(self.page("찾을 수 없음", "<h1>페이지를 찾을 수 없습니다</h1>"), 404)
        except PayloadTooLarge:
            return self.json({"error": "too_large"}, 413)
        except (ValueError, json.JSONDecodeError, OSError) as ex:
            if path.startswith("/api/"):
                return self.json({"error": "bad_request", "message": str(ex)[:200]}, 400)
            return self.html(self.page("오류", f"<h1>요청을 처리할 수 없습니다</h1><p>{e(ex)}</p>"), 400)

    # ------------------------------------------------------------ 레이아웃
    def page(self, title, body, active="") -> str:
        nav = ""
        sess = getattr(self, "sess", None)
        if sess:
            with self.server.db.tx() as c:
                n_exc = pending_exception_count(c)
            badge = f' <span id="exc-badge" class="nbadge"{"" if n_exc else " hidden"}>{n_exc or ""}</span>'
            links = "".join(f'<a href="{href}" class="{"on" if active == key else ""}">{label}</a>'
                            for key, href, label in (("dash", "/", "대시보드"), ("dev", "/devices", "단말"),
                                                     ("exc", "/exceptions", "위험 수용" + badge),
                                                     ("set", "/settings", "설정")))
            nav = (f'<nav class="nav"><div class="in"><a class="brand" href="/"><img src="/static/logo.png" alt="">'
                   f'SecurePC 관리</a>{links}<span class="sp"></span><span class="sub" style="color:#94a3b8">'
                   f'{e(sess["username"])}</span><form method="post" action="/logout">{self.csrf()}'
                   f'<button>로그아웃</button></form></div></nav>')
        flash = ""
        if self.query.get("ok"):
            flash = f'<div class="flash">{e(self.query["ok"])}</div>'
        elif self.query.get("err"):
            flash = f'<div class="flash err">{e(self.query["err"])}</div>'
        return (f'<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">'
                f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} - SecurePC 관리</title>'
                f'<link rel="stylesheet" href="/static/app.css"><link rel="icon" href="/static/logo.png"></head>'
                f'<body>{nav}<main class="wrap">{flash}{body}</main><script src="/static/app.js"></script></body></html>')

    def csrf(self) -> str:
        sess = getattr(self, "sess", None)
        return f'<input type="hidden" name="_csrf" value="{e(sess["csrf"])}">' if sess else ""

    # ------------------------------------------------------------ 에이전트 인증
    def device_auth(self):
        auth = self.headers.get("Authorization") or ""
        m = re.fullmatch(r"Bearer (\d+)\.([\w-]{20,200})", auth.strip())
        if not m:
            self.json({"error": "unauthorized"}, 401)
            return None
        with self.server.db.tx() as c:
            dev = c.execute("SELECT * FROM devices WHERE id=?", (int(m[1]),)).fetchone()
            if not dev or not hmac.compare_digest(dev["key_hash"] or "", sha256(m[2])):
                self.json({"error": "unauthorized"}, 401)
                return None
            c.execute("UPDATE devices SET last_seen=? WHERE id=?", (now(), dev["id"]))
            if dev["status"] == "blocked":
                self.json({"error": "blocked"}, 403)
                return None
            if dev["status"] != "approved":
                self.json({"error": "pending"}, 403)
                return None
            return dict(dev)


class PayloadTooLarge(Exception):
    pass


# ================================================================ 에이전트 API
def api_enroll(h: Handler):
    d = h.json_body()
    machine_id = str(d.get("machine_id") or "").strip()[:100]
    hostname = str(d.get("hostname") or "").strip()[:100]
    if not machine_id or not hostname:
        return h.json({"error": "bad_request", "message": "machine_id와 hostname이 필요합니다"}, 400)
    with h.server.db.tx() as c:
        token = DB.setting(c, "enroll_token") or ""
        if not hmac.compare_digest(str(d.get("token") or ""), token):
            DB.audit(c, "agent", "등록 거부 (토큰 불일치)", hostname, h.ip)
            return h.json({"error": "invalid_token"}, 403)
        key = secrets.token_urlsafe(32)
        dev = c.execute("SELECT * FROM devices WHERE machine_id=?", (machine_id,)).fetchone()
        if dev and dev["status"] == "blocked":
            return h.json({"error": "blocked"}, 403)
        status = "approved" if DB.setting(c, "auto_approve") == "1" else "pending"
        if dev:
            c.execute("UPDATE devices SET key_hash=?, hostname=?, last_seen=?, agent_version=? WHERE id=?",
                      (sha256(key), hostname, now(), d.get("agent_version"), dev["id"]))
            dev_id = dev["id"]
            status = dev["status"]
            DB.audit(c, "agent", "단말 재등록", hostname, h.ip)
        else:
            cur = c.execute("INSERT INTO devices(machine_id,hostname,key_hash,status,os,agent_version,first_seen,last_seen,ip) "
                            "VALUES(?,?,?,?,?,?,?,?,?)",
                            (machine_id, hostname, sha256(key), status, d.get("os"), d.get("agent_version"),
                             now(), now(), h.ip))
            dev_id = cur.lastrowid
            DB.audit(c, "agent", "새 단말 등록" + (" (승인 대기)" if status == "pending" else ""), hostname, h.ip)
    return h.json({"device_id": dev_id, "device_key": key, "status": status, "poll_seconds": POLL_SECONDS})


def api_report(h: Handler, dev):
    payload = h.json_body()
    with h.server.db.tx() as c:
        new = store_report(c, dev["id"], payload, h.ip)
    return h.json({"ok": True, "stored": new})


def api_commands(h: Handler, dev):
    with h.server.db.tx() as c:
        if h.query.get("schedule"):
            c.execute("UPDATE devices SET schedule=? WHERE id=?", (h.query["schedule"][:5], dev["id"]))
        v = h.query.get("v") or ""
        if re.fullmatch(r"\d+\.\d+\.\d+", v) and v != dev["agent_version"]:
            c.execute("UPDATE devices SET agent_version=? WHERE id=?", (v, dev["id"]))
            dev = dict(dev, agent_version=v)
        rows = c.execute("SELECT id,type,args FROM commands WHERE device_id=? AND status='queued' ORDER BY id",
                         (dev["id"],)).fetchall()
        for r in rows:
            c.execute("UPDATE commands SET status='sent', updated=? WHERE id=?", (now(), r["id"]))
        expire_exceptions(c)
        exc = device_exception_state(c, dev["id"])
        update = update_offer(c, dev, h.server.db, server_pc=h.is_local())
    resp = {"commands": [{"id": r["id"], "type": r["type"], "args": json.loads(r["args"] or "{}")} for r in rows],
            "poll_seconds": POLL_SECONDS,
            # 0.6.0+: 위험 수용 상태 (구버전 에이전트는 모르는 키를 무시합니다)
            "exceptions": exc,
            "exceptions_rev": hashlib.sha256(json.dumps(exc, sort_keys=True).encode()).hexdigest()[:16]}
    if update:
        resp["update"] = update
    return h.json(resp)


# ================================================================ 자동 업데이트 배포
UPDATE_RETRY_HOURS = 6


def updates_dir(h_or_db) -> Path:
    db = getattr(getattr(h_or_db, "server", None), "db", h_or_db)
    return Path(db.path).parent / "updates"


def update_packages(db) -> list[dict]:
    """서버에 올라온 업데이트 패키지 목록 (서명 검증을 통과한 것만, 최신 버전 먼저)."""
    import updater
    out = []
    d = updates_dir(db)
    if not d.is_dir():
        return out
    for p in d.glob("SecurePC-Update-*.zip"):
        try:
            data = p.read_bytes()
            manifest, _ = updater.verify_package(data, updater.load_pubkeys(), "0.0.0")
        except (OSError, updater.UpdateError):
            continue
        out.append({"version": manifest["version"], "path": p, "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(), "notes": str(manifest.get("notes") or "")[:300],
                    "built": str(manifest.get("built") or "")})
    out.sort(key=lambda x: updater.vtuple(x["version"]), reverse=True)
    return out


_PKG_CACHE: dict = {}


def package_for(db, version: str):
    """배포 대상 버전의 패키지 정보 (파일이 바뀌지 않았으면 검증 결과를 재사용)."""
    p = updates_dir(db) / f"SecurePC-Update-{version}.zip"
    try:
        st = p.stat()
    except OSError:
        return None
    key = (str(p), st.st_mtime_ns, st.st_size)
    if _PKG_CACHE.get("key") != key:
        found = [x for x in update_packages(db) if x["version"] == version]
        _PKG_CACHE.clear()
        _PKG_CACHE.update(key=key, pkg=found[0] if found else None)
    return _PKG_CACHE["pkg"]


def update_offer(c, dev, db=None, server_pc=False):
    """이 단말에 제안할 업데이트. 배포 대상 버전·그룹에 해당하고 현재 버전이 낮을 때만.
    관리 서버가 설치된 PC(같은 PC에서 접속)는 그룹과 관계없이 항상 포함합니다."""
    import updater
    target = DB.setting(c, "update_target", "")
    if not target or db is None:
        return None
    group = DB.setting(c, "update_group", "")
    if group and dev.get("grp") != group and not server_pc:
        return None
    try:
        if updater.vtuple(dev.get("agent_version") or "0.0.0") >= updater.vtuple(target):
            return None
    except ValueError:
        return None
    # 같은 버전이 실패했으면 잠시 쉬었다가 다시 시도합니다 (무한 반복 방지)
    if dev.get("update_version") == target and dev.get("update_status") in ("failed", "rolled_back"):
        try:
            last = datetime.fromisoformat(dev.get("update_time") or "")
            if (datetime.now() - last).total_seconds() < UPDATE_RETRY_HOURS * 3600:
                return None
        except ValueError:
            pass
    pkg = package_for(db, target)
    if not pkg:
        return None
    return {"version": pkg["version"], "sha256": pkg["sha256"], "size": pkg["size"]}


def api_update_download(h: Handler, dev, version):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        return h.json({"error": "not_found"}, 404)
    pkg = package_for(h.server.db, version)
    if not pkg:
        return h.json({"error": "not_found"}, 404)
    h.send_body(200, "application/octet-stream", pkg["path"].read_bytes())


def api_update_result(h: Handler, dev):
    d = h.json_body()
    status = str(d.get("status") or "")
    if status not in ("installed", "failed", "skipped", "rolled_back", "confirmed"):
        return h.json({"error": "bad_request", "message": "status"}, 400)
    version = str(d.get("version") or "")[:20]
    msg = clean_text(d.get("message"), 300)
    with h.server.db.tx() as c:
        c.execute("UPDATE devices SET update_version=?, update_status=?, update_msg=?, update_time=? WHERE id=?",
                  (version, status, msg, now(), dev["id"]))
        if status in ("installed", "confirmed") and re.fullmatch(r"\d+\.\d+\.\d+", version):
            c.execute("UPDATE devices SET agent_version=? WHERE id=?", (version, dev["id"]))
        if status in ("failed", "rolled_back"):
            DB.audit(c, f"단말 {dev['id']}", "자동 업데이트 실패" if status == "failed" else "자동 업데이트 롤백",
                     f"{version}: {msg}", h.ip)
    return h.json({"ok": True})


def short_ts(v) -> str:
    """'2026-12-21 14:05:33' → '26-12-21 14:05'."""
    try:
        return datetime.strptime(str(v)[:19], "%Y-%m-%d %H:%M:%S").strftime("%y-%m-%d %H:%M")
    except ValueError:
        return str(v or "-")


def update_history_add(c, actor, action, version="", grp="", note=""):
    c.execute("INSERT INTO update_history(time,actor,action,version,grp,note) VALUES(?,?,?,?,?,?)",
              (now(), actor, action, version, grp, clean_text(note, 300)))


def settings_update_history_delete(h: Handler):
    """배포 이력 삭제. 관리자 비밀번호를 다시 확인하고, 삭제 사실은 감사 로그에 남깁니다."""
    ids = [int(x) for x in h.form_list.get("ids", []) if str(x).isdigit()][:500]
    user = h.sess["username"]
    back = "/settings?"
    with h.server.db.tx() as c:
        row = c.execute("SELECT pw FROM admins WHERE username=?", (user,)).fetchone()
        if not row or not verify_password(h.f.get("password", ""), row["pw"]):
            DB.audit(c, user, "배포 이력 삭제 실패", "비밀번호 불일치", h.ip)
            return h.redirect(back + urlencode({"err": "관리자 비밀번호가 올바르지 않아 삭제하지 않았습니다."}) + "#updates")
        if not ids:
            return h.redirect(back + urlencode({"err": "삭제할 이력을 선택하세요."}) + "#updates")
        q = ",".join("?" * len(ids))
        gone = c.execute(f"SELECT time, action, version FROM update_history WHERE id IN ({q})", ids).fetchall()
        c.execute(f"DELETE FROM update_history WHERE id IN ({q})", ids)
        DB.audit(c, user, "배포 이력 삭제", f"{len(gone)}건: " + ", ".join(
            f"{short_ts(g['time'])} {g['action']} {g['version']}" for g in gone)[:450], h.ip)
    return h.redirect(back + urlencode({"ok": f"배포 이력 {len(gone)}건을 삭제했습니다."}) + "#updates")


def settings_update_note(h: Handler):
    """버전별 변경 내용 메모 (패키지 안의 notes와 달리 나중에 고칠 수 있습니다)."""
    version = h.f.get("version", "")
    note = clean_text(h.f.get("note"), 300)
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        return h.redirect("/settings?" + urlencode({"err": "버전이 올바르지 않습니다."}) + "#updates")
    with h.server.db.tx() as c:
        c.execute("INSERT INTO update_notes(version,note,updated,by) VALUES(?,?,?,?) ON CONFLICT(version) "
                  "DO UPDATE SET note=excluded.note, updated=excluded.updated, by=excluded.by",
                  (version, note, now(), h.sess["username"]))
        update_history_add(c, h.sess["username"], "변경 내용 수정", version, "", note)
    return h.redirect("/settings?" + urlencode({"ok": f"{version} 변경 내용을 저장했습니다."}) + "#updates")


def settings_update_upload(h: Handler):
    """관리자 페이지에서 업데이트 패키지(zip)를 올립니다. 서명이 맞지 않으면 거부합니다."""
    import updater
    data = h.body()
    try:
        manifest, _ = updater.verify_package(data, updater.load_pubkeys(), "0.0.0")
    except updater.UpdateError as ex:
        return h.json({"ok": False, "message": f"올바른 업데이트 패키지가 아닙니다: {ex}"}, 400)
    d = updates_dir(h)
    d.mkdir(parents=True, exist_ok=True)
    dest = d / f"SecurePC-Update-{manifest['version']}.zip"
    tmp = dest.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, dest)
    with h.server.db.tx() as c:
        DB.audit(c, h.sess["username"], "업데이트 패키지 등록", manifest["version"], h.ip)
        update_history_add(c, h.sess["username"], "패키지 등록", manifest["version"], "",
                           str(manifest.get("notes") or ""))
    return h.json({"ok": True, "message": f"{manifest['version']} 패키지를 등록했습니다."})


def sync_local_now():
    """서버 PC의 동기화 작업을 바로 실행해, 배포·승인을 기다리지 않고 받아 가게 합니다."""
    if os.name != "nt":
        return
    try:
        subprocess.Popen(["schtasks", "/Run", "/TN", "\\SecurePC\\ServerSync"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        pass


def settings_update_target(h: Handler):
    import updater
    target = h.f.get("target", "").strip()
    group = h.f.get("group", "").strip()[:40]
    memo = clean_text(h.f.get("note"), 300)
    if target and not package_for(h.server.db, target):
        return h.redirect("/settings?" + urlencode({"err": "해당 버전의 패키지가 없습니다."}) + "#updates")
    with h.server.db.tx() as c:
        prev = DB.setting(c, "update_target", "")
        DB.set_setting(c, "update_target", target)
        DB.set_setting(c, "update_group", group if target else "")
        DB.audit(c, h.sess["username"], "자동 업데이트 배포 설정",
                 f"{target or '중지'}{' / 그룹 ' + group if target and group else ''}", h.ip)
        if target:
            update_history_add(c, h.sess["username"], "배포", target, group or "모든 단말", memo)
        else:
            update_history_add(c, h.sess["username"], "배포 중지", prev, "", memo)
    sync_local_now()
    msg = (f"{target} 배포를 시작했습니다. 서버 PC는 바로, 다른 단말은 다음 동기화(1분 이내) 때 업데이트합니다. "
           "단말 트레이의 '지금 정책 가져오기'로 즉시 받을 수도 있습니다.") if target else "배포를 중지했습니다."
    return h.redirect("/settings?" + urlencode({"ok": msg}) + "#updates")


def updates_section(h: Handler) -> str:
    with h.server.db.tx() as c:
        target = DB.setting(c, "update_target", "")
        group = DB.setting(c, "update_group", "")
        groups = [r["grp"] for r in c.execute("SELECT DISTINCT grp FROM devices WHERE grp!='' ORDER BY grp")]
        stats = c.execute("SELECT agent_version v, COUNT(*) n FROM devices WHERE status='approved' "
                          "GROUP BY agent_version ORDER BY agent_version DESC").fetchall()
        fails = c.execute("SELECT id, hostname, update_version, update_status, update_msg, update_time FROM devices "
                          "WHERE update_status IN ('failed','rolled_back') ORDER BY update_time DESC LIMIT 20").fetchall()
        notes = {r["version"]: r for r in c.execute("SELECT * FROM update_notes")}
        first_deploy = {r["version"]: r["t"] for r in c.execute(
            "SELECT version, MIN(time) t FROM update_history WHERE action='배포' GROUP BY version")}
        hist = c.execute("SELECT * FROM update_history ORDER BY id DESC LIMIT 50").fetchall()
        done = {r["v"]: r["n"] for r in c.execute(
            "SELECT update_version v, COUNT(*) n FROM devices WHERE update_status IN ('installed','confirmed') "
            "GROUP BY update_version")}
    pkgs = update_packages(h.server.db)
    cs = h.csrf()
    def note_cell(p):
        n = notes.get(p["version"])
        text = n["note"] if n else p["notes"]
        meta = f'<div class="sub">{e(n["by"])} · {e(short_ts(n["updated"]))} 수정</div>' if n else ""
        return (f'<form class="exc-form" method="post" action="/settings/updates/note">{cs}'
                f'<input type="hidden" name="version" value="{e(p["version"])}">'
                f'<input name="note" value="{e(text)}" maxlength="300" placeholder="수정한 내용을 간단히" style="flex:1;min-width:220px">'
                f'<button class="btn ghost">저장</button></form>{meta}')

    prow = "".join(f'<tr><td><b>{e(p["version"])}</b>{" <span class=\"nbadge\">배포 중</span>" if p["version"] == target else ""}</td>'
                   f'<td>{e(short_ts(first_deploy[p["version"]])) if p["version"] in first_deploy else "-"}</td>'
                   f'<td>{done.get(p["version"], 0)}대</td><td>{e(p["built"])}</td><td>{note_cell(p)}</td>'
                   f'<td>{p["size"] // 1024} KB<div class="sub"><code>{e(p["sha256"][:12])}</code></div></td></tr>'
                   for p in pkgs) \
        or '<tr><td colspan="6" class="sub">등록된 패키지가 없습니다.</td></tr>'
    hrow = "".join(f'<tr><td><input type="checkbox" name="ids" value="{r["id"]}" form="hist-del" aria-label="선택"></td>'
                   f'<td>{e(short_ts(r["time"]))}</td><td>{e(r["action"])}</td><td>{e(r["version"] or "-")}</td>'
                   f'<td>{e(r["grp"] or "-")}</td><td>{e(r["note"] or "")}</td><td>{e(r["actor"])}</td></tr>'
                   for r in hist)
    # 배포 중인 버전이 없으면 가장 최신 패키지를 미리 선택합니다 ('배포 안 함'으로 잘못 적용하는 일 방지)
    pick = target or (pkgs[0]["version"] if pkgs else "")
    vopts = f'<option value="" {"selected" if not pick else ""}>배포 중지</option>' + "".join(
        f'<option value="{e(p["version"])}" {"selected" if p["version"] == pick else ""}>{e(p["version"])} 배포</option>'
        for p in pkgs)
    gopts = '<option value="">모든 단말</option>' + "".join(
        f'<option value="{e(g)}" {"selected" if g == group else ""}>그룹: {e(g)}</option>' for g in groups)
    vstat = " · ".join(f'{e(r["v"] or "알 수 없음")} {r["n"]}대' for r in stats) or "-"
    frow = "".join(f'<tr><td><a href="/devices/{f["id"]}">{e(f["hostname"])}</a></td><td>{e(f["update_version"])}</td>'
                   f'<td>{"롤백" if f["update_status"] == "rolled_back" else "실패"}</td><td>{e(f["update_msg"])}</td>'
                   f'<td>{e(f["update_time"])}</td></tr>' for f in fails)
    state = (f'<b>{e(target)}</b> 배포 중 ({e("그룹 " + group) if group else "모든 단말"})' if target else "배포 중지")
    return f"""<section class="card" id="updates"><h2>자동 업데이트</h2>
<p>현재 상태: {state} · 단말 버전: {vstat}</p>
<p class="note">서명된 업데이트 패키지(SecurePC-Update-버전.zip)만 등록할 수 있습니다. 단말은 1분마다 서버와 통신할 때 새 버전을 받아 검증한 뒤 설치하고, 새 버전이 실행되지 않으면 이전 버전으로 되돌립니다.</p>
<div class="scroll"><table class="list"><thead><tr><th>버전</th><th>배포 시점</th><th>설치 완료</th><th>빌드</th><th>변경 내용</th><th>크기</th></tr></thead><tbody>{prow}</tbody></table></div>
<form class="inline upload" data-upload="/settings/updates/upload" data-csrf="{e(h.sess["csrf"])}">
<input type="file" accept=".zip" required> <button class="btn ghost">패키지 올리기</button> <span class="upmsg sub"></span></form>
<form class="inline" method="post" action="/settings/updates/target" data-confirm-select="target">{cs}
<select name="target">{vopts}</select> <select name="group">{gopts}</select>
<input name="note" maxlength="300" placeholder="배포 메모 (선택)" style="min-width:220px"> <button class="btn">적용</button></form>
<p class="note">처음에는 시험용 그룹 하나에 먼저 배포해 확인한 뒤 모든 단말로 넓히세요.
<b>서버 PC는 그룹과 관계없이 항상 포함</b>되어, 관리 서버(관리자 페이지)도 함께 새 버전으로 바뀝니다.</p>
{f'<h3>실패·롤백 단말</h3><div class="scroll"><table class="list"><thead><tr><th>단말</th><th>버전</th><th>결과</th><th>내용</th><th>시각</th></tr></thead><tbody>{frow}</tbody></table></div>' if frow else ""}
<h3>배포 이력</h3>
<p class="note">"적용"을 누를 때 배포 메모와 함께 자동으로 기록됩니다.</p>
<div class="scroll"><table class="list"><thead><tr><th></th><th>시점</th><th>작업</th><th>버전</th><th>대상</th><th>메모</th><th>관리자</th></tr></thead>
<tbody>{hrow or '<tr><td colspan="7" class="sub">아직 이력이 없습니다.</td></tr>'}</tbody></table></div>
{f'''<form id="hist-del" class="inline" method="post" action="/settings/updates/history/delete" data-confirm="선택한 배포 이력을 삭제할까요? 되돌릴 수 없습니다 (감사 로그에는 삭제 기록이 남습니다).">{cs}
<input name="password" type="password" required autocomplete="current-password" placeholder="관리자 비밀번호 확인">
<button class="btn ghost">선택한 이력 삭제</button></form>''' if hist else ""}
</section>"""


def api_exception_create(h: Handler, dev):
    """단말 사용자의 예외(위험 수용) 요청. 같은 request_uuid로 다시 보내면 기존 건을 돌려줍니다."""
    d = h.json_body()
    ruuid = str(d.get("request_uuid") or "")
    check_id = str(d.get("check_id") or "")
    reason = clean_text(d.get("reason"), EXC_REASON_MAX)
    if not re.fullmatch(r"[0-9a-f]{32}", ruuid):
        return h.json({"error": "bad_request", "message": "request_uuid 형식이 올바르지 않습니다"}, 400)
    with h.server.db.tx() as c:
        old = c.execute("SELECT id, status FROM exceptions WHERE device_id=? AND request_uuid=?",
                        (dev["id"], ruuid)).fetchone()
        if old:
            return h.json({"id": old["id"], "status": old["status"]})
        err = None
        results = latest_results(c, dev["id"]) or []
        cur = {r.id: r for r in results}
        if check_id not in TITLES:
            err = "알 수 없는 진단 항목입니다"
        elif len(reason) < EXC_REASON_MIN:
            err = f"사유를 {EXC_REASON_MIN}자 이상 입력하세요"
        elif check_id not in cur or cur[check_id].status not in (FAIL, WARN):
            err = "최근 진단에서 취약하거나 주의인 항목만 요청할 수 있습니다"
        elif c.execute("SELECT 1 FROM exceptions WHERE device_id=? AND check_id=? AND status IN ('pending','approved')",
                       (dev["id"], check_id)).fetchone():
            err = "이미 진행 중인 요청이나 승인된 위험 수용이 있습니다"
        elif c.execute("SELECT COUNT(*) FROM exceptions WHERE device_id=? AND status='pending'",
                       (dev["id"],)).fetchone()[0] >= EXC_MAX_PENDING:
            err = "대기 중인 요청이 너무 많습니다"
        else:
            since = (datetime.now() - timedelta(hours=EXC_RETRY_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
            if c.execute("SELECT 1 FROM exceptions WHERE device_id=? AND check_id=? AND status='rejected' AND decided>=?",
                         (dev["id"], check_id, since)).fetchone():
                err = f"반려된 항목은 {EXC_RETRY_HOURS}시간 뒤에 다시 요청할 수 있습니다"
        if err:
            return h.json({"error": "rejected", "message": err}, 422)
        r = cur[check_id]
        requester = clean_text(d.get("requester"), 100) or "(알 수 없음)"
        req_days = parse_days(d.get("days"), None) if d.get("days") is not None else None
        x = c.execute("INSERT INTO exceptions(device_id,check_id,req_status,req_detail,reason,requester,requester_sid,"
                      "request_uuid,source,status,created,updated,req_days) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (dev["id"], check_id, r.status, (r.detail or "").splitlines()[0][:300] if r.detail else "",
                       reason, requester, clean_text(d.get("requester_sid"), 100), ruuid, "agent", "pending",
                       now(), now(), req_days))
        DB.audit(c, f"agent:{dev['hostname']}/{requester}", "예외 요청", f"{check_id} {TITLES.get(check_id, '')}", h.ip)
    return h.json({"id": x.lastrowid, "status": "pending"})


def api_command_result(h: Handler, dev, cid):
    d = h.json_body()
    status = "done" if d.get("status") == "done" else "failed"
    with h.server.db.tx() as c:
        cur = c.execute("UPDATE commands SET status=?, result=?, updated=? WHERE id=? AND device_id=?",
                        (status, str(d.get("result") or "")[:500], now(), int(cid), dev["id"]))
        if d.get("schedule"):
            c.execute("UPDATE devices SET schedule=? WHERE id=?", (str(d["schedule"])[:5], dev["id"]))
    return h.json({"ok": bool(cur.rowcount)})


# ================================================================ 로그인/설정
def setup_get(h: Handler):
    with h.server.db.tx() as c:
        if c.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
            return h.redirect("/login")
    if not h.is_local():
        return h.html(h.page("설정 필요", "<div class='login card'><h1>초기 설정</h1><p>관리자 계정은 서버가 설치된 "
                                       "PC에서만 만들 수 있습니다 (http://127.0.0.1).</p></div>"), 403)
    err = f'<div class="flash err">{e(h.query["err"])}</div>' if h.query.get("err") else ""
    h.query.pop("err", None)
    return h.html(h.page("초기 설정", f"""<div class="login card"><h1>관리자 계정 만들기</h1>
<p class="sub">처음 한 번만 표시됩니다. 비밀번호는 10자 이상으로 정하세요.</p>{err}
<form method="post" action="/setup"><label>아이디</label><input name="username" value="admin" required maxlength="40" autocomplete="username">
<label>비밀번호</label><input name="password" type="password" required minlength="10" autocomplete="new-password">
<label>비밀번호 확인</label><input name="password2" type="password" required minlength="10" autocomplete="new-password">
<button class="btn">계정 만들기</button></form></div>"""))


def setup_post(h: Handler):
    if not h.is_local() or not h.check_origin():
        return h.html("서버 PC에서만 설정할 수 있습니다", 403)
    f = h.form()
    user, pw = f.get("username", "").strip(), f.get("password", "")
    if not re.fullmatch(r"[\w.@-]{3,40}", user):
        return h.redirect("/setup?" + urlencode({"err": "아이디는 영문, 숫자, . _ - @ 3~40자로 입력하세요."}))
    if len(pw) < 10 or pw != f.get("password2"):
        return h.redirect("/setup?" + urlencode({"err": "비밀번호가 10자 미만이거나 확인과 다릅니다."}))
    with h.server.db.tx() as c:
        if c.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
            return h.redirect("/login")
        c.execute("INSERT INTO admins(username,pw,created) VALUES(?,?,?)", (user, hash_password(pw), now()))
        DB.audit(c, user, "관리자 계정 생성", "", h.ip)
    return h.redirect("/login?" + urlencode({"ok": "계정을 만들었습니다. 로그인하세요."}))


def login_get(h: Handler):
    with h.server.db.tx() as c:
        if not c.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
            return h.redirect("/setup")
    return h.html(h.page("로그인", """<div class="login card"><h1>SecurePC 관리</h1>
<form method="post" action="/login"><label>아이디</label><input name="username" required autocomplete="username" autofocus>
<label>비밀번호</label><input name="password" type="password" required autocomplete="current-password">
<button class="btn">로그인</button></form></div>"""))


def login_post(h: Handler):
    lock = h.server.login_fail.get(h.ip)
    if lock and lock[0] >= 5 and lock[1] > time.time():
        return h.redirect("/login?" + urlencode({"err": "로그인 실패가 많아 5분간 잠겼습니다."}))
    if not h.check_origin():
        return h.html("요청을 확인할 수 없습니다", 403)
    f = h.form()
    user = f.get("username", "").strip()
    with h.server.db.tx() as c:
        row = c.execute("SELECT * FROM admins WHERE username=?", (user,)).fetchone()
        ok = verify_password(f.get("password", ""), row["pw"] if row else hash_password("x" * 12))
        if not (row and ok):
            fails = (lock[0] if lock and lock[1] > time.time() else 0) + 1
            h.server.login_fail[h.ip] = (fails, time.time() + 300)
            DB.audit(c, user or "-", "로그인 실패", "", h.ip)
            return h.redirect("/login?" + urlencode({"err": "아이디 또는 비밀번호가 올바르지 않습니다."}))
        h.server.login_fail.pop(h.ip, None)
        tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
        c.execute("INSERT INTO sessions(token_hash,username,csrf,expires) VALUES(?,?,?,?)",
                  (sha256(tok), user, csrf, time.time() + SESSION_HOURS * 3600))
        DB.audit(c, user, "로그인", "", h.ip)
    return h.redirect("/", {"Set-Cookie": h.cookie(tok, SESSION_HOURS * 3600)})


def logout_post(h: Handler):
    ck = SimpleCookie(h.headers.get("Cookie") or "")
    if ck.get("spc_session"):
        with h.server.db.tx() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (sha256(ck["spc_session"].value),))
    return h.redirect("/login", {"Set-Cookie": h.cookie("", 0)})


# ===================================================================== 대시보드
def is_stale(last_seen, days) -> bool:
    if not last_seen:
        return True
    try:
        return datetime.strptime(last_seen, "%Y-%m-%d %H:%M:%S") < datetime.now() - timedelta(days=days)
    except ValueError:
        return False


def dashboard(h: Handler):
    with h.server.db.tx() as c:
        devs = [dict(r) for r in c.execute("SELECT * FROM devices WHERE status!='blocked'")]
        stale_days = int(DB.setting(c, "stale_days", "3"))
        trend_rows = c.execute(
            "SELECT substr(generated_at,1,10) d, AVG(score) s FROM reports "
            "WHERE generated_at >= ? GROUP BY d ORDER BY d",
            ((datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d"),)).fetchall()
        activity = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 10").fetchall()
        recent = c.execute(
            "SELECT r.generated_at, r.score, r.grade, d.hostname, d.id FROM reports r JOIN devices d ON d.id=r.device_id "
            "ORDER BY r.generated_at DESC LIMIT 8").fetchall()
    active = [d for d in devs if d["status"] == "approved"]
    scored = [d for d in active if d["score"] is not None]
    avg = round(sum(d["score"] for d in scored) / len(scored)) if scored else None
    vuln = sum(1 for d in scored if d["fail"])
    stale = [d for d in active if is_stale(d["last_seen"], stale_days)]
    pending = sum(1 for d in devs if d["status"] == "pending")
    with h.server.db.tx() as c:
        expire_exceptions(c)
        n_exc = pending_exception_count(c)

    kpis = (f'<div class="kpi"><b>{len(active)}</b><span>관리 중인 단말</span></div>'
            f'<div class="kpi"><b class="{grade_cls(grade_of(avg))}">{avg if avg is not None else "-"}</b><span>평균 보안 점수</span></div>'
            f'<div class="kpi {"alert" if vuln else ""}"><b>{vuln}</b><span>취약 항목이 있는 단말</span></div>'
            f'<div class="kpi {"warn" if stale else ""}"><b>{len(stale)}</b><span>{stale_days}일 이상 미접속</span></div>'
            f'<div class="kpi {"warn" if pending else ""}"><b>{pending}</b><span>승인 대기</span></div>'
            f'<a class="kpi {"warn" if n_exc else ""}" href="/exceptions" style="text-decoration:none;color:inherit">'
            f'<b>{n_exc}</b><span>예외 요청 대기</span></a>')

    grades = {g: 0 for g in "ABCDF"}
    for d in scored:
        if d["grade"] in grades:
            grades[d["grade"]] += 1
    gcol = {"A": "var(--pass)", "B": "#4fae6f", "C": "var(--warn)", "D": "#e07b39", "F": "var(--fail)"}
    total = len(scored) or 1
    grade_html = "".join(
        f'<div class="hbar"><span>등급 {g}</span><span class="t"><i style="width:{n / total * 100:.0f}%;'
        f'background:{gcol[g]}"></i></span><b>{n}</b></div>' for g, n in grades.items())

    fail_count: dict[str, int] = {}
    for d in scored:
        for cid in json.loads(d["fail_ids"] or "[]"):
            fail_count[cid] = fail_count.get(cid, 0) + 1
    top = sorted(fail_count.items(), key=lambda kv: (-kv[1], {"high": 0, "medium": 1, "low": 2}.get(SEVERITY.get(kv[0]), 3), kv[0]))[:8]
    top_html = "".join(
        f'<div class="hbar"><span><a href="/devices?{urlencode({"fail": cid})}">{e(cid)} {e(TITLES.get(cid, ""))}</a></span>'
        f'<span class="t"><i style="width:{n / total * 100:.0f}%;background:var(--fail)"></i></span><b>{n}대</b></div>'
        for cid, n in top) or '<p class="sub">취약 항목이 있는 단말이 없습니다.</p>'

    trend = svg_trend([(r["d"], round(r["s"], 1)) for r in trend_rows])
    stale_html = "".join(f'<tr><td><a href="/devices/{d["id"]}">{e(d["hostname"])}</a></td><td>{e(d["user"])}</td>'
                         f'<td>{e(d["last_seen"])}</td></tr>' for d in stale[:10])
    recent_html = "".join(f'<tr><td>{e(r["generated_at"])}</td><td><a href="/devices/{r["id"]}">{e(r["hostname"])}</a></td>'
                          f'<td class="score {grade_cls(r["grade"])}">{r["score"]} ({e(r["grade"])})</td></tr>' for r in recent)
    act_html = "".join(f'<tr><td>{e(a["time"])}</td><td>{e(a["actor"])}</td><td>{e(a["action"])}</td>'
                       f'<td>{e(a["detail"])}</td></tr>' for a in activity)
    body = f"""<header><div><h1>보안 현황 대시보드</h1><div class="sub">{now()} 기준 · 승인된 단말 {len(active)}대</div></div>
<div><a class="btn ghost" href="/export/devices.csv">단말 목록 CSV</a></div></header>
<div class="kpis">{kpis}</div>
<section class="card"><h2>평균 점수 추이 (최근 30일)</h2>{trend}</section>
<div class="cols">
 <section class="card"><h2>등급 분포</h2>{grade_html}</section>
 <section class="card"><h2>가장 많이 취약한 항목</h2>{top_html}</section>
</div>
<div class="cols">
 <section class="card"><h2>최근 진단 보고</h2><table class="list"><tbody>{recent_html or '<tr><td>아직 보고가 없습니다.</td></tr>'}</tbody></table></section>
 <section class="card"><h2>미접속 단말 ({stale_days}일 이상)</h2><table class="list"><tbody>{stale_html or '<tr><td>없음</td></tr>'}</tbody></table></section>
</div>
<section class="card"><h2>최근 활동</h2><table class="list"><thead><tr><th>시각</th><th>주체</th><th>활동</th><th>내용</th></tr></thead>
<tbody>{act_html}</tbody></table></section>"""
    return h.html(h.page("대시보드", body, "dash"))


def grade_of(score):
    if score is None:
        return None
    return next(g for t, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if score >= t)


# ===================================================================== 단말 목록
def device_query(c, q):
    sql, args = "SELECT * FROM devices WHERE 1=1", []
    if q.get("q"):
        sql += " AND (hostname LIKE ? OR user LIKE ? OR ip LIKE ?)"
        args += [f"%{q['q']}%"] * 3
    if q.get("grp"):
        sql += " AND grp=?"
        args.append(q["grp"])
    if q.get("status") in STATUS_KO:
        sql += " AND status=?"
        args.append(q["status"])
    if q.get("fail"):
        sql += " AND fail_ids LIKE ?"
        args.append(f'%"{q["fail"]}"%')
    order = {"score": "score IS NULL, score", "name": "hostname COLLATE NOCASE", "seen": "last_seen DESC"}
    sql += " ORDER BY " + order.get(q.get("sort"), "score IS NULL, score")
    return [dict(r) for r in c.execute(sql, args)]


def devices_page(h: Handler):
    with h.server.db.tx() as c:
        devs = device_query(c, h.query)
        groups = [r["grp"] for r in c.execute("SELECT DISTINCT grp FROM devices WHERE grp!='' ORDER BY grp")]
        stale_days = int(DB.setting(c, "stale_days", "3"))
    q = h.query
    gopts = "".join(f'<option value="{e(g)}" {"selected" if q.get("grp") == g else ""}>{e(g)}</option>' for g in groups)
    sopts = "".join(f'<option value="{k}" {"selected" if q.get("status") == k else ""}>{v}</option>' for k, v in STATUS_KO.items())
    ordr = "".join(f'<option value="{k}" {"selected" if q.get("sort") == k else ""}>{v}</option>'
                   for k, v in (("score", "점수 낮은 순"), ("name", "이름순"), ("seen", "최근 접속순")))
    fail_note = (f'<p>필터: <b>{e(q["fail"])} {e(TITLES.get(q["fail"], ""))}</b> 취약 단말 · '
                 f'<a href="/devices">필터 해제</a></p>') if q.get("fail") else ""
    rows = ""
    for d in devs:
        stale = is_stale(d["last_seen"], stale_days) and d["status"] == "approved"
        rows += (f'<tr><td><span class="dot st-{e(d["status"])}" title="{STATUS_KO.get(d["status"], "")}"></span>'
                 f'<a href="/devices/{d["id"]}"><b>{e(d["hostname"])}</b></a></td><td>{e(d["user"])}</td>'
                 f'<td>{e(d["grp"]) or "-"}</td><td>{e(d["os"])}</td><td>{e(d["ip"])}</td>'
                 f'<td class="score {grade_cls(d["grade"])}">{d["score"] if d["score"] is not None else "-"}'
                 f'{f" ({e(d["grade"])})" if d["grade"] else ""}</td><td>{d["fail"] or 0}</td><td>{d["warn"] or 0}</td>'
                 f'<td>{d.get("accepted") or 0}</td>'
                 f'<td>{e(d["last_seen"])}{" <span class=stale>미접속</span>" if stale else ""}</td>'
                 f'<td>{e(d["agent_version"])}</td></tr>')
    body = f"""<header><div><h1>단말</h1><div class="sub">{len(devs)}대</div></div>
<form method="post" action="/devices/scan-all" data-confirm="승인된 모든 단말에 '지금 진단'을 요청할까요?">{h.csrf()}
<button class="btn">전체 진단 요청</button></form></header>
<section class="card"><div class="filters"><form method="get" action="/devices">
<input name="q" placeholder="PC 이름, 사용자, IP" value="{e(q.get("q", ""))}">
<select name="grp"><option value="">모든 그룹</option>{gopts}</select>
<select name="status"><option value="">모든 상태</option>{sopts}</select>
<select name="sort">{ordr}</select>{f'<input type="hidden" name="fail" value="{e(q["fail"])}">' if q.get("fail") else ""}
<button class="btn ghost">검색</button></form></div>{fail_note}
<div class="scroll"><table class="list"><thead><tr><th>PC</th><th>사용자</th><th>그룹</th><th>OS</th><th>IP</th><th>점수</th>
<th>취약</th><th>주의</th><th>수용</th><th>마지막 접속</th><th>버전</th></tr></thead><tbody>{rows or '<tr><td colspan=11>등록된 단말이 없습니다. 설정 화면의 등록 토큰으로 에이전트를 연결하세요.</td></tr>'}</tbody></table></div></section>"""
    return h.html(h.page("단말", body, "dev"))


def export_csv(h: Handler):
    buf = io.StringIO()
    w = csv.writer(buf)
    with h.server.db.tx() as c:
        devs = device_query(c, h.query)
        accepted = {r["device_id"]: r["ids"] for r in c.execute(
            "SELECT device_id, group_concat(check_id, ' ') ids FROM exceptions WHERE status='approved' GROUP BY device_id")}
    w.writerow(["PC", "사용자", "그룹", "상태", "OS", "IP", "점수", "등급", "취약", "주의", "취약 항목", "위험 수용 항목",
                "마지막 진단", "마지막 접속", "에이전트 버전"])
    for d in devs:
        w.writerow([csv_safe(v) for v in (
            d["hostname"], d["user"], d["grp"], STATUS_KO.get(d["status"]), d["os"], d["ip"], d["score"],
            d["grade"], d["fail"], d["warn"], " ".join(json.loads(d["fail_ids"] or "[]")), accepted.get(d["id"], ""),
            d["last_report"], d["last_seen"], d["agent_version"])])
    body = ("\ufeff" + buf.getvalue()).encode("utf-8")   # BOM: 엑셀에서 한글이 깨지지 않도록
    fname = f"securepc_devices_{datetime.now():%Y%m%d}.csv"
    h.send_body(200, "text/csv; charset=utf-8", body, {"Content-Disposition": f'attachment; filename="{fname}"'})


def scan_all(h: Handler):
    with h.server.db.tx() as c:
        ids = [r["id"] for r in c.execute("SELECT id FROM devices WHERE status='approved'")]
        for i in ids:
            queue_command(c, i, "scan_now", {}, h.sess["username"])
        DB.audit(c, h.sess["username"], "전체 진단 요청", f"{len(ids)}대", h.ip)
    return h.redirect("/devices?" + urlencode({"ok": f"{len(ids)}대에 진단을 요청했습니다. 에이전트가 1분 안에 가져갑니다."}))


def queue_command(c, device_id, ctype, args, user):
    existing = c.execute("SELECT id FROM commands WHERE device_id=? AND type=? AND status='queued'",
                         (device_id, ctype)).fetchone()
    if existing and ctype == "scan_now":
        return existing["id"]
    cur = c.execute("INSERT INTO commands(device_id,type,args,status,created,updated,created_by) VALUES(?,?,?,?,?,?,?)",
                    (device_id, ctype, json.dumps(args), "queued", now(), now(), user))
    return cur.lastrowid


# ===================================================================== 단말 상세
def device_page(h: Handler, did):
    with h.server.db.tx() as c:
        d = c.execute("SELECT * FROM devices WHERE id=?", (int(did),)).fetchone()
        if not d:
            return h.html(h.page("없음", "<h1>단말을 찾을 수 없습니다</h1>"), 404)
        d = dict(d)
        reps = c.execute("SELECT id,generated_at,score,grade,counts,payload IS NOT NULL has FROM reports "
                         "WHERE device_id=? ORDER BY generated_at DESC LIMIT 120", (d["id"],)).fetchall()
        latest = c.execute("SELECT payload FROM reports WHERE device_id=? AND payload IS NOT NULL "
                           "ORDER BY generated_at DESC LIMIT 1", (d["id"],)).fetchone()
        cmds = c.execute("SELECT * FROM commands WHERE device_id=? ORDER BY id DESC LIMIT 15", (d["id"],)).fetchall()
        expire_exceptions(c)
        excs = c.execute("SELECT * FROM exceptions WHERE device_id=? ORDER BY (status IN ('pending','approved')) DESC, "
                         "id DESC LIMIT 30", (d["id"],)).fetchall()
        exc_list = exception_rows(c, d["id"])
        groups = [r["grp"] for r in c.execute("SELECT DISTINCT grp FROM devices WHERE grp!='' ORDER BY grp")]
        stale_days = int(DB.setting(c, "stale_days", "3"))
    payload = load_payload(latest)
    info = [("상태", f'<span class="dot st-{e(d["status"])}"></span>{STATUS_KO.get(d["status"], "")}'),
            ("사용자", e(d["user"])), ("운영체제", e(d["os"])), ("IP", e(d["ip"])), ("그룹", e(d["grp"]) or "-"),
            ("에이전트", e(d["agent_version"])), ("자동 진단 시각", e(d["schedule"]) or "-"),
            ("최초 등록", e(d["first_seen"])), ("마지막 접속", e(d["last_seen"]) +
             (' <span class="stale">미접속</span>' if is_stale(d["last_seen"], stale_days) else "")),
            ("마지막 진단", e(d["last_report"]) or "-")]
    info_html = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in info)
    gl = "".join(f'<option value="{e(g)}">' for g in groups)
    cs = h.csrf()
    actions = f"""<form class="inline" method="post" action="/devices/{d['id']}/command">{cs}<input type="hidden" name="type" value="scan_now">
<button class="btn">지금 진단</button></form>
<form class="inline" method="post" action="/devices/{d['id']}/command">{cs}<input type="hidden" name="type" value="set_schedule">
<input name="time" type="time" value="{e(d['schedule'] or '09:00')}" required><button class="btn ghost">진단 시각 변경</button></form>
<form class="inline" method="post" action="/devices/{d['id']}/group">{cs}<input name="grp" list="groups" placeholder="그룹 (예: 개발팀)" value="{e(d['grp'])}" maxlength="40">
<datalist id="groups">{gl}</datalist><button class="btn ghost">그룹 지정</button></form>"""
    if d["status"] == "pending":
        actions += f'<form class="inline" method="post" action="/devices/{d["id"]}/status">{cs}<input type="hidden" name="status" value="approved"><button class="btn">승인</button></form>'
    if d["status"] != "blocked":
        actions += (f'<form class="inline" method="post" action="/devices/{d["id"]}/status" data-confirm="이 단말을 차단할까요? 차단하면 보고와 명령을 받지 않습니다.">'
                    f'{cs}<input type="hidden" name="status" value="blocked"><button class="btn ghost">차단</button></form>')
    else:
        actions += f'<form class="inline" method="post" action="/devices/{d["id"]}/status">{cs}<input type="hidden" name="status" value="approved"><button class="btn ghost">차단 해제</button></form>'
    actions += (f'<form class="inline" method="post" action="/devices/{d["id"]}/delete" data-confirm="단말과 모든 진단 기록을 삭제할까요? 되돌릴 수 없습니다.">'
                f'{cs}<button class="btn danger">삭제</button></form>')

    trend = svg_trend([(r["generated_at"][:10], r["score"]) for r in reversed(reps[:90])], height=300, width=520)
    issues = ""
    open_items = []      # 위험 수용을 새로 만들 수 있는 항목 (취약/주의, 진행 중인 예외 없음)
    busy = {x["check_id"] for x in excs if x["status"] in ("pending", "approved")}
    if payload:
        results = apply_exceptions(payload_results(payload), exc_list)
        for r in sorted(results, key=lambda x: ({FAIL: 0, WARN: 1, ERROR: 2, ACCEPTED: 3, PASS: 4, NA: 5}[effective_status(x)], x.id)):
            st = effective_status(r)
            if st in (FAIL, WARN, ERROR):
                issues += (f'<tr><td><span class="badge b-{st}">{STATUS_LABEL[st]}</span></td><td>{e(r.id)}</td>'
                           f'<td><b>{e(r.title)}</b><div class="sub">{e((r.detail or "").splitlines()[0] if r.detail else "")}</div></td>'
                           f'<td>{SEVERITY_LABEL[r.severity]}</td></tr>')
            if r.status in (FAIL, WARN) and r.id not in busy:
                open_items.append(r)
    issues = issues or '<tr><td>조치가 필요한 항목이 없습니다.</td></tr>'
    exc_rows = "".join(exception_row_html(h, x, show_device=False, back=f"/devices/{d['id']}") for x in excs)
    opts = "".join(f'<option value="{e(r.id)}">{e(r.id)} {e(r.title)} ({STATUS_LABEL[r.status]})</option>' for r in open_items)
    exc_form = (f'<form class="exc-form" method="post" action="/devices/{d["id"]}/exceptions">{h.csrf()}'
                f'<select name="check_id" required>{opts}</select>'
                f'<input name="reason" required minlength="{EXC_REASON_MIN}" maxlength="{EXC_REASON_MAX}" placeholder="수용 사유 ({EXC_REASON_MIN}자 이상)" style="flex:1;min-width:240px">'
                f'{period_select()}'
                f'<button class="btn ghost">위험 수용 등록</button></form>') if opts else ""
    rep_rows = ""
    for r in reps[:15]:
        cnt = json.loads(r["counts"] or "{}")
        link = f'<a href="/devices/{d["id"]}/reports/{r["id"]}">상세 보기</a>' if r["has"] else '<span class="sub">요약만 보관</span>'
        rep_rows += (f'<tr><td>{e(r["generated_at"])}</td><td class="score {grade_cls(r["grade"])}">{r["score"]} ({e(r["grade"])})</td>'
                     f'<td>{cnt.get(FAIL, 0)}</td><td>{cnt.get(WARN, 0)}</td><td>{cnt.get(PASS, 0)}</td><td>{link}</td></tr>')
    cmd_rows = "".join(
        f'<tr><td>{e(cm["created"])}</td><td>{COMMANDS.get(cm["type"], e(cm["type"]))} {e(json.loads(cm["args"] or "{}").get("time", ""))}</td>'
        f'<td class="cmd-{e(cm["status"])}">{ {"queued": "대기", "sent": "전달됨", "done": "완료", "failed": "실패"}.get(cm["status"], e(cm["status"]))}</td>'
        f'<td>{e(cm["result"])}</td><td>{e(cm["created_by"])}</td></tr>' for cm in cmds)
    body = f"""<header><div><h1>{e(d['hostname'])}</h1><div class="sub"><a href="/devices">단말 목록</a> · 단말 ID {d['id']}</div></div>
<div style="text-align:right"><div class="score {grade_cls(d['grade'])}" style="font-size:44px;line-height:1">{d['score'] if d['score'] is not None else '-'}</div>
<div class="sub">등급 {e(d['grade']) or '-'} · 취약 {d['fail'] or 0} · 주의 {d['warn'] or 0}</div></div></header>
<section class="card"><h2>관리</h2>{actions}<p class="note">명령은 에이전트가 1분마다 확인해 실행합니다. 결과는 아래 '원격 명령'에 표시됩니다.</p></section>
<div class="cols"><section class="card"><h2>단말 정보</h2><dl class="info" style="grid-template-columns:1fr">{info_html}</dl></section>
<section class="card"><h2>점수 추이</h2>{trend}</section></div>
<section class="card"><h2>조치가 필요한 항목 <span class="sub">(최근 진단 기준)</span></h2><table class="list"><tbody>{issues}</tbody></table></section>
<section class="card"><h2>위험 수용 / 예외 요청</h2>
<table class="list"><thead><tr><th>상태</th><th>항목</th><th>사유</th><th>요청</th><th>결정</th><th></th></tr></thead>
<tbody>{exc_rows or '<tr><td colspan=6>없음</td></tr>'}</tbody></table>
{exc_form}<p class="note">위험 수용된 항목은 점수 계산에서 빠지고, 만료되면 다시 반영됩니다. 조치되어 양호가 되면 자동으로 '해소'됩니다.</p></section>
<div class="cols"><section class="card"><h2>진단 이력</h2><table class="list"><thead><tr><th>일시</th><th>점수</th><th>취약</th><th>주의</th><th>양호</th><th></th></tr></thead>
<tbody>{rep_rows or '<tr><td colspan=6>아직 보고가 없습니다.</td></tr>'}</tbody></table>{f'<p class="note">최근 15건 표시 · 전체 {len(reps)}건 (점수 추이 그래프에 반영)</p>' if len(reps) > 15 else ''}</section>
<section class="card"><h2>원격 명령</h2><table class="list"><thead><tr><th>요청</th><th>명령</th><th>상태</th><th>결과</th><th>요청자</th></tr></thead>
<tbody>{cmd_rows or '<tr><td colspan=5>없음</td></tr>'}</tbody></table></section></div>"""
    return h.html(h.page(d["hostname"], body, "dev"))


def device_report(h: Handler, did, rid):
    with h.server.db.tx() as c:
        row = c.execute("SELECT payload FROM reports WHERE id=? AND device_id=?", (int(rid), int(did))).fetchone()
        exc_list = exception_rows(c, int(did))
    payload = load_payload(row)
    if not payload:
        return h.html(h.page("없음", "<h1>보고서 본문이 없습니다</h1>"), 404)
    results = apply_exceptions(payload_results(payload), exc_list)   # 현재 승인된 위험 수용 기준으로 표시
    html_doc = render_report(results, summarize(results), payload.get("system") or {}, payload.get("software") or [],
                             payload.get("meta") or {}, payload.get("services") or {})
    back = f'<div style="background:#0f172a;padding:10px 20px"><a href="/devices/{int(did)}" style="color:#fff">← 단말로 돌아가기</a></div>'
    html_doc = html_doc.replace("<body>", "<body>" + back, 1)
    # 보고서의 필터 버튼 스크립트(인라인)만 허용
    return h.html(html_doc, csp="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
                                "frame-ancestors 'none'; form-action 'none'; base-uri 'none'")


def device_command(h: Handler, did):
    ctype = h.f.get("type")
    args = {}
    if ctype == "set_schedule":
        t = h.f.get("time", "")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t):
            return h.redirect(f"/devices/{int(did)}?" + urlencode({"err": "시각은 HH:MM 형식이어야 합니다."}))
        args = {"time": t}
    elif ctype != "scan_now":
        return h.redirect(f"/devices/{int(did)}?" + urlencode({"err": "지원하지 않는 명령입니다."}))
    with h.server.db.tx() as c:
        dev = c.execute("SELECT hostname FROM devices WHERE id=?", (int(did),)).fetchone()
        if not dev:
            return h.redirect("/devices")
        queue_command(c, int(did), ctype, args, h.sess["username"])
        DB.audit(c, h.sess["username"], f"명령 요청: {COMMANDS[ctype]}", f"{dev['hostname']} {args.get('time', '')}", h.ip)
    return h.redirect(f"/devices/{int(did)}?" + urlencode({"ok": f"'{COMMANDS[ctype]}' 명령을 대기열에 넣었습니다."}))


def device_group(h: Handler, did):
    grp = h.f.get("grp", "").strip()[:40]
    with h.server.db.tx() as c:
        c.execute("UPDATE devices SET grp=? WHERE id=?", (grp, int(did)))
        DB.audit(c, h.sess["username"], "그룹 지정", f"단말 {did} → {grp or '(없음)'}", h.ip)
    return h.redirect(f"/devices/{int(did)}?" + urlencode({"ok": "그룹을 저장했습니다."}))


def device_status(h: Handler, did):
    st = h.f.get("status")
    if st not in ("approved", "blocked"):
        return h.redirect(f"/devices/{int(did)}")
    with h.server.db.tx() as c:
        c.execute("UPDATE devices SET status=? WHERE id=?", (st, int(did)))
        DB.audit(c, h.sess["username"], "단말 " + STATUS_KO[st] if st == "blocked" else "단말 승인", f"단말 {did}", h.ip)
    return h.redirect(f"/devices/{int(did)}?" + urlencode({"ok": f"상태를 '{STATUS_KO[st]}'(으)로 바꿨습니다."}))


def exception_row_html(h: Handler, x, show_device=True, back="/exceptions") -> str:
    st = x["status"]
    dev = f'<td><a href="/devices/{x["device_id"]}">{e(x["hostname"])}</a></td>' if show_device else ""
    sev = SEVERITY.get(x["check_id"])
    req_days = x["req_days"] if "req_days" in x.keys() else None
    req = (f'{e(x["requester"] or "-")}<div class="sub">{e(x["created"])} · '
           f'{"관리자 등록" if x["source"] == "admin" else "단말 요청"}'
           f'{" · 요청 기간 " + days_label(req_days) if req_days is not None else ""}</div>')
    dec = "-"
    if x["decided_by"]:
        exp = (" · " + until_label(x["expires"])) if st == "approved" or x["expires"] else ""
        dec = (f'{e(x["decided_by"])}<div class="sub">{e(x["decided"])}'
               f'{e(exp)}</div>'
               + (f'<div class="reason">{e(x["decision_note"])}</div>' if x["decision_note"] else ""))
    cs = h.csrf()
    act = ""
    if st == "pending":
        act = (f'<form class="exc-form" method="post" action="/exceptions/{x["id"]}/decide">{cs}'
               f'<input type="hidden" name="back" value="{e(back)}">'
               f'<input name="note" maxlength="500" placeholder="메모 (반려 시 필수)">'
               f'{period_select(selected=req_days if req_days is not None else EXC_DEFAULT_DAYS)}'
               f'<button class="btn" name="action" value="approve">승인</button>'
               f'<button class="btn ghost" name="action" value="reject">반려</button></form>')
    elif st == "approved":
        act = (f'<form class="exc-form" method="post" action="/exceptions/{x["id"]}/decide" '
               f'data-confirm="위험 수용을 취소할까요? 점수에 다시 반영됩니다.">{cs}'
               f'<input type="hidden" name="back" value="{e(back)}"><button class="btn ghost" name="action" value="revoke">취소</button></form>')
    title = f'<b>{e(x["check_id"])}</b> {e(TITLES.get(x["check_id"], ""))}'
    title += f'<div class="sub">위험도 {SEVERITY_LABEL.get(sev, "-")} · 요청 당시 {STATUS_LABEL.get(x["req_status"], "-")}</div>'
    return (f'<tr><td><span class="exc-st exc-{e(st)}">{EXC_KO.get(st, e(st))}</span></td>{dev}<td>{title}</td>'
            f'<td><div class="reason">{e(x["reason"])}</div></td><td>{req}</td><td>{dec}</td><td>{act}</td></tr>')


def admin_pending_summary(h: Handler):
    """승인 대기 건수와 새로 들어온 단말 요청 (관리자 화면이 20초마다 확인)."""
    since = h.query.get("since", "")
    since = int(since) if since.isdigit() else None
    with h.server.db.tx() as c:
        count = pending_exception_count(c)
        latest = c.execute("SELECT MAX(id) FROM exceptions WHERE source='agent'").fetchone()[0]
        items = []
        if since is not None:
            items = [{"id": r["id"], "pc": r["hostname"], "check_id": r["check_id"],
                      "title": TITLES.get(r["check_id"], "")}
                     for r in c.execute("SELECT e.id, d.hostname, e.check_id FROM exceptions e "
                                        "JOIN devices d ON d.id=e.device_id WHERE e.status='pending' "
                                        "AND e.source='agent' AND e.id>? ORDER BY e.id DESC LIMIT 5", (since,))]
    return h.json({"count": count, "latest_id": latest, "items": items})


def exceptions_page(h: Handler):
    tab = h.query.get("tab", "pending")
    soon = (date.today() + timedelta(days=14)).isoformat()
    where = {"pending": ("e.status='pending'", ()), "approved": ("e.status='approved'", ()),
             "expiring": ("e.status='approved' AND e.expires<=?", (soon,)), "all": ("1=1", ())}
    cond, args = where.get(tab, where["pending"])
    with h.server.db.tx() as c:
        expire_exceptions(c)
        rows = c.execute(f"SELECT e.*, d.hostname FROM exceptions e JOIN devices d ON d.id=e.device_id WHERE {cond} "
                         "ORDER BY e.id DESC LIMIT 300", args).fetchall()
        counts = {k: c.execute(f"SELECT COUNT(*) FROM exceptions e WHERE {w}", a).fetchone()[0]
                  for k, (w, a) in where.items()}
    tabs = "".join(f'<a href="/exceptions?tab={k}" class="{"on" if k == tab else ""}">{label} {counts[k]}</a>'
                   for k, label in (("pending", "승인 대기"), ("approved", "승인됨"), ("expiring", "14일 내 만료"),
                                    ("all", "전체")))
    body_rows = "".join(exception_row_html(h, x, back=f"/exceptions?tab={tab}") for x in rows)
    body = f"""<header><div><h1>위험 수용</h1><div class="sub">단말에서 요청한 예외와 관리자가 등록한 위험 수용</div></div></header>
<section class="card"><div class="tabs">{tabs}</div>
<div class="scroll"><table class="list"><thead><tr><th>상태</th><th>PC</th><th>항목</th><th>사유</th><th>요청</th><th>결정</th><th></th></tr></thead>
<tbody>{body_rows or '<tr><td colspan=7>없음</td></tr>'}</tbody></table></div>
<p class="note">새 요청이 들어오면 관리자 페이지 오른쪽 위에 알림이 뜹니다. 창을 내려 두었을 때도 알림을 받으려면
<button type="button" class="btn ghost" data-notify>브라우저 알림 켜기</button></p>
<p class="note">승인하면 해당 단말의 그 항목은 만료일까지 점수 계산에서 빠집니다 (요청한 기간이 기본값으로 선택되며, 승인할 때 바꿀 수 있습니다. "영구"는 취소할 때까지 유지됩니다).
주의 상태로 승인한 항목이 나중에 취약으로 나빠지면 위험 수용이 적용되지 않습니다.</p></section>"""
    return h.html(h.page("위험 수용", body, "exc"))


def _safe_back(v: str, default="/exceptions") -> str:
    return v if re.fullmatch(r"/(exceptions(\?tab=\w+)?|devices/\d+)", v or "") else default


def exception_decide(h: Handler, xid):
    action = h.f.get("action")
    note = clean_text(h.f.get("note"), 500)
    back = _safe_back(h.f.get("back", ""))
    sep = "&" if "?" in back else "?"
    days = parse_days(h.f.get("days"))
    user = h.sess["username"]
    with h.server.db.tx() as c:
        x = c.execute("SELECT e.*, d.hostname FROM exceptions e JOIN devices d ON d.id=e.device_id WHERE e.id=?",
                      (int(xid),)).fetchone()
        if not x:
            return h.redirect(back + sep + urlencode({"err": "요청을 찾을 수 없습니다."}))
        what = f"{x['hostname']} {x['check_id']}"
        if action == "approve" and x["status"] == "pending":
            until = until_for(days)
            c.execute("UPDATE exceptions SET status='approved', decided=?, decided_by=?, decision_note=?, expires=?, "
                      "updated=? WHERE id=?", (now(), user, note, until, now(), x["id"]))
            msg = f"승인했습니다 ({until_label(until)})."
            changed = "" if x["req_days"] is None or x["req_days"] == days else f" (요청 {days_label(x['req_days'])} → {days_label(days)})"
            DB.audit(c, user, "위험 수용 승인", f"{what} {until_label(until)}{changed}", h.ip)
        elif action == "reject" and x["status"] == "pending":
            if not note:
                return h.redirect(back + sep + urlencode({"err": "반려 사유를 메모에 입력하세요."}))
            c.execute("UPDATE exceptions SET status='rejected', decided=?, decided_by=?, decision_note=?, updated=? "
                      "WHERE id=?", (now(), user, note, now(), x["id"]))
            msg = "반려했습니다."
            DB.audit(c, user, "예외 요청 반려", what, h.ip)
        elif action == "revoke" and x["status"] == "approved":
            c.execute("UPDATE exceptions SET status='revoked', decided=?, decided_by=?, updated=? WHERE id=?",
                      (now(), user, now(), x["id"]))
            msg = "위험 수용을 취소했습니다."
            DB.audit(c, user, "위험 수용 취소", what, h.ip)
        else:
            return h.redirect(back + sep + urlencode({"err": "이미 처리된 요청입니다."}))
        refresh_device_score(c, x["device_id"])
    return h.redirect(back + sep + urlencode({"ok": msg}))


def device_exception_create(h: Handler, did):
    """관리자가 단말 요청 없이 직접 위험 수용을 등록합니다 (구버전 단말에도 서버 점수에 바로 반영)."""
    check_id = h.f.get("check_id", "")
    reason = clean_text(h.f.get("reason"), EXC_REASON_MAX)
    back = f"/devices/{int(did)}"
    days = parse_days(h.f.get("days"))
    if len(reason) < EXC_REASON_MIN:
        return h.redirect(back + "?" + urlencode({"err": f"사유를 {EXC_REASON_MIN}자 이상 입력하세요."}))
    user = h.sess["username"]
    with h.server.db.tx() as c:
        dev = c.execute("SELECT hostname FROM devices WHERE id=?", (int(did),)).fetchone()
        cur = {r.id: r for r in (latest_results(c, int(did)) or [])}
        if not dev or check_id not in cur or cur[check_id].status not in (FAIL, WARN):
            return h.redirect(back + "?" + urlencode({"err": "최근 진단에서 취약하거나 주의인 항목만 등록할 수 있습니다."}))
        if c.execute("SELECT 1 FROM exceptions WHERE device_id=? AND check_id=? AND status IN ('pending','approved')",
                     (int(did), check_id)).fetchone():
            return h.redirect(back + "?" + urlencode({"err": "이미 진행 중인 요청이나 위험 수용이 있습니다."}))
        until = until_for(days)
        r = cur[check_id]
        c.execute("INSERT INTO exceptions(device_id,check_id,req_status,req_detail,reason,requester,request_uuid,source,"
                  "status,created,decided,decided_by,expires,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (int(did), check_id, r.status, (r.detail or "").splitlines()[0][:300] if r.detail else "", reason,
                   user, secrets.token_hex(16), "admin", "approved", now(), now(), user, until, now()))
        DB.audit(c, user, "위험 수용 등록", f"{dev['hostname']} {check_id} {until_label(until)}", h.ip)
        refresh_device_score(c, int(did))
    return h.redirect(back + "?" + urlencode({"ok": f"{check_id} 위험 수용을 등록했습니다 ({until_label(until)})."}))


def device_delete(h: Handler, did):
    with h.server.db.tx() as c:
        dev = c.execute("SELECT hostname FROM devices WHERE id=?", (int(did),)).fetchone()
        c.execute("DELETE FROM devices WHERE id=?", (int(did),))
        DB.audit(c, h.sess["username"], "단말 삭제", dev["hostname"] if dev else did, h.ip)
    return h.redirect("/devices?" + urlencode({"ok": "단말을 삭제했습니다."}))


# ======================================================================= 설정
def settings_page(h: Handler):
    with h.server.db.tx() as c:
        token = DB.setting(c, "enroll_token")
        auto = DB.setting(c, "auto_approve") == "1"
        stale = DB.setting(c, "stale_days", "3")
        audit = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 50").fetchall()
    cs = h.csrf()
    host = h.headers.get("Host") or f"127.0.0.1:{DEFAULT_PORT}"
    scheme = "https" if h.server.tls else "http"
    rows = "".join(f'<tr><td>{e(a["time"])}</td><td>{e(a["actor"])}</td><td>{e(a["action"])}</td><td>{e(a["detail"])}</td>'
                   f'<td>{e(a["ip"])}</td></tr>' for a in audit)
    body = f"""<header><div><h1>설정</h1></div></header>
<section class="card"><h2>에이전트 등록</h2>
<p>다른 PC의 에이전트를 이 서버에 연결하려면 그 PC의 관리자 명령 프롬프트에서 다음을 실행하세요.</p>
<pre class="fix">"C:\\Program Files\\SecurePC\\SecurePC.cmd" register --server {e(scheme)}://{e(host)} --token {e(token)}</pre>
<p>등록 토큰: <code class="tok">{e(token)}</code></p>
<form class="inline" method="post" action="/settings/token" data-confirm="새 토큰을 만들면 기존 토큰으로는 새 단말을 등록할 수 없습니다. 이미 등록된 단말은 영향 없습니다.">{cs}
<button class="btn ghost">토큰 새로 만들기</button></form>
<p class="note">현재 서버는 {"HTTPS" if h.server.tls else "HTTP"}로 실행 중입니다.{"" if h.server.tls else " 다른 PC를 연결하려면 인증서를 지정해 HTTPS로 실행하세요 (README 참고)."}</p></section>
<section class="card"><h2>운영 정책</h2><form method="post" action="/settings/policy">{cs}
<p><label><input type="checkbox" name="auto_approve" value="1" {"checked" if auto else ""}> 올바른 토큰으로 등록한 단말을 자동 승인</label></p>
<p><label>미접속 경고 기준 <input name="stale_days" type="number" min="1" max="90" value="{e(stale)}" style="width:80px"> 일</label></p>
<button class="btn">저장</button></form></section>
{updates_section(h)}
<section class="card"><h2>비밀번호 변경</h2><form method="post" action="/settings/password">{cs}
<input name="current" type="password" placeholder="현재 비밀번호" required autocomplete="current-password">
<input name="new" type="password" placeholder="새 비밀번호 (10자 이상)" minlength="10" required autocomplete="new-password">
<input name="new2" type="password" placeholder="새 비밀번호 확인" minlength="10" required autocomplete="new-password">
<button class="btn">변경</button></form></section>
<section class="card"><h2>감사 로그 (최근 50건)</h2><div class="scroll"><table class="list"><thead><tr><th>시각</th><th>주체</th><th>활동</th><th>내용</th><th>IP</th></tr></thead>
<tbody>{rows}</tbody></table></div></section>
<p class="note">SecurePC 관리 서버 {VERSION} · DB: {e(h.server.db.path)}</p>"""
    return h.html(h.page("설정", body, "set"))


def settings_token(h: Handler):
    with h.server.db.tx() as c:
        DB.set_setting(c, "enroll_token", secrets.token_urlsafe(24))
        DB.audit(c, h.sess["username"], "등록 토큰 재발급", "", h.ip)
    write_token_file(h.server.db)
    return h.redirect("/settings?" + urlencode({"ok": "새 등록 토큰을 만들었습니다."}))


def settings_policy(h: Handler):
    try:
        stale = max(1, min(90, int(h.f.get("stale_days", "3"))))
    except ValueError:
        stale = 3
    with h.server.db.tx() as c:
        DB.set_setting(c, "auto_approve", "1" if h.f.get("auto_approve") == "1" else "0")
        DB.set_setting(c, "stale_days", stale)
        DB.audit(c, h.sess["username"], "운영 정책 변경", f"자동 승인={h.f.get('auto_approve') == '1'}, 미접속={stale}일", h.ip)
    return h.redirect("/settings?" + urlencode({"ok": "저장했습니다."}))


def settings_password(h: Handler):
    f, user = h.f, h.sess["username"]
    with h.server.db.tx() as c:
        row = c.execute("SELECT pw FROM admins WHERE username=?", (user,)).fetchone()
        if not row or not verify_password(f.get("current", ""), row["pw"]):
            return h.redirect("/settings?" + urlencode({"err": "현재 비밀번호가 올바르지 않습니다."}))
        if len(f.get("new", "")) < 10 or f.get("new") != f.get("new2"):
            return h.redirect("/settings?" + urlencode({"err": "새 비밀번호가 10자 미만이거나 확인과 다릅니다."}))
        c.execute("UPDATE admins SET pw=? WHERE username=?", (hash_password(f["new"]), user))
        c.execute("DELETE FROM sessions WHERE username=? AND token_hash!=?",
                  (user, sha256(SimpleCookie(h.headers.get("Cookie"))["spc_session"].value)))
        DB.audit(c, user, "비밀번호 변경", "", h.ip)
    return h.redirect("/settings?" + urlencode({"ok": "비밀번호를 변경했습니다."}))


# ======================================================================= 정적 파일
def static_css(h: Handler):
    h.send_body(200, "text/css; charset=utf-8", (REPORT_CSS + ADMIN_CSS).encode(), {"Cache-Control": "max-age=3600"})


def static_js(h: Handler):
    h.send_body(200, "application/javascript; charset=utf-8", APP_JS.encode())


def static_logo(h: Handler):
    for p in (INSTALL_DIR / "icons" / "app_256.png", APP_DIR.parent / "icons" / "app_256.png",
              APP_DIR / "installer" / "icons" / "app_256.png"):
        if p.exists():
            return h.send_body(200, "image/png", p.read_bytes())
    h.send_body(404, "text/plain", b"")


ROUTES = [
    ("POST", r"/api/v1/enroll", api_enroll, "public"),
    ("POST", r"/api/v1/report", api_report, "agent"),
    ("GET", r"/api/v1/commands", api_commands, "agent"),
    ("POST", r"/api/v1/commands/(\d+)", api_command_result, "agent"),
    ("POST", r"/api/v1/exceptions", api_exception_create, "agent"),
    ("GET", r"/api/v1/update/(\d+\.\d+\.\d+)", api_update_download, "agent"),
    ("POST", r"/api/v1/update-result", api_update_result, "agent"),
    ("GET", r"/static/app\.css", static_css, "public"),
    ("GET", r"/static/app\.js", static_js, "public"),
    ("GET", r"/static/logo\.png", static_logo, "public"),
    ("GET", r"/setup", setup_get, "public"),
    ("POST", r"/setup", setup_post, "public"),
    ("GET", r"/login", login_get, "public"),
    ("POST", r"/login", login_post, "public"),
    ("POST", r"/logout", logout_post, "admin"),
    ("GET", r"/", dashboard, "admin"),
    ("GET", r"/devices", devices_page, "admin"),
    ("POST", r"/devices/scan-all", scan_all, "admin"),
    ("GET", r"/export/devices\.csv", export_csv, "admin"),
    ("GET", r"/devices/(\d+)", device_page, "admin"),
    ("GET", r"/devices/(\d+)/reports/(\d+)", device_report, "admin"),
    ("POST", r"/devices/(\d+)/command", device_command, "admin"),
    ("POST", r"/devices/(\d+)/group", device_group, "admin"),
    ("POST", r"/devices/(\d+)/status", device_status, "admin"),
    ("POST", r"/devices/(\d+)/delete", device_delete, "admin"),
    ("GET", r"/exceptions", exceptions_page, "admin"),
    ("GET", r"/api/admin/pending-summary", admin_pending_summary, "admin_api"),
    ("POST", r"/exceptions/(\d+)/decide", exception_decide, "admin"),
    ("POST", r"/devices/(\d+)/exceptions", device_exception_create, "admin"),
    ("GET", r"/settings", settings_page, "admin"),
    ("POST", r"/settings/token", settings_token, "admin"),
    ("POST", r"/settings/policy", settings_policy, "admin"),
    ("POST", r"/settings/password", settings_password, "admin"),
    ("POST", r"/settings/updates/upload", settings_update_upload, "admin_raw"),
    ("POST", r"/settings/updates/target", settings_update_target, "admin"),
    ("POST", r"/settings/updates/note", settings_update_note, "admin"),
    ("POST", r"/settings/updates/history/delete", settings_update_history_delete, "admin"),
]


# ======================================================================= 실행
class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, db: DB, tls=False, quiet=False, allowed_hosts=None):
        super().__init__(addr, Handler)
        self.db, self.tls, self.quiet = db, tls, quiet
        loopback = addr[0] in ("127.0.0.1", "localhost", "::1")
        self.allowed_hosts = ({"127.0.0.1", "localhost", "::1"} if loopback else None) if allowed_hosts is None \
            else {h.lower() for h in allowed_hosts}
        self.login_fail: dict[str, tuple[int, float]] = {}


def write_token_file(db: DB):
    """같은 PC의 에이전트가 자동 등록할 수 있도록 토큰을 데이터 폴더에 씁니다 (관리자만 읽기)."""
    with db.tx() as c:
        token = DB.setting(c, "enroll_token")
    p = db.path.parent / "enroll_token.txt"
    p.write_text(token, encoding="utf-8")
    return p


def open_db(data: Path) -> DB:
    data.mkdir(parents=True, exist_ok=True)
    restrict_acl(data)
    try:
        db = DB(data / "server.db")
        write_token_file(db)
    except (sqlite3.OperationalError, PermissionError) as ex:
        # 종료 코드 3: 설치 프로그램 메시지의 "코드 3"으로 DB 접근 문제를 구분합니다
        print(f"관리 서버 DB를 열 수 없습니다: {data / 'server.db'} ({ex})\n"
              "관리자 권한으로 실행했는지 확인하세요. 관리자 권한인데도 실패하면 폴더 안 파일의 권한이 "
              "망가진 것일 수 있습니다. 관리자 명령 프롬프트에서 다음을 실행한 뒤 다시 시도하세요:\n"
              f'  icacls "{data}\\*" /setowner *S-1-5-32-544 /T /C\n'
              f'  icacls "{data}\\*" /reset /T /C', file=sys.stderr)
        raise SystemExit(3)
    return db


def make_server(host, port, data: Path, cert=None, key=None, quiet=False, allowed_hosts=None) -> Server:
    db = open_db(data)
    srv = Server((host, port), db, tls=bool(cert), quiet=quiet, allowed_hosts=allowed_hosts)
    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def _ps(script: str):
    root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                          text=True, timeout=120, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def install_task(port: int, host: str, cert=None, key=None, allowed=None) -> int:
    py = sys.executable.replace("python.exe", "pythonw.exe") if sys.executable.lower().endswith("python.exe") else sys.executable
    args = f'-E -s "{ENTRY_DIR / "server.py"}" run --host {host} --port {port} --quiet'
    if cert:
        args += f' --cert "{Path(cert).resolve()}" --key "{Path(key).resolve()}"'
    for h in allowed or []:
        args += f" --allowed-host {h}"
    q = lambda s: "'" + str(s).replace("'", "''") + "'"  # noqa: E731
    r = _ps(f"$a=New-ScheduledTaskAction -Execute {q(py)} -Argument {q(args)} -WorkingDirectory {q(ENTRY_DIR)};"
            "$t=New-ScheduledTaskTrigger -AtStartup;"
            "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) "
            "-MultipleInstances IgnoreNew;"
            "$p=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;"
            "Register-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server' -Action $a -Trigger $t -Settings $s "
            "-Principal $p -Description 'SecurePC 관리 서버' -Force | Out-Null;"
            "Start-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server'")
    if r.returncode:
        print("등록 실패 (관리자 권한 필요):", r.stderr.strip()[:300])
        return 1
    print(f"관리 서버를 Windows 시작 시 자동 실행하도록 등록하고 시작했습니다: {'https' if cert else 'http'}://{host}:{port}")
    return 0


def uninstall_task() -> int:
    _ps("Stop-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server' -ErrorAction SilentlyContinue;"
        "Unregister-ScheduledTask -TaskPath '\\SecurePC\\' -TaskName 'Server' -Confirm:$false -ErrorAction SilentlyContinue")
    print("관리 서버 자동 실행을 해제했습니다.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="server.py", description="SecurePC 관리 서버")
    ap.add_argument("--data", type=Path, default=None, help="데이터 폴더 (기본: ProgramData\\SecurePC\\server)")
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="서버 실행")
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--port", type=int, default=DEFAULT_PORT)
    r.add_argument("--cert", help="HTTPS 인증서 (PEM)")
    r.add_argument("--key", help="HTTPS 개인 키 (PEM)")
    r.add_argument("--quiet", action="store_true", help="접속 로그를 출력하지 않음")
    r.add_argument("--allowed-host", action="append", help="허용할 Host 이름 (외부 공개 시 서버 주소, 여러 번 지정 가능)")
    sub.add_parser("init", help="DB와 등록 토큰 생성")
    sub.add_parser("token", help="등록 토큰 출력")
    sub.add_parser("reset-admin", help="관리자 계정 삭제 (서버 PC에서 /setup으로 다시 만들기)")
    t = sub.add_parser("install-task", help="Windows 시작 시 자동 실행 등록")
    t.add_argument("--port", type=int, default=DEFAULT_PORT)
    t.add_argument("--host", default="127.0.0.1")
    t.add_argument("--cert", help="HTTPS 인증서 (PEM)")
    t.add_argument("--key", help="HTTPS 개인 키 (PEM)")
    t.add_argument("--allowed-host", action="append")
    sub.add_parser("uninstall-task", help="자동 실행 해제")
    a = ap.parse_args(argv)
    data = a.data or default_data_dir()

    if a.cmd == "init":
        db = open_db(data)
        with db.tx() as c:
            print("DB:", db.path)
            print("등록 토큰:", DB.setting(c, "enroll_token"))
        return 0
    if a.cmd == "token":
        with open_db(data).tx() as c:
            print(DB.setting(c, "enroll_token"))
        return 0
    if a.cmd == "reset-admin":
        with open_db(data).tx() as c:
            c.execute("DELETE FROM admins")
            c.execute("DELETE FROM sessions")
            DB.audit(c, "local", "관리자 계정 초기화")
        print(f"관리자 계정을 지웠습니다. 서버 PC의 브라우저에서 http://127.0.0.1:{DEFAULT_PORT}/setup 으로 다시 만드세요.")
        return 0
    if a.cmd == "install-task":
        open_db(data)
        if a.host not in ("127.0.0.1", "localhost", "::1") and not a.cert:
            print("다른 PC에 열려면 --cert와 --key(HTTPS)를 지정하세요.")
            return 2
        if bool(a.cert) != bool(a.key):
            print("--cert와 --key를 함께 지정하세요.")
            return 2
        return install_task(a.port, a.host, a.cert, a.key, a.allowed_host)
    if a.cmd == "uninstall-task":
        return uninstall_task()
    if a.cmd != "run":
        ap.print_help()
        return 0
    if a.host not in ("127.0.0.1", "localhost", "::1") and not a.cert:
        print("※ 경고: 외부에 HTTP로 열면 진단 정보와 로그인 정보가 암호화되지 않습니다. --cert/--key 사용을 권장합니다.")
    srv = make_server(a.host, a.port, data, a.cert, a.key, a.quiet, a.allowed_host)
    scheme = "https" if a.cert else "http"
    print(f"SecurePC 관리 서버 {VERSION}: {scheme}://{a.host}:{a.port}  (DB: {srv.db.path})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
