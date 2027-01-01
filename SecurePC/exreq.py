"""위험 수용(예외) 요청: 트레이의 입력 창과 SYSTEM 쪽 요청 처리.

단말 사용자(일반 권한)는 단말 키를 읽을 수 없으므로 서버에 직접 요청하지 않습니다.
  1. 트레이가 입력 창(PowerShell WinForms)을 띄우고, 사용자가 항목·기간·사유를 입력합니다.
  2. 입력 창은 요청을 ProgramData\\SecurePC\\requests\\<uuid>.json 에 씁니다.
     이 폴더는 일반 사용자가 파일을 "만들기"만 할 수 있습니다 (목록 보기·하위 폴더 만들기 불가).
  3. 1분마다 실행되는 서버 동기화(SYSTEM)가 요청을 검사해 서버로 보내고 파일을 지웁니다.
     요청자는 파일 소유자(Windows 계정)로 기록하므로 다른 사람 이름으로 요청할 수 없습니다.
  4. 결과는 request_status.json(누구나 읽기)에 남기고, 승인·반려는 exceptions.json으로 내려옵니다.
"""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

REQ_NAME = re.compile(r"[0-9a-f]{32}\.json")
CHECK_ID = re.compile(r"[A-Z]{2,5}-\d{1,3}")
MAX_FILE = 16 * 1024
MAX_PER_RUN = 20
RETRY_DAYS = 7                 # 서버에 닿지 못한 요청을 보관하는 기간
REASON_MIN, REASON_MAX = 10, 1000
PERIODS = [(30, "30일"), (90, "90일"), (180, "180일"), (365, "1년"), (730, "2년"), (0, "영구")]
DEFAULT_PERIOD = 90
STATUS_KEEP = 50

SID_SYSTEM, SID_ADMINS, SID_USERS, SID_CREATOR_OWNER = "S-1-5-18", "S-1-5-32-544", "S-1-5-32-545", "S-1-3-0"


def requests_dir(dd: Path) -> Path:
    return dd / "requests"


def status_path(dd: Path) -> Path:
    return dd / "request_status.json"


# ===================================================================== Windows 보안 정보
def _is_reparse(st) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)) \
        or stat.S_ISLNK(st.st_mode)


def file_owner(path) -> tuple[str | None, str | None]:
    """파일 소유자의 (SID 문자열, 'DOMAIN\\이름'). Windows가 아니거나 실패하면 (None, None)."""
    if os.name != "nt":
        return None, None
    import ctypes
    from ctypes import wintypes as W
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv.GetNamedSecurityInfoW.argtypes = [W.LPCWSTR, ctypes.c_int, W.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.POINTER(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = W.DWORD
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(W.LPWSTR)]
    adv.ConvertSidToStringSidW.restype = W.BOOL
    adv.LookupAccountSidW.argtypes = [W.LPCWSTR, ctypes.c_void_p, W.LPWSTR, ctypes.POINTER(W.DWORD), W.LPWSTR,
                                      ctypes.POINTER(W.DWORD), ctypes.POINTER(W.DWORD)]
    adv.LookupAccountSidW.restype = W.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    owner, sd = ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT = 1, OWNER_SECURITY_INFORMATION = 1
    if adv.GetNamedSecurityInfoW(str(path), 1, 1, ctypes.byref(owner), None, None, None, ctypes.byref(sd)) != 0:
        return None, None
    try:
        sid_str = None
        buf = W.LPWSTR()
        if adv.ConvertSidToStringSidW(owner, ctypes.byref(buf)):
            sid_str = buf.value
            k32.LocalFree(buf)
        name = ctypes.create_unicode_buffer(256)
        dom = ctypes.create_unicode_buffer(256)
        n1, n2, use = W.DWORD(256), W.DWORD(256), W.DWORD()
        account = None
        if adv.LookupAccountSidW(None, owner, name, ctypes.byref(n1), dom, ctypes.byref(n2), ctypes.byref(use)):
            account = f"{dom.value}\\{name.value}" if dom.value else name.value
        return sid_str, account
    finally:
        k32.LocalFree(sd)


def ensure_requests_dir(dd: Path, log=None) -> Path | None:
    """요청 폴더를 만들고 권한을 맞춥니다 (SYSTEM으로 실행). 사용자는 파일 만들기만 할 수 있습니다."""
    d = requests_dir(dd)
    try:
        st = os.lstat(d)
        if _is_reparse(st) or not stat.S_ISDIR(st.st_mode):
            if log:
                log.warning(f"요청 폴더가 올바르지 않아 사용하지 않습니다: {d}")
            return None
    except FileNotFoundError:
        d.mkdir(parents=True)
    if os.name != "nt":
        return d
    owner, _ = file_owner(d)
    if owner in (SID_SYSTEM, SID_ADMINS) and (d / ".acl").exists():
        return d
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    r1 = subprocess.run(["icacls", str(d), "/setowner", f"*{SID_ADMINS}", "/C", "/Q"], capture_output=True,
                        creationflags=flags)
    r2 = subprocess.run(["icacls", str(d), "/inheritance:r", "/grant:r",
                         f"*{SID_SYSTEM}:(OI)(CI)F", f"*{SID_ADMINS}:(OI)(CI)F",
                         f"*{SID_USERS}:(WD)",                       # 이 폴더에 파일 만들기만
                         f"*{SID_CREATOR_OWNER}:(OI)(IO)(R,W,D)",    # 만든 사람은 자기 파일만 쓰기
                         "/C", "/Q"], capture_output=True, creationflags=flags)
    if r1.returncode or r2.returncode:
        if log:
            log.warning(f"요청 폴더 권한 설정 실패: {d}")
        return None
    try:
        (d / ".acl").write_text("1", encoding="ascii")
    except OSError:
        pass
    return d


# ===================================================================== 상태 파일
def _write_json_atomic(path: Path, obj):
    """같은 폴더에 새 임시 파일을 '새로 만들기'로 쓰고 바꿔 넣습니다 (미리 만들어 둔 파일·링크를 따라가지 않음)."""
    tmp = path.with_name(f".{path.name}.{os.urandom(6).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(json.dumps(obj, ensure_ascii=False, indent=1).encode("utf-8"))
    os.replace(tmp, path)


def load_status(dd: Path) -> dict:
    try:
        d = json.loads(status_path(dd).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_status(dd: Path, status: dict):
    items = sorted(status.items(), key=lambda kv: str(kv[1].get("time", "")))[-STATUS_KEEP:]
    _write_json_atomic(status_path(dd), dict(items))


# ===================================================================== 요청 처리 (SYSTEM)
def _read_request(path: str) -> dict:
    """요청 파일을 엄격하게 읽습니다. 문제가 있으면 ValueError."""
    st = os.lstat(path)
    if _is_reparse(st) or not stat.S_ISREG(st.st_mode):
        raise ValueError("일반 파일이 아닙니다")
    if st.st_size > MAX_FILE:
        raise ValueError("요청 파일이 너무 큽니다")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("일반 파일이 아닙니다")
        raw = f.read(MAX_FILE + 1)
    d = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(d, dict):
        raise ValueError("형식이 올바르지 않습니다")
    return d


def validate(d: dict, uuid: str) -> dict:
    if d.get("request_uuid") != uuid:
        raise ValueError("요청 번호가 파일 이름과 다릅니다")
    check_id = str(d.get("check_id") or "")
    if not CHECK_ID.fullmatch(check_id):
        raise ValueError("진단 항목이 올바르지 않습니다")
    reason = " ".join(str(d.get("reason") or "").split())[:REASON_MAX]
    if len(reason) < REASON_MIN:
        raise ValueError(f"사유를 {REASON_MIN}자 이상 입력하세요")
    days = d.get("days")
    if days is not None:
        try:
            days = int(days)
        except (TypeError, ValueError):
            raise ValueError("기간이 올바르지 않습니다") from None
        if days < 0 or days > 3650:
            raise ValueError("기간이 올바르지 않습니다")
    return {"request_uuid": uuid, "check_id": check_id, "reason": reason, "days": days}


def process_queue(dd: Path, send, log=None, now=time.time) -> list[tuple[str, str, str]]:
    """요청 폴더의 요청을 서버로 보냅니다. send(payload) -> dict, 실패 시 예외(.status가 있으면 서버 응답).

    돌려주는 값: [(uuid, 상태, 메시지)] — 상태는 sent / error / waiting
    """
    d = requests_dir(dd)
    try:
        if not d.is_dir() or _is_reparse(os.lstat(d)):
            return []
        entries = [e for e in os.scandir(d) if REQ_NAME.fullmatch(e.name)]
    except OSError:
        return []
    entries.sort(key=lambda e: e.stat(follow_symlinks=False).st_mtime)
    status, out = load_status(dd), []
    for ent in entries[:MAX_PER_RUN]:
        uuid = ent.name[:-5]
        try:
            mtime = ent.stat(follow_symlinks=False).st_mtime
        except OSError:
            continue
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now()))
        data: dict = {}
        created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime))
        try:
            data = _read_request(ent.path)
            payload = validate(data, uuid)
        except (OSError, ValueError) as ex:
            out.append((uuid, "error", str(ex)))
            status[uuid] = {"check_id": str(data.get("check_id") or "")[:20],
                            "status": "error", "message": str(ex)[:200], "time": stamp,
                            "reason": " ".join(str(data.get("reason") or "").split())[:REASON_MAX],
                            "created": created}
            _remove(ent.path)
            continue
        sid, account = file_owner(ent.path)
        claimed = " ".join(str(data.get("requester") or "").split())[:100]
        payload["requester"] = account or (f"{claimed} (확인 안 됨)" if claimed else "(알 수 없음)")
        payload["requester_sid"] = sid or ""
        try:
            res = send(payload) or {}
            st, msg = "sent", "관리자 승인을 기다립니다" if res.get("status", "pending") == "pending" else str(res.get("status"))
        except Exception as ex:  # noqa: BLE001 — 서버 거절과 통신 실패를 구분합니다
            code = getattr(ex, "status", None)
            if code is not None and 400 <= int(code) < 500 and int(code) not in (401, 403, 408, 429):
                st, msg = "error", str(ex)[:200]
            elif now() - mtime > RETRY_DAYS * 86400:
                st, msg = "error", f"서버에 보내지 못해 요청을 취소했습니다: {ex}"[:200]
            else:
                out.append((uuid, "waiting", str(ex)[:200]))
                status[uuid] = {"check_id": payload["check_id"], "status": "waiting",
                                "message": "서버에 연결하지 못해 다음에 다시 보냅니다", "time": stamp,
                                "days": payload["days"], "reason": payload["reason"], "created": created}
                break   # 서버에 닿지 않으면 나머지도 다음에
        out.append((uuid, st, msg))
        status[uuid] = {"check_id": payload["check_id"], "status": st, "message": msg, "time": stamp,
                        "days": payload["days"], "reason": payload["reason"], "created": created}
        _remove(ent.path)
        if log:
            log.info(f"예외 요청 {payload['check_id']} ({payload['requester']}): {st} {msg}")
    if out:
        try:
            _save_status(dd, status)
        except OSError:
            pass
    return out


def _remove(path):
    try:
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and not _is_reparse(st):
            os.unlink(path)
    except OSError:
        pass


# ===================================================================== 요청 대상 (트레이)
def request_items(reports: Path, exceptions: list[dict]) -> list[dict]:
    """최근 진단의 취약·주의 항목 중 아직 요청·승인되지 않은 것."""
    try:
        data = json.loads((reports / "latest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    busy = {x.get("check_id") for x in exceptions if x.get("status") in ("pending", "approved")}
    out = []
    for r in data.get("results", []):
        if r.get("status") in ("FAIL", "WARN") and r.get("id") not in busy and CHECK_ID.fullmatch(str(r.get("id"))):
            label = f"{r['id']}  {r.get('title', '')}  ({'취약' if r['status'] == 'FAIL' else '주의'})"
            out.append({"id": r["id"], "label": label[:120]})
    return out


# ===================================================================== 입력 창 (PowerShell WinForms)
PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$cfg = @'
__CFG__
'@ | ConvertFrom-Json
$items = @($cfg.items)
$periods = @($cfg.periods)
function Msg($t, $icon) { [void][System.Windows.Forms.MessageBox]::Show($f, $t, 'SecurePC', 'OK', $icon) }
$f = New-Object System.Windows.Forms.Form
$f.Text = 'SecurePC - 위험 수용(예외) 요청'
$f.ClientSize = New-Object System.Drawing.Size(560, 400)
$f.StartPosition = 'CenterScreen'
$f.FormBorderStyle = 'FixedDialog'
$f.MaximizeBox = $false
$f.MinimizeBox = $false
$f.TopMost = $true
$f.Font = New-Object System.Drawing.Font('Malgun Gothic', 9)
function Add-Label($text, $y, $h) {
  $l = New-Object System.Windows.Forms.Label
  $l.Text = $text
  $l.Location = New-Object System.Drawing.Point(16, $y)
  $l.Size = New-Object System.Drawing.Size(528, $h)
  $f.Controls.Add($l)
}
Add-Label '예외를 요청할 항목 (최근 진단에서 취약 또는 주의)' 14 20
$cb = New-Object System.Windows.Forms.ComboBox
$cb.DropDownStyle = 'DropDownList'
$cb.Location = New-Object System.Drawing.Point(16, 36)
$cb.Size = New-Object System.Drawing.Size(528, 24)
foreach ($i in $items) { [void]$cb.Items.Add($i.label) }
$cb.SelectedIndex = 0
$f.Controls.Add($cb)
Add-Label '수용 기간 (관리자가 승인할 때 바꿀 수 있습니다)' 72 20
$pc = New-Object System.Windows.Forms.ComboBox
$pc.DropDownStyle = 'DropDownList'
$pc.Location = New-Object System.Drawing.Point(16, 94)
$pc.Size = New-Object System.Drawing.Size(160, 24)
foreach ($p in $periods) { [void]$pc.Items.Add($p.label) }
$pc.SelectedIndex = [int]$cfg.default_index
$f.Controls.Add($pc)
Add-Label ("사유 (" + $cfg.min + "자 이상, 고칠 수 없는 업무상 이유와 대신 하는 보호 조치)") 130 20
$tb = New-Object System.Windows.Forms.TextBox
$tb.Multiline = $true
$tb.ScrollBars = 'Vertical'
$tb.MaxLength = [int]$cfg.max
$tb.Location = New-Object System.Drawing.Point(16, 152)
$tb.Size = New-Object System.Drawing.Size(528, 150)
$f.Controls.Add($tb)
Add-Label '관리자가 승인하면 이 항목은 기간 동안 보안 점수 계산에서 빠집니다. 요청은 바로 관리자에게 전달되고, 결과는 트레이 알림으로 알려 드립니다.' 310 40
$ok = New-Object System.Windows.Forms.Button
$ok.Text = '요청 보내기'
$ok.Location = New-Object System.Drawing.Point(344, 356)
$ok.Size = New-Object System.Drawing.Size(100, 30)
$f.Controls.Add($ok)
$cancel = New-Object System.Windows.Forms.Button
$cancel.Text = '취소'
$cancel.Location = New-Object System.Drawing.Point(452, 356)
$cancel.Size = New-Object System.Drawing.Size(92, 30)
$cancel.DialogResult = 'Cancel'
$f.Controls.Add($cancel)
$f.CancelButton = $cancel
$ok.Add_Click({
  $reason = $tb.Text.Trim()
  if ($reason.Length -lt [int]$cfg.min) { Msg ("사유를 " + $cfg.min + "자 이상 입력하세요.") 'Warning'; return }
  $item = $items[$cb.SelectedIndex]
  $per = $periods[$pc.SelectedIndex]
  $id = [guid]::NewGuid().ToString('N')
  $o = [ordered]@{ request_uuid = $id; check_id = $item.id; reason = $reason; days = [int]$per.days;
                   requester = ($env:USERDOMAIN + '\' + $env:USERNAME);
                   created = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') }
  try {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $cfg.dir ($id + '.json')), ($o | ConvertTo-Json -Compress), $enc)
  } catch {
    Msg ("요청을 저장하지 못했습니다: " + $_.Exception.Message) 'Error'
    return
  }
  # 0.6.3: 다음 동기화를 기다리지 않고 바로 서버로 보냅니다 (실패해도 1분 안에 자동 전송)
  try { Start-Process -FilePath 'schtasks.exe' -ArgumentList '/Run','/TN','\SecurePC\ServerSync' -WindowStyle Hidden } catch {}
  Msg ($item.id + " 예외 요청을 접수해 관리자에게 보냈습니다 (" + $per.label + ").`r`n관리자의 승인 결과는 트레이 알림으로 알려 드립니다.") 'Information'
  $f.Close()
})
[void]$f.ShowDialog()
"""


def ps_script(items: list[dict], out_dir: Path) -> str:
    cfg = {"items": items, "dir": str(out_dir), "min": REASON_MIN, "max": REASON_MAX,
           "periods": [{"days": d, "label": l} for d, l in PERIODS],
           "default_index": [d for d, _ in PERIODS].index(DEFAULT_PERIOD)}
    # json.dumps는 줄바꿈을 \n으로 적으므로 here-string 끝 표시('@)가 값 안에 생길 수 없습니다
    return PS_TEMPLATE.replace("__CFG__", json.dumps(cfg, ensure_ascii=False))


def _ps_argv(script: str) -> list[str]:
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-WindowStyle", "Hidden",
            "-EncodedCommand", enc]


def ps_command(items: list[dict], out_dir: Path) -> list[str]:
    return _ps_argv(ps_script(items, out_dir))


def launch_form(items: list[dict], out_dir: Path):
    """입력 창을 띄웁니다 (트레이, 사용자 권한). 창은 별도 프로세스라 트레이를 막지 않습니다."""
    return subprocess.Popen(ps_command(items, out_dir), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                            close_fds=True)


# ---------------------------------------------------------------- 내 예외 신청 내역 (0.6.3)

STATE_KO = {"pending": "승인 대기", "approved": "승인", "rejected": "반려", "expired": "만료",
            "revoked": "취소", "resolved": "해소", "cancelled": "철회"}
LOCAL_KO = {"waiting": "전송 대기", "error": "오류", "sent": "승인 대기"}


def period_label(days) -> str:
    if days is None or days == "":
        return "-"
    try:
        d = int(days)
    except (TypeError, ValueError):
        return "-"
    return dict(PERIODS).get(d, f"{d}일")


def history_rows(exceptions: list, status: dict, titles: dict | None = None) -> list[dict]:
    """서버가 알려 준 예외 상태(exceptions.json)와 이 PC의 전송 기록(request_status.json)을 합칩니다.
    관리자가 직접 등록한 건은 '내 신청'이 아니므로 뺍니다. 모든 값은 문자열입니다."""
    titles = titles or {}
    status = status if isinstance(status, dict) else {}
    rows, seen = [], set()

    def s(v):
        return "-" if v is None or v == "" else str(v)

    def item(cid):
        cid = str(cid or "")
        t = titles.get(cid, "")
        return f"{cid} {t}".strip() or "-"

    for x in exceptions or []:
        if not isinstance(x, dict) or x.get("source") == "admin":
            continue
        uuid = str(x.get("request_uuid") or "")
        local = status.get(uuid) if uuid else None
        if x.get("source") is None and local is None:
            continue   # 0.6.2 이전 서버: 이 PC가 보낸 기록이 있는 건만 표시
        seen.add(uuid)
        st = str(x.get("status") or "")
        local = local if isinstance(local, dict) else {}
        days = x.get("req_days") if x.get("req_days") is not None else local.get("days")
        note = ""
        if st == "rejected":
            note = f"반려 사유: {x.get('note') or '(없음)'}"
        elif x.get("note"):
            note = f"관리자 메모: {x.get('note')}"
        rows.append({"item": item(x.get("check_id")), "period": period_label(days),
                     "state": STATE_KO.get(st, st or "-"), "kind": st,
                     "requested": s(x.get("created") or local.get("created") or local.get("time")),
                     "decided": s(x.get("decided")) if st != "pending" else "-",
                     "until": ("영구" if not x.get("until") else str(x["until"])) if st == "approved" else "-",
                     "reason": s(x.get("reason") or local.get("reason")), "note": note})
    for uuid, r in status.items():
        if uuid in seen or not isinstance(r, dict):
            continue
        st = str(r.get("status") or "")
        rows.append({"item": item(r.get("check_id")), "period": period_label(r.get("days")),
                     "state": LOCAL_KO.get(st, st or "-"), "kind": st,
                     "requested": s(r.get("created") or r.get("time")), "decided": "-", "until": "-",
                     "reason": s(r.get("reason")),
                     "note": str(r.get("message") or "") if st in ("error", "waiting") else ""})
    rows.sort(key=lambda r: r["requested"], reverse=True)
    return rows


HISTORY_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$cfg = @'
__CFG__
'@ | ConvertFrom-Json
$rows = @()
try {
  $rows = @([System.IO.File]::ReadAllText($cfg.data, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
} finally {
  try { Remove-Item -LiteralPath $cfg.data -Force } catch {}
}
$f = New-Object System.Windows.Forms.Form
$f.Text = 'SecurePC - 내 예외 신청 내역'
$f.Size = New-Object System.Drawing.Size(960, 540)
$f.StartPosition = 'CenterScreen'
$f.Font = New-Object System.Drawing.Font('Malgun Gothic', 9)
$f.AutoScaleMode = 'Dpi'
$f.TopMost = $true
$g = New-Object System.Windows.Forms.DataGridView
$g.Dock = 'Fill'; $g.ReadOnly = $true; $g.AllowUserToAddRows = $false; $g.AllowUserToDeleteRows = $false
$g.SelectionMode = 'FullRowSelect'; $g.MultiSelect = $false; $g.RowHeadersVisible = $false
$g.AutoSizeColumnsMode = 'Fill'; $g.BackgroundColor = [System.Drawing.Color]::White
foreach ($c in @(@('항목',34), @('요청 기간',10), @('상태',11), @('요청 시각',15), @('처리 시각',15), @('만료일',12))) {
  $col = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
  $col.HeaderText = $c[0]; $col.FillWeight = $c[1]; [void]$g.Columns.Add($col)
}
foreach ($r in $rows) {
  $i = $g.Rows.Add([string]$r.item, [string]$r.period, [string]$r.state, [string]$r.requested,
                   [string]$r.decided, [string]$r.until)
  if ($r.kind -eq 'rejected' -or $r.kind -eq 'error') { $g.Rows[$i].DefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(180, 30, 30) }
  elseif ($r.kind -eq 'approved') { $g.Rows[$i].DefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(20, 110, 50) }
}
$detail = New-Object System.Windows.Forms.TextBox
$detail.Multiline = $true; $detail.ReadOnly = $true; $detail.ScrollBars = 'Vertical'
$detail.Dock = 'Bottom'; $detail.Height = 110
$bottom = New-Object System.Windows.Forms.Panel
$bottom.Dock = 'Bottom'; $bottom.Height = 40
$hint = New-Object System.Windows.Forms.Label
$hint.AutoSize = $false; $hint.Location = New-Object System.Drawing.Point(10, 10); $hint.Size = New-Object System.Drawing.Size(760, 22)
$hint.Text = '처리된 지 30일이 지난 반려·만료 건은 목록에서 빠질 수 있습니다. 행을 고르면 사유가 아래에 보입니다.'
$close = New-Object System.Windows.Forms.Button
$close.Text = '닫기'; $close.Size = New-Object System.Drawing.Size(90, 28); $close.Anchor = 'Top,Right'
$close.Location = New-Object System.Drawing.Point(840, 6)
$close.Add_Click({ $f.Close() })
$f.CancelButton = $close
$bottom.Controls.Add($hint); $bottom.Controls.Add($close)
$show = {
  if ($g.SelectedRows.Count -gt 0) {
    $r = $rows[$g.SelectedRows[0].Index]
    $t = '사유: ' + [string]$r.reason
    if ([string]$r.note) { $t = $t + "`r`n" + [string]$r.note }
    $detail.Text = $t
  }
}
$g.Add_SelectionChanged($show)
if ($rows.Count -eq 0) { $detail.Text = '신청 내역이 없습니다. 트레이 메뉴의 "위험 수용(예외) 요청..."으로 신청할 수 있습니다.' }
$f.Controls.Add($g); $f.Controls.Add($detail); $f.Controls.Add($bottom)
$f.Add_Shown({ $close.Left = $bottom.ClientSize.Width - $close.Width - 12; & $show; $f.Activate() })
$f.Add_Resize({ $close.Left = $bottom.ClientSize.Width - $close.Width - 12 })
[void]$f.ShowDialog()
"""


def history_script(data_path) -> str:
    # 데이터는 임시 파일로 넘깁니다 (명령줄 길이 제한, 그리고 스크립트에 값을 섞지 않기 위해)
    return HISTORY_TEMPLATE.replace("__CFG__", json.dumps({"data": str(data_path)}, ensure_ascii=False))


def launch_history(rows: list[dict]):
    """신청 내역 창을 띄웁니다 (트레이, 사용자 권한). 데이터는 사용자 %TEMP%의 임시 파일로 넘깁니다."""
    import tempfile
    fd, path = tempfile.mkstemp(prefix="spc_hist_", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False)
    try:
        return subprocess.Popen(_ps_argv(history_script(path)),
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True)
    except OSError:
        try:
            os.remove(path)
        except OSError:
            pass
        raise


def cleanup_history_temp(max_age=86400):
    import tempfile
    try:
        for e in os.scandir(tempfile.gettempdir()):
            if e.name.startswith("spc_hist_") and e.name.endswith(".json") and e.is_file(follow_symlinks=False) \
                    and time.time() - e.stat(follow_symlinks=False).st_mtime > max_age:
                try:
                    os.remove(e.path)
                except OSError:
                    pass
    except OSError:
        pass
