"""SecurePC 트레이 아이콘 (작업 표시줄 알림 영역).

로그인한 사용자 권한으로 실행되며 보고서 폴더를 지켜보다가 새 진단 결과가 생기면
점수를 툴팁에 표시하고 알림 풍선을 띄웁니다. 추가 패키지 없이 Win32 API(ctypes)만 사용합니다.

실행: pythonw.exe -E -s tray.py
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
import traceback
from ctypes import wintypes as W
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
# 0.6.0+: 코드는 <설치>\app\<버전>\에 있고, 고정 진입점(shim)은 <설치>\agent\입니다
VERSIONED = APP_DIR.parent.name == "app"
INSTALL_DIR = APP_DIR.parent.parent if VERSIONED else APP_DIR.parent
CURRENT_FILE = INSTALL_DIR / "app" / "current"


def _version() -> str:
    if VERSIONED:
        return APP_DIR.name
    try:
        import re
        m = re.search(r'^VERSION = "([\d.]+)"', (APP_DIR / "agent.py").read_text(encoding="utf-8"), re.M)
        return m[1] if m else ""
    except OSError:
        return ""


VERSION = _version()
APP_NAME = "SecurePC"
WINDOW_CLASS = "SecurePCTrayWnd"   # 설치/제거 프로그램이 이 이름으로 창을 찾아 종료합니다
POLL_MS = 30_000

user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, W.HWND, W.UINT, W.WPARAM, W.LPARAM)

WM_DESTROY, WM_CLOSE, WM_COMMAND, WM_TIMER = 0x0002, 0x0010, 0x0111, 0x0113
WM_USER, WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP = 0x0400, 0x0202, 0x0203, 0x0205
WM_TRAY = WM_USER + 20
NIN_BALLOONUSERCLICK = WM_USER + 5
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x1, 0x2, 0x4, 0x10
NIIF_INFO, NIIF_WARNING = 0x1, 0x2
MF_STRING, MF_GRAYED, MF_SEPARATOR = 0x0, 0x1, 0x800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x2, 0x80, 0x100
IDI_SHIELD, IDI_WARNING = 32518, 32515
ERROR_ALREADY_EXISTS = 183
SW_SHOWNORMAL = 1

CMD_DASHBOARD, CMD_REPORT, CMD_SCAN, CMD_FOLDER, CMD_EXCEPTION, CMD_SYNC, CMD_HISTORY = 1, 2, 3, 4, 5, 6, 7
SYNC_TIMEOUT = 180   # '지금 정책 가져오기' 후 결과를 기다리는 시간(초)
IMAGE_ICON, LR_LOADFROMFILE, SM_CXSMICON, SM_CYSMICON = 1, 0x10, 49, 50
ICON_DIR = INSTALL_DIR / "icons"


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [("cbSize", W.UINT), ("style", W.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", W.HINSTANCE),
                ("hIcon", W.HICON), ("hCursor", W.HANDLE), ("hbrBackground", W.HBRUSH),
                ("lpszMenuName", W.LPCWSTR), ("lpszClassName", W.LPCWSTR), ("hIconSm", W.HICON)]


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort), ("Data3", ctypes.c_ushort),
                ("Data4", ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", W.DWORD), ("hWnd", W.HWND), ("uID", W.UINT), ("uFlags", W.UINT),
                ("uCallbackMessage", W.UINT), ("hIcon", W.HICON), ("szTip", W.WCHAR * 128),
                ("dwState", W.DWORD), ("dwStateMask", W.DWORD), ("szInfo", W.WCHAR * 256),
                ("uTimeoutOrVersion", W.UINT), ("szInfoTitle", W.WCHAR * 64), ("dwInfoFlags", W.DWORD),
                ("guidItem", GUID), ("hBalloonIcon", W.HICON)]


def _sig(fn, restype, *argtypes):
    fn.restype, fn.argtypes = restype, list(argtypes)


_sig(user32.DefWindowProcW, LRESULT, W.HWND, W.UINT, W.WPARAM, W.LPARAM)
_sig(user32.RegisterClassExW, W.ATOM, ctypes.POINTER(WNDCLASSEXW))
_sig(user32.CreateWindowExW, W.HWND, W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD, ctypes.c_int, ctypes.c_int,
     ctypes.c_int, ctypes.c_int, W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID)
_sig(user32.DestroyWindow, W.BOOL, W.HWND)
_sig(user32.LoadIconW, W.HICON, W.HINSTANCE, ctypes.c_void_p)
_sig(user32.LoadImageW, W.HANDLE, W.HINSTANCE, W.LPCWSTR, W.UINT, ctypes.c_int, ctypes.c_int, W.UINT)
_sig(user32.GetSystemMetrics, ctypes.c_int, ctypes.c_int)
_sig(user32.CreatePopupMenu, W.HMENU)
_sig(user32.AppendMenuW, W.BOOL, W.HMENU, W.UINT, ctypes.c_size_t, W.LPCWSTR)
_sig(user32.SetMenuDefaultItem, W.BOOL, W.HMENU, W.UINT, W.UINT)
_sig(user32.TrackPopupMenu, W.BOOL, W.HMENU, W.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, W.HWND,
     ctypes.c_void_p)
_sig(user32.DestroyMenu, W.BOOL, W.HMENU)
_sig(user32.GetCursorPos, W.BOOL, ctypes.POINTER(W.POINT))
_sig(user32.SetForegroundWindow, W.BOOL, W.HWND)
_sig(user32.PostMessageW, W.BOOL, W.HWND, W.UINT, W.WPARAM, W.LPARAM)
_sig(user32.SetTimer, ctypes.c_size_t, W.HWND, ctypes.c_size_t, W.UINT, ctypes.c_void_p)
_sig(user32.KillTimer, W.BOOL, W.HWND, ctypes.c_size_t)
_sig(user32.GetMessageW, W.BOOL, ctypes.POINTER(W.MSG), W.HWND, W.UINT, W.UINT)
_sig(user32.TranslateMessage, W.BOOL, ctypes.POINTER(W.MSG))
_sig(user32.DispatchMessageW, LRESULT, ctypes.POINTER(W.MSG))
_sig(user32.PostQuitMessage, None, ctypes.c_int)
_sig(user32.RegisterWindowMessageW, W.UINT, W.LPCWSTR)
_sig(shell32.Shell_NotifyIconW, W.BOOL, W.DWORD, ctypes.POINTER(NOTIFYICONDATAW))
_sig(shell32.ShellExecuteW, ctypes.c_void_p, W.HWND, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, ctypes.c_int)
_sig(kernel32.GetModuleHandleW, W.HMODULE, W.LPCWSTR)
_sig(kernel32.CreateMutexW, W.HANDLE, ctypes.c_void_p, W.BOOL, W.LPCWSTR)
_sig(kernel32.CloseHandle, W.BOOL, W.HANDLE)


def reports_dir() -> Path:
    pf = [os.environ.get(k) for k in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
    if any(p and str(APP_DIR).lower().startswith(p.lower()) for p in pf):
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_NAME / "reports"
    return APP_DIR / "reports"


def _log_error():
    try:
        d = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / APP_NAME
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "tray.log", "a", encoding="utf-8") as f:
            f.write(traceback.format_exc() + "\n")
    except OSError:
        pass


class Tray:
    def __init__(self):
        self.reports = reports_dir()
        self.state = None          # latest.json 요약
        self.mtime = None
        try:
            import exreq
            exreq.cleanup_history_temp()   # 남은 신청 내역 임시 파일 정리
        except Exception:  # noqa: BLE001
            pass
        self.hinst = kernel32.GetModuleHandleW(None)
        self.icons = {k: self._load_icon(k) for k in ("ok", "warn", "fail", "none")}
        self._wndproc = WNDPROC(self._proc)   # 참조를 유지해야 콜백이 해제되지 않습니다
        wc = WNDCLASSEXW(cbSize=ctypes.sizeof(WNDCLASSEXW), lpfnWndProc=self._wndproc,
                         hInstance=self.hinst, lpszClassName=WINDOW_CLASS)
        user32.RegisterClassExW(ctypes.byref(wc))
        self.hwnd = user32.CreateWindowExW(0, WINDOW_CLASS, APP_NAME, 0, 0, 0, 0, 0, None, None, self.hinst, None)
        self.msg_taskbar = user32.RegisterWindowMessageW("TaskbarCreated")
        self.nid = NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self.hwnd, uID=1,
                                   uCallbackMessage=WM_TRAY)
        self.exc_mtime, self.exc_status, self.req_status = None, None, None
        self.sync_requested = None
        self._load(first=True)
        self._load_exceptions(first=True)
        self._add_icon()
        user32.SetTimer(self.hwnd, 1, POLL_MS, None)

    # ------------------------------------------------------------ 데이터
    def _load(self, first=False):
        path = self.reports / "latest.json"
        try:
            mtime = path.stat().st_mtime
        except OSError:
            self.state, self.mtime = None, None
            return False
        if mtime == self.mtime:
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False   # 진단이 파일을 쓰는 중일 수 있으니 다음 주기에 다시 읽습니다
        prev = self.state
        s = data.get("summary", {})
        self.state = {
            "score": s.get("score"), "grade": s.get("grade"), "counts": s.get("counts", {}),
            "time": data.get("meta", {}).get("generated_at", ""),
            "fail": [r["id"] for r in data.get("results", []) if r.get("status") == "FAIL"],
            "titles": {r["id"]: r.get("title", "") for r in data.get("results", [])},
        }
        self.mtime = mtime
        self.state["prev"] = self._prev_from_history()
        if not first:
            self._notify_new()
        return True

    # ------------------------------------------------------------ 위험 수용
    def _data_dir(self) -> Path:
        return self.reports.parent

    def _exceptions(self) -> list:
        try:
            d = json.loads((self._data_dir() / "exceptions.json").read_text(encoding="utf-8"))
            items = d.get("items") if isinstance(d, dict) else None
            return [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []
        except (OSError, ValueError):
            return []

    def _load_exceptions(self, first=False):
        """승인·반려 결과와 요청 전송 실패를 알림으로 알려 줍니다."""
        import exreq
        new = {str(x.get("request_uuid")): x for x in self._exceptions() if x.get("request_uuid")}
        req = exreq.load_status(self._data_dir())
        if not first:
            old = self.exc_status or {}
            for uuid, x in new.items():
                prev = old.get(uuid, {}).get("status")
                if prev == x.get("status") or x.get("status") not in ("approved", "rejected"):
                    continue
                if prev is None and uuid not in (self.req_status or {}):
                    continue   # 이 PC에서 요청하지 않은 건(관리자 등록)은 알리지 않습니다
                cid = x.get("check_id", "")
                if x["status"] == "approved":
                    period = f"{x['until']}까지" if x.get("until") else "영구"
                    self.balloon("예외 요청 승인", f"{cid} 위험 수용이 승인되었습니다 ({period}).")
                else:
                    self.balloon("예외 요청 반려", f"{cid} 요청이 반려되었습니다.\n{x.get('note') or ''}", warn=True)
            for uuid, r in req.items():
                if r.get("status") == "error" and (self.req_status or {}).get(uuid, {}).get("status") != "error":
                    self.balloon("예외 요청을 보내지 못했습니다", f"{r.get('check_id', '')}: {r.get('message', '')}",
                                 warn=True)
        self.exc_status, self.req_status = new, req

    # ------------------------------------------------------------ 지금 정책 가져오기
    def _last_sync(self):
        try:
            d = json.loads((self._data_dir() / "last_sync.json").read_text(encoding="utf-8"))
            return d.get("time") if isinstance(d, dict) else None
        except (OSError, ValueError):
            return None

    def _sync_now(self):
        """SYSTEM 동기화 작업(\\SecurePC\\ServerSync)을 바로 실행합니다."""
        import subprocess
        import time
        if not (self._data_dir() / "exceptions.json").exists():
            self.balloon(APP_NAME, "관리 서버에 연결된 PC에서만 사용할 수 있습니다.", warn=True)
            return
        try:
            r = subprocess.run(["schtasks", "/Run", "/TN", "\\SecurePC\\ServerSync"], capture_output=True,
                               timeout=30, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            ok = r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        if not ok:
            self.balloon(APP_NAME, "지금 바로 가져오지 못했습니다. 1분 안에 자동으로 가져옵니다.", warn=True)
            return
        self.sync_requested = (time.time(), self._last_sync())
        self.balloon(APP_NAME, "관리 서버에서 최신 정책을 가져오는 중입니다...")
        user32.SetTimer(self.hwnd, 2, 5000, None)    # 결과를 빨리 알리려고 5초마다 확인

    def _check_sync(self):
        import time
        if not self.sync_requested:
            return
        started, before = self.sync_requested
        now_sync = self._last_sync()
        if now_sync and now_sync != before:
            self.sync_requested = None
            user32.KillTimer(self.hwnd, 2)
            self._load_exceptions()
            exc = self._exceptions()
            n_acc = sum(1 for x in exc if x.get("status") == "approved")
            n_wait = sum(1 for x in exc if x.get("status") == "pending")
            self.balloon("최신 정책을 가져왔습니다", f"{now_sync[11:16]} 기준 · 위험 수용 {n_acc}건 · 승인 대기 {n_wait}건")
        elif time.time() - started > SYNC_TIMEOUT:
            self.sync_requested = None
            user32.KillTimer(self.hwnd, 2)
            self.balloon(APP_NAME, "관리 서버가 응답하지 않습니다. 잠시 뒤 다시 시도하세요.", warn=True)

    def _request_exception(self):
        import exreq
        if not (self._data_dir() / "exceptions.json").exists():
            self.balloon(APP_NAME, "관리 서버에 연결된 PC에서만 예외를 요청할 수 있습니다.", warn=True)
            return
        items = exreq.request_items(self.reports, self._exceptions())
        if not items:
            self.balloon(APP_NAME, "요청할 수 있는 취약·주의 항목이 없습니다 (이미 요청했거나 승인된 항목 제외).")
            return
        try:
            exreq.launch_form(items, exreq.requests_dir(self._data_dir()))
        except OSError:
            _log_error()
            self.balloon(APP_NAME, "예외 요청 창을 열지 못했습니다.", warn=True)

    def _show_history(self):
        import exreq
        proc = getattr(self, "history_proc", None)
        if proc is not None and proc.poll() is None:
            self.balloon(APP_NAME, "신청 내역 창이 이미 열려 있습니다.")
            return
        rows = exreq.history_rows(self._exceptions(), exreq.load_status(self._data_dir()),
                                  (self.state or {}).get("titles", {}))
        try:
            self.history_proc = exreq.launch_history(rows)
        except OSError:
            _log_error()
            self.balloon(APP_NAME, "신청 내역 창을 열지 못했습니다.", warn=True)

    def _prev_from_history(self):
        """history.json에서 직전 진단 기록 (점수, 취약 항목)."""
        try:
            h = json.loads((self.reports / "history.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return h[-2] if isinstance(h, list) and len(h) > 1 else None

    def _delta(self):
        p = self.state.get("prev") if self.state else None
        if not p or p.get("score") is None or self.state["score"] is None:
            return None
        return self.state["score"] - p["score"]

    def _tip(self) -> str:
        head = f"{APP_NAME} {VERSION}".strip()
        if not self.state:
            return f"{head}\n아직 진단 결과가 없습니다"
        s, c = self.state, self.state["counts"]
        acc = f" · 수용 {c.get('ACCEPTED')}" if c.get("ACCEPTED") else ""
        return (f"{head} · {s['score']}점 ({s['grade']})\n"
                f"취약 {c.get('FAIL', 0)} · 주의 {c.get('WARN', 0)}{acc}\n{s['time']}")[:127]

    # ------------------------------------------------------------ 아이콘
    @staticmethod
    def _load_icon(state):
        """icons/tray_<state>.ico (점수 게이지). 파일이 없으면 Windows 기본 아이콘을 씁니다."""
        path = ICON_DIR / f"tray_{state}.ico"
        if path.exists():
            cx, cy = user32.GetSystemMetrics(SM_CXSMICON), user32.GetSystemMetrics(SM_CYSMICON)
            h = user32.LoadImageW(None, str(path), IMAGE_ICON, cx, cy, LR_LOADFROMFILE)
            if h:
                return h
        return user32.LoadIconW(None, IDI_WARNING if state in ("warn", "fail") else IDI_SHIELD)

    def _status(self) -> str:
        """취약 항목이 있으면 fail, 주의 항목이 있거나 75점 미만이면 warn, 그 외 ok."""
        if not self.state:
            return "none"
        c = self.state["counts"]
        if c.get("FAIL", 0):
            return "fail"
        if c.get("WARN", 0) or (self.state["score"] or 0) < 75:
            return "warn"
        return "ok"

    def _icon(self):
        return self.icons[self._status()]

    def _add_icon(self):
        self.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        self.nid.hIcon = self._icon()
        self.nid.szTip = self._tip()
        if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self.nid)):
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))

    def _update_icon(self):
        self.nid.uFlags = NIF_ICON | NIF_TIP
        self.nid.hIcon = self._icon()
        self.nid.szTip = self._tip()
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))

    def balloon(self, title: str, text: str, warn=False):
        self.nid.uFlags = NIF_INFO
        self.nid.szInfoTitle = title[:63]
        self.nid.szInfo = text[:255]
        self.nid.dwInfoFlags = NIIF_WARNING if warn else NIIF_INFO
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))

    def _notify_new(self):
        s, c = self.state, self.state["counts"]
        text = f"취약 {c.get('FAIL', 0)} · 주의 {c.get('WARN', 0)} · 양호 {c.get('PASS', 0)}"
        warn = False
        prev, d = s.get("prev"), self._delta()
        if d is not None:
            text += f"\n이전 대비 {'+' if d > 0 else ''}{d}점"
            warn = d < 0
            new_fail = [i for i in s["fail"] if i not in prev.get("fail", [])]
            if new_fail:
                warn = True
                text += "\n새 취약: " + ", ".join(f"{i} {s['titles'].get(i, '')}" for i in new_fail[:3])
        self.balloon(f"보안 진단 완료: {s['score']}점 ({s['grade']})", text, warn)

    # ------------------------------------------------------------ 메뉴
    def _menu(self):
        m = user32.CreatePopupMenu()
        if self.state:
            s, c = self.state, self.state["counts"]
            line1 = f"보안 점수 {s['score']}점 (등급 {s['grade']})"
            d = self._delta()
            if d is not None:
                line1 += f" · 이전 대비 {'+' if d > 0 else ''}{d}점"
            user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, line1)
            user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0,
                               f"취약 {c.get('FAIL', 0)} · 주의 {c.get('WARN', 0)} · 양호 {c.get('PASS', 0)}")
            user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, f"마지막 진단 {s['time']}")
        else:
            user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, "아직 진단 결과가 없습니다")
        user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(m, MF_STRING, CMD_DASHBOARD, "진단 현황 대시보드 (점수 이력)")
        user32.AppendMenuW(m, MF_STRING, CMD_REPORT, "최근 상세 보고서")
        user32.AppendMenuW(m, MF_STRING, CMD_SCAN, "지금 진단 (관리자 권한)")
        user32.AppendMenuW(m, MF_STRING, CMD_FOLDER, "보고서 폴더 열기")
        user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        exc = self._exceptions()
        n_acc = sum(1 for x in exc if x.get("status") == "approved")
        n_wait = sum(1 for x in exc if x.get("status") == "pending")
        if n_acc or n_wait:
            user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, f"위험 수용 {n_acc}건 · 승인 대기 {n_wait}건")
        user32.AppendMenuW(m, MF_STRING, CMD_EXCEPTION, "위험 수용(예외) 요청...")
        has_srv = (self._data_dir() / "exceptions.json").exists()
        user32.AppendMenuW(m, MF_STRING | (0 if has_srv else MF_GRAYED), CMD_HISTORY, "내 예외 신청 내역...")
        user32.AppendMenuW(m, MF_STRING | (MF_GRAYED if self.sync_requested else 0), CMD_SYNC,
                           "지금 정책 가져오기" + (" (가져오는 중...)" if self.sync_requested else ""))
        last = self._last_sync()
        if last:
            user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, f"마지막 정책 수신 {last[5:16]}")
        user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, f"{APP_NAME} {VERSION}")
        user32.SetMenuDefaultItem(m, CMD_DASHBOARD, 0)
        pt = W.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(self.hwnd)
        cmd = user32.TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0,
                                    self.hwnd, None)
        user32.DestroyMenu(m)
        user32.PostMessageW(self.hwnd, 0, 0, 0)
        if cmd:
            self._command(cmd)

    def _open(self, path: Path, missing_msg: str):
        if path.exists():
            shell32.ShellExecuteW(None, "open", str(path), None, None, SW_SHOWNORMAL)
        else:
            self.balloon(APP_NAME, missing_msg)

    def _command(self, cmd):
        if cmd == CMD_DASHBOARD:
            dash = self.reports / "dashboard.html"
            self._open(dash if dash.exists() else self.reports / "latest.html",
                       "아직 진단 결과가 없습니다. '지금 진단'을 실행하세요.")
        elif cmd == CMD_REPORT:
            self._open(self.reports / "latest.html", "아직 진단 결과가 없습니다. '지금 진단'을 실행하세요.")
        elif cmd == CMD_SCAN:
            scan = INSTALL_DIR / "scan.cmd"
            if scan.exists():
                shell32.ShellExecuteW(None, "open", str(scan), None, str(INSTALL_DIR), SW_SHOWNORMAL)
                self.balloon(APP_NAME, "진단을 시작했습니다. 끝나면 알려 드립니다.")
            else:
                self.balloon(APP_NAME, "scan.cmd를 찾을 수 없습니다.", warn=True)
        elif cmd == CMD_FOLDER:
            self._open(self.reports, "보고서 폴더가 아직 없습니다.")
        elif cmd == CMD_EXCEPTION:
            self._request_exception()
        elif cmd == CMD_SYNC:
            self._sync_now()
        elif cmd == CMD_HISTORY:
            self._show_history()

    # ------------------------------------------------------------ 메시지
    def _proc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_TRAY:
                event = lparam & 0xFFFF
                if event == WM_RBUTTONUP:
                    self._menu()
                elif event in (WM_LBUTTONDBLCLK, NIN_BALLOONUSERCLICK):
                    self._command(CMD_DASHBOARD)
                elif event == WM_LBUTTONUP:
                    self._menu()
                return 0
            if msg == WM_TIMER:
                if self._version_changed():
                    _restart_self()
                    user32.DestroyWindow(hwnd)
                    return 0
                if self._load():
                    self._update_icon()
                self._load_exceptions()
                self._check_sync()
                return 0
            if msg == self.msg_taskbar:      # 탐색기가 다시 시작되면 아이콘을 다시 등록
                self._add_icon()
                return 0
            if msg == WM_CLOSE:   # 메뉴에는 종료가 없고, 설치/제거 프로그램이 이 메시지로 종료합니다
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            _log_error()
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _version_changed(self) -> bool:
        """자동 업데이트로 실행 버전이 바뀌었으면 True (새 코드로 다시 시작해야 함)."""
        if not VERSIONED:
            return False
        try:
            cur = CURRENT_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            return False
        return bool(cur) and cur != APP_DIR.name and (INSTALL_DIR / "app" / cur / "tray.py").exists()

    def run(self):
        msg = W.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))


_MUTEX = None


def _restart_self():
    """뮤텍스를 놓고 고정 진입점으로 새 트레이를 띄웁니다."""
    import subprocess
    global _MUTEX
    if _MUTEX:
        kernel32.CloseHandle(_MUTEX)
        _MUTEX = None
    entry = INSTALL_DIR / "agent" / "tray.py"
    try:
        subprocess.Popen([sys.executable, "-E", "-s", str(entry)], cwd=str(entry.parent), close_fds=True,
                         creationflags=0x00000008 | 0x00000200)   # DETACHED_PROCESS | NEW_PROCESS_GROUP
    except OSError:
        _log_error()


def main() -> int:
    global _MUTEX
    if os.name != "nt":
        print("Windows에서만 실행할 수 있습니다.")
        return 2
    # 사용자 세션마다 하나만 실행
    # 업데이트 후 재시작할 때는 이전 트레이가 뮤텍스를 놓을 때까지 잠시 기다립니다
    import time
    for _ in range(10):
        _MUTEX = kernel32.CreateMutexW(None, False, "Local\\SecurePCTray")
        if ctypes.get_last_error() != ERROR_ALREADY_EXISTS:
            break
        kernel32.CloseHandle(_MUTEX)
        _MUTEX = None
        time.sleep(0.5)
    else:
        return 0
    try:
        Tray().run()
    except Exception:
        _log_error()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
