"""Windows 시스템 정보 수집기.

PowerShell, 레지스트리, secedit 으로 정보를 읽기만 합니다. 시스템 설정은 바꾸지 않습니다.
"""
from __future__ import annotations

import ctypes
import json
import locale
import os
import re
import subprocess
import tempfile
import threading
import urllib.request

IS_WINDOWS = os.name == "nt"
if IS_WINDOWS:
    import winreg

PS_PREFIX = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
)


class CollectorError(Exception):
    """정보 수집에 실패했을 때 발생합니다."""


def _system_root() -> str:
    return os.environ.get("SystemRoot", r"C:\Windows")


def _powershell_path() -> str:
    # 32비트 Python이 64비트 Windows에서 돌면 System32가 SysWOW64로 리디렉션되어
    # Get-LocalUser 같은 64비트 전용 cmdlet을 못 쓰게 됩니다. Sysnative로 우회합니다.
    root = _system_root()
    sysnative = os.path.join(root, "Sysnative", "WindowsPowerShell", "v1.0", "powershell.exe")
    if os.path.exists(sysnative):
        return sysnative
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", locale.getpreferredencoding(False), "cp949"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def _error_message(text: str) -> str:
    text = text.strip()
    if text.startswith("#< CLIXML"):
        parts = re.findall(r'<S S="Error">(.*?)</S>', text, re.S)
        text = "".join(parts).replace("_x000D__x000A_", "\n")
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:300]
    return ""


class Collector:
    """실제 Windows 시스템에서 정보를 수집합니다."""

    def __init__(self, timeout: int = 90, offline: bool = False):
        if not IS_WINDOWS:
            raise CollectorError("이 에이전트는 Windows에서만 실행할 수 있습니다.")
        self.timeout = timeout
        self.offline = offline
        self._ps_exe = _powershell_path()
        self._cache: dict = {}
        self._lock = threading.Lock()
        # (루트 키, 경로 접두어). SYSTEM으로 실행되면 HKCU를 로그인한 사용자의 HKEY_USERS\<SID>로 바꿉니다.
        self._hives = {"HKLM": (winreg.HKEY_LOCAL_MACHINE, ""), "HKCU": (winreg.HKEY_CURRENT_USER, "")}
        self.hkcu_user = os.environ.get("USERNAME", "")
        self.hkcu_available = True
        if self.is_system():
            self._map_console_user()

    def is_system(self) -> bool:
        return os.environ.get("USERNAME", "").endswith("$")

    def _map_console_user(self):
        """작업 스케줄러(SYSTEM)로 실행될 때 콘솔에 로그인한 사용자의 레지스트리를 읽습니다."""
        self.hkcu_available, self.hkcu_user = False, ""
        try:
            out = self.powershell(
                "$u=(Get-CimInstance Win32_ComputerSystem).UserName; if ($u) { $u + '|' + "
                "(New-Object System.Security.Principal.NTAccount($u)).Translate("
                "[System.Security.Principal.SecurityIdentifier]).Value }")
        except CollectorError:
            return
        if "|" not in out:
            return
        user, sid = out.strip().split("|", 1)
        try:
            winreg.OpenKey(winreg.HKEY_USERS, sid).Close()
        except OSError:
            return
        self._hives["HKCU"] = (winreg.HKEY_USERS, sid + "\\")
        self.hkcu_user, self.hkcu_available = user, True

    # ---------------------------------------------------------------- 공통
    def is_admin(self) -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                args,
                capture_output=True,
                timeout=self.timeout,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except subprocess.TimeoutExpired:
            raise CollectorError(f"시간 초과 ({self.timeout}초)") from None
        except OSError as e:
            raise CollectorError(f"실행 실패: {e}") from None

    def _cached(self, key, fn):
        with self._lock:
            if key in self._cache:
                value = self._cache[key]
                if isinstance(value, Exception):
                    raise value
                return value
        try:
            value = fn()
        except CollectorError as e:
            with self._lock:
                self._cache[key] = e
            raise
        with self._lock:
            self._cache[key] = value
        return value

    # ---------------------------------------------------------- PowerShell
    def powershell(self, script: str) -> str:
        p = self._run([
            self._ps_exe, "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", PS_PREFIX + script,
        ])
        if p.returncode != 0:
            msg = _error_message(_decode(p.stderr)) or _error_message(_decode(p.stdout))
            raise CollectorError(msg or f"PowerShell 종료 코드 {p.returncode}")
        return _decode(p.stdout).strip()

    def ps(self, name: str, script: str) -> list:
        """스크립트 결과를 JSON 객체의 리스트로 돌려줍니다. name은 캐시 키입니다."""
        def run():
            wrapped = (
                f"$__r = @(& {{ {script} }}); "
                "ConvertTo-Json -InputObject $__r -Depth 6 -Compress"
            )
            out = self.powershell(wrapped)
            if not out:
                return []
            try:
                data = json.loads(out)
            except json.JSONDecodeError as e:
                raise CollectorError(f"PowerShell 출력 해석 실패: {e}") from None
            if data is None:
                return []
            if not isinstance(data, list):
                data = [data]
            return [x for x in data if x is not None]

        return self._cached(("ps", name), run)

    # ------------------------------------------------------------ 레지스트리
    def reg(self, hive: str, path: str, name: str, default=None):
        root, prefix = self._hives[hive]
        if hive == "HKCU" and not self.hkcu_available:
            return default
        try:
            with winreg.OpenKey(root, prefix + path, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return winreg.QueryValueEx(k, name)[0]
        except OSError:
            return default

    def installed_software(self) -> list[dict]:
        return self._cached("software", self._installed_software)

    def _installed_software(self) -> list[dict]:
        base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        views = [
            ("HKLM", winreg.KEY_WOW64_64KEY),
            ("HKLM", winreg.KEY_WOW64_32KEY),
            ("HKCU", 0),
        ]
        found: dict[tuple, dict] = {}
        for hive, view in views:
            if hive == "HKCU" and not self.hkcu_available:
                continue
            hroot, prefix = self._hives[hive]
            try:
                root = winreg.OpenKey(hroot, prefix + base, 0, winreg.KEY_READ | view)
            except OSError:
                continue
            with root:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(root, sub, 0, winreg.KEY_READ | view) as k:
                            vals = {}
                            for field in ("DisplayName", "DisplayVersion", "Publisher",
                                          "InstallDate", "SystemComponent", "ParentKeyName"):
                                try:
                                    vals[field] = winreg.QueryValueEx(k, field)[0]
                                except OSError:
                                    pass
                    except OSError:
                        continue
                    name = str(vals.get("DisplayName") or "").strip()
                    if not name or vals.get("SystemComponent") == 1 or vals.get("ParentKeyName"):
                        continue
                    version = str(vals.get("DisplayVersion") or "").strip()
                    found.setdefault((name.lower(), version), {
                        "name": name,
                        "version": version,
                        "publisher": str(vals.get("Publisher") or "").strip(),
                        "install_date": str(vals.get("InstallDate") or "").strip(),
                    })
        return sorted(found.values(), key=lambda s: s["name"].lower())

    # ---------------------------------------------------------------- .NET
    def dotnet_runtimes(self) -> list[dict]:
        return self._cached("dotnet", self._dotnet_runtimes)

    def _dotnet_runtimes(self) -> list[dict]:
        """.NET(Core) 공유 런타임 목록. dotnet CLI 없이 설치 폴더를 직접 읽습니다."""
        roots = {}
        for env, arch in (("ProgramFiles", "x64"), ("ProgramFiles(x86)", "x86")):
            if os.environ.get(env):
                roots[os.path.join(os.environ[env], "dotnet")] = arch
        for arch in ("x64", "x86", "arm64"):
            loc = self.reg("HKLM", rf"SOFTWARE\dotnet\Setup\InstalledVersions\{arch}", "InstallLocation")
            if loc:
                roots.setdefault(os.path.normpath(loc), arch)
        if os.environ.get("DOTNET_ROOT"):
            roots.setdefault(os.environ["DOTNET_ROOT"], "custom")
        found = {}
        for root, arch in roots.items():
            shared = os.path.join(root, "shared")
            try:
                products = os.listdir(shared)
            except OSError:
                continue
            for product in products:
                try:
                    versions = os.listdir(os.path.join(shared, product))
                except OSError:
                    continue
                for v in versions:
                    if re.match(r"^\d+\.\d+\.\d+", v):
                        found[(product, v, arch)] = {"product": product, "version": v, "arch": arch,
                                                     "path": os.path.join(shared, product, v)}
        return sorted(found.values(), key=lambda r: (r["product"], r["arch"], r["version"]))

    def fetch_json(self, url: str, timeout: int = 20):
        """공개 JSON을 내려받습니다 (.NET 릴리스 정보). --offline이면 CollectorError."""
        if self.offline:
            raise CollectorError("오프라인 모드")

        def get():
            req = urllib.request.Request(url, headers={"User-Agent": "WinSecAgent"})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return json.loads(r.read().decode("utf-8-sig"))
            except Exception as e:
                raise CollectorError(f"다운로드 실패 ({url}): {e}") from None

        return self._cached(("url", url), get)

    # ------------------------------------------------------------- secedit
    def secedit(self) -> dict:
        """로컬 보안 정책의 [System Access] 섹션 (관리자 권한 필요)."""
        return self._cached("secedit", self._secedit)

    def _secedit(self) -> dict:
        exe = os.path.join(_system_root(), "System32", "secedit.exe")
        fd, path = tempfile.mkstemp(suffix=".inf")
        os.close(fd)
        try:
            p = self._run([exe, "/export", "/cfg", path, "/areas", "SECURITYPOLICY", "/quiet"])
            if p.returncode != 0:
                raise CollectorError("secedit 실행 실패 (관리자 권한이 필요합니다)")
            text = None
            for enc in ("utf-16", "utf-8-sig", "cp949"):
                try:
                    with open(path, encoding=enc) as f:
                        text = f.read()
                    break
                except (UnicodeError, OSError):
                    continue
            if text is None:
                raise CollectorError("secedit 결과 파일을 읽을 수 없습니다")
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

        section, out = None, {}
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
            elif section == "System Access" and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"')
        if not out:
            raise CollectorError("secedit 결과에 계정 정책이 없습니다")
        return out
