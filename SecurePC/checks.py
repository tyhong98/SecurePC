"""보안 진단 항목 정의.

각 항목은 수집기(c)를 받아 Finding(상태, 설명, 데이터)을 돌려주는 함수입니다.
새 항목은 @check 데코레이터를 붙인 함수를 추가하면 자동으로 실행됩니다.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import date, datetime
from typing import Any, Callable

PASS, WARN, FAIL, NA, ERROR = "PASS", "WARN", "FAIL", "NA", "ERROR"
ACCEPTED = "ACCEPTED"   # 위험 수용: status 값이 아니라 summary["counts"]의 별도 키로만 씁니다
STATUS_LABEL = {PASS: "양호", WARN: "주의", FAIL: "취약", NA: "해당 없음", ERROR: "점검 불가"}
SEVERITY_LABEL = {"high": "상", "medium": "중", "low": "하"}
SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}

HKLM, HKCU = "HKLM", "HKCU"
NT_CV = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
POL_SYSTEM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
POL_EXPLORER = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
TS_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_TCP = TS_KEY + r"\WinStations\RDP-Tcp"
DESKTOP = r"Control Panel\Desktop"
DESKTOP_POL = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop"
SMARTSCREEN_POL = r"SOFTWARE\Policies\Microsoft\Windows\System"
EXPLORER = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
AUTOPLAY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers"


def today() -> date:  # 테스트에서 교체할 수 있도록 함수로 둡니다
    return date.today()


@dataclass
class Finding:
    status: str
    detail: str
    data: Any = None


@dataclass
class CheckDef:
    id: str
    category: str
    title: str
    severity: str
    remediation: str
    needs_admin: bool
    func: Callable


@dataclass
class Result:
    id: str
    category: str
    title: str
    severity: str
    status: str
    detail: str
    remediation: str
    data: Any = None
    # 관리자가 승인한 위험 수용 {"id", "until", "by", "note"}. 원래 status(FAIL/WARN)는 그대로 둡니다.
    accepted: dict | None = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status_label"] = STATUS_LABEL[self.status]
        d["severity_label"] = SEVERITY_LABEL[self.severity]
        return d


CHECKS: list[CheckDef] = []


def check(id, category, title, severity, remediation, needs_admin=False):
    def deco(fn):
        CHECKS.append(CheckDef(id, category, title, severity, remediation, needs_admin, fn))
        return fn
    return deco


def run_check(cd: CheckDef, c, is_admin: bool) -> Result:
    try:
        f = cd.func(c)
    except Exception as e:  # 한 항목의 실패가 전체 진단을 멈추지 않도록
        if cd.needs_admin and not is_admin:
            f = Finding(ERROR, "관리자 권한이 필요한 항목입니다. 관리자 권한으로 다시 실행하세요.")
        else:
            f = Finding(ERROR, f"점검 중 오류: {e}")
    return Result(cd.id, cd.category, cd.title, cd.severity, f.status, f.detail,
                  cd.remediation, f.data)


def _int(v, default=None):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "on", "yes")


def _version(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s or "")[:4])


# ===================================================================== 계정
@check("ACC-01", "계정 관리", "Guest 계정 비활성화", "high",
       "설정 > 컴퓨터 관리 > 로컬 사용자 및 그룹 > 사용자 > Guest > '계정 사용 안 함' 체크\n"
       "또는 관리자 PowerShell: Disable-LocalUser -SID (Get-LocalUser | ? {$_.SID -like '*-501'}).SID")
def acc_guest(c):
    rows = c.ps("guest", "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } "
                         "| Select-Object Name,Enabled")
    if not rows:
        return Finding(NA, "Guest 계정이 없습니다.")
    g = rows[0]
    if g.get("Enabled"):
        return Finding(FAIL, f"Guest 계정('{g.get('Name')}')이 활성화되어 있습니다.")
    return Finding(PASS, f"Guest 계정('{g.get('Name')}')이 비활성화되어 있습니다.")


@check("ACC-02", "계정 관리", "기본 Administrator 계정 관리", "medium",
       "별도의 관리자 계정을 사용하고 기본 Administrator 계정은 비활성화하세요.\n"
       "관리자 PowerShell: Disable-LocalUser -Name Administrator\n"
       "사용해야 한다면 계정 이름을 바꾸고 강한 비밀번호를 설정하세요.")
def acc_admin(c):
    rows = c.ps("admin_account", "Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } "
                                 "| Select-Object Name,Enabled")
    if not rows:
        return Finding(NA, "기본 관리자 계정을 찾을 수 없습니다.")
    a = rows[0]
    name = str(a.get("Name") or "")
    if not a.get("Enabled"):
        return Finding(PASS, f"기본 관리자 계정('{name}')이 비활성화되어 있습니다.")
    if name.lower() == "administrator":
        return Finding(FAIL, "기본 관리자 계정이 'Administrator' 이름 그대로 활성화되어 있어 "
                             "무차별 대입 공격 대상이 되기 쉽습니다.")
    return Finding(WARN, f"기본 관리자 계정이 활성화되어 있습니다 (이름 변경됨: '{name}').")


@check("ACC-03", "계정 관리", "관리자 그룹 구성원 최소화", "medium",
       "컴퓨터 관리 > 로컬 사용자 및 그룹 > 그룹 > Administrators 에서 불필요한 계정을 제거하세요.\n"
       "일상 업무는 표준 사용자 계정으로 하는 것이 안전합니다.")
def acc_admin_members(c):
    script = (
        "try { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop "
        "| ForEach-Object { [pscustomobject]@{Name=[string]$_.Name} } } "
        "catch { $n=(New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))"
        ".Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]; "
        "([ADSI]\"WinNT://./$n,group\").psbase.Invoke('Members') | ForEach-Object { "
        "[pscustomobject]@{Name=[string]$_.GetType().InvokeMember('Name','GetProperty',$null,$_,$null)} } }"
    )
    rows = c.ps("admin_members", script)
    names = [str(r.get("Name")) for r in rows]
    data = [{"구성원": n} for n in names]
    if len(names) > 3:
        return Finding(WARN, f"관리자 그룹 구성원이 {len(names)}명입니다. 필요한 계정인지 확인하세요.", data)
    return Finding(PASS, f"관리자 그룹 구성원 {len(names)}명: " + ", ".join(names), data)


_PW_REMEDY = ("secpol.msc > 계정 정책 > 암호 정책 / 계정 잠금 정책에서 설정하세요 "
              "(Home 에디션은 'net accounts' 명령 사용).\n"
              "참고: 로컬 정책은 로컬 계정에만 적용되며, Microsoft 계정은 온라인 계정 정책을 따릅니다.")


@check("ACC-04", "계정 관리", "최소 암호 길이 8자 이상", "high",
       "최소 암호 길이를 8자 이상(권장 12자 이상)으로 설정하세요.\n"
       "관리자 명령: net accounts /minpwlen:12\n" + _PW_REMEDY, needs_admin=True)
def acc_pw_len(c):
    v = _int(c.secedit().get("MinimumPasswordLength"), 0)
    if v >= 8:
        return Finding(PASS, f"최소 암호 길이: {v}자")
    return Finding(FAIL, f"최소 암호 길이가 {v}자로 설정되어 있습니다." if v else
                   "최소 암호 길이 제한이 없습니다 (0자).")


@check("ACC-05", "계정 관리", "암호 복잡성 사용", "medium",
       "'암호는 복잡성을 만족해야 함' 정책을 '사용'으로 설정하세요.\n" + _PW_REMEDY,
       needs_admin=True)
def acc_pw_complexity(c):
    v = _int(c.secedit().get("PasswordComplexity"), 0)
    if v == 1:
        return Finding(PASS, "암호 복잡성 정책이 사용 중입니다.")
    return Finding(FAIL, "암호 복잡성 정책이 사용 안 함으로 설정되어 있습니다.")


@check("ACC-06", "계정 관리", "계정 잠금 임계값 설정", "high",
       "로그인 실패 시 계정 잠금 임계값을 10회 이하(KISA 기준 5회 이하)로 설정하세요.\n"
       "관리자 명령: net accounts /lockoutthreshold:5\n" + _PW_REMEDY, needs_admin=True)
def acc_lockout(c):
    v = _int(c.secedit().get("LockoutBadCount"), 0)
    if v == 0:
        return Finding(FAIL, "계정 잠금이 설정되지 않아 암호를 무제한으로 시도할 수 있습니다.")
    if v <= 10:
        return Finding(PASS, f"로그인 {v}회 실패 시 계정이 잠깁니다.")
    return Finding(WARN, f"계정 잠금 임계값이 {v}회로 높습니다.")


@check("ACC-07", "계정 관리", "최대 암호 사용 기간", "low",
       "조직 정책에 따라 최대 암호 사용 기간을 90일 이하로 설정하세요.\n"
       "참고: NIST SP 800-63B는 정기 변경보다 유출 시 변경과 긴 암호를 권장하므로, "
       "개인 PC에서는 강한 암호 + MFA가 더 중요합니다.\n" + _PW_REMEDY, needs_admin=True)
def acc_pw_age(c):
    v = _int(c.secedit().get("MaximumPasswordAge"), -1)
    if 1 <= v <= 90:
        return Finding(PASS, f"최대 암호 사용 기간: {v}일")
    if v <= 0:
        return Finding(WARN, "암호 만료 기간이 설정되어 있지 않습니다.")
    return Finding(WARN, f"최대 암호 사용 기간이 {v}일입니다.")


# ================================================================= 패치 관리
@check("UPD-01", "패치 관리", "최신 보안 업데이트 설치", "high",
       "설정 > Windows 업데이트 > '업데이트 확인'을 눌러 최신 누적 업데이트를 설치하세요.\n"
       "Microsoft는 매월 둘째 주 화요일(한국 시간 수요일)에 보안 업데이트를 배포합니다.")
def upd_hotfix(c):
    rows = c.ps("hotfix",
                "Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending "
                "| Select-Object -First 5 HotFixID,Description,"
                "@{n='Date';e={$_.InstalledOn.ToString('yyyy-MM-dd')}}")
    if not rows:
        return Finding(WARN, "설치 날짜가 기록된 업데이트를 찾지 못했습니다.")
    latest = rows[0]
    d = datetime.strptime(latest["Date"], "%Y-%m-%d").date()
    days = (today() - d).days
    data = [{"KB": r.get("HotFixID"), "종류": r.get("Description"), "설치일": r.get("Date")}
            for r in rows]
    msg = f"마지막 업데이트: {latest.get('HotFixID')} ({latest['Date']}, {days}일 전)"
    if days <= 35:
        return Finding(PASS, msg, data)
    if days <= 60:
        return Finding(WARN, msg + " — 최근 월간 업데이트가 누락되었을 수 있습니다.", data)
    return Finding(FAIL, msg + " — 2개월 이상 보안 업데이트가 설치되지 않았습니다.", data)


# 빌드 번호: (이름, Home/Pro 지원 종료일, Enterprise/Education 지원 종료일)
WIN_LIFECYCLE = {
    19044: ("Windows 10 21H2", "2023-06-13", "2024-06-11"),
    19045: ("Windows 10 22H2", "2025-10-14", "2025-10-14"),
    22000: ("Windows 11 21H2", "2023-10-10", "2024-10-08"),
    22621: ("Windows 11 22H2", "2024-10-08", "2025-10-14"),
    22631: ("Windows 11 23H2", "2025-11-11", "2026-11-10"),
    26100: ("Windows 11 24H2", "2026-10-13", "2027-10-12"),
    26200: ("Windows 11 25H2", "2027-10-12", "2028-10-10"),
}
WIN_LTSC = {
    17763: ("Windows 10 LTSC 2019", "2029-01-09"),
    19044: ("Windows 10 LTSC 2021", "2027-01-12"),
    26100: ("Windows 11 LTSC 2024", "2029-10-09"),
}
ENTERPRISE_EDITIONS = {"Enterprise", "EnterpriseN", "Education", "EducationN",
                       "IoTEnterprise", "EnterpriseG"}


@check("UPD-02", "패치 관리", "지원되는 Windows 버전 사용", "high",
       "설정 > Windows 업데이트에서 최신 기능 업데이트(버전)로 업그레이드하세요.\n"
       "Windows 10은 2025년 10월 일반 지원이 끝났으므로 Windows 11로 업그레이드하거나 ESU에 가입하세요.")
def upd_os_support(c):
    build = _int(c.reg(HKLM, NT_CV, "CurrentBuildNumber"), 0)
    edition = str(c.reg(HKLM, NT_CV, "EditionID") or "")
    display = str(c.reg(HKLM, NT_CV, "DisplayVersion") or "")
    if not build:
        return Finding(ERROR, "Windows 빌드 번호를 읽을 수 없습니다.")
    if edition.startswith(("EnterpriseS", "IoTEnterpriseS")) and build in WIN_LTSC:
        name, eol = WIN_LTSC[build]
    elif build in WIN_LIFECYCLE:
        name, hp, ent = WIN_LIFECYCLE[build]
        eol = ent if edition in ENTERPRISE_EDITIONS else hp
    elif build > max(WIN_LIFECYCLE):
        return Finding(PASS, f"빌드 {build} ({display}) — 수명 주기 표보다 최신 빌드입니다.")
    else:
        return Finding(FAIL, f"빌드 {build} ({edition})는 지원이 종료된 오래된 버전입니다.")

    eol_d = date.fromisoformat(eol)
    days = (eol_d - today()).days
    label = f"{name} {edition} (빌드 {build})"
    if days < 0:
        msg = f"{label}: 보안 업데이트 지원이 {eol}에 종료되었습니다."
        if build < 22000:
            msg += " (ESU에 가입한 경우 업데이트를 계속 받을 수 있습니다.)"
        return Finding(FAIL, msg)
    if days <= 90:
        return Finding(WARN, f"{label}: 지원 종료일({eol})까지 {days}일 남았습니다.")
    return Finding(PASS, f"{label}: {eol}까지 지원됩니다.")


# ================================================================= 보안 기능
def _av_state(state) -> tuple[bool, bool]:
    s = _int(state, 0)
    return bool((s >> 12) & 1), not bool((s >> 4) & 1)  # (사용 중, 엔진/패턴 최신)


@check("SEC-01", "보안 기능", "백신(안티바이러스) 실시간 보호", "high",
       "Windows 보안 > 바이러스 및 위협 방지 > '실시간 보호'를 켜거나, 사용 중인 백신을 활성화하세요.")
def sec_av(c):
    try:
        rows = c.ps("av_products",
                    "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
                    "| Select-Object displayName,productState")
    except Exception:
        rows = None
    if rows:
        data, active, outdated = [], [], []
        for r in rows:
            on, fresh = _av_state(r.get("productState"))
            name = r.get("displayName")
            data.append({"제품": name, "상태": "사용" if on else "꺼짐",
                         "패턴": "최신" if fresh else "오래됨"})
            if on:
                (active if fresh else outdated).append(name)
        if active:
            return Finding(PASS, "실시간 보호 중: " + ", ".join(active), data)
        if outdated:
            return Finding(WARN, "백신이 켜져 있으나 패턴이 오래되었습니다: " + ", ".join(outdated), data)
        return Finding(FAIL, "켜져 있는 백신이 없습니다.", data)

    # SecurityCenter2가 없는 환경(예: Windows Server)은 Defender 상태로 판단
    d = c.ps("defender", _DEFENDER_Q)
    if d and d[0].get("RealTimeProtectionEnabled"):
        return Finding(PASS, "Microsoft Defender 실시간 보호가 켜져 있습니다.")
    return Finding(FAIL, "실시간 보호가 켜진 백신을 찾지 못했습니다.")


_DEFENDER_Q = ("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
               "RealTimeProtectionEnabled,AntivirusSignatureAge,IsTamperProtected,"
               "@{n='AMRunningMode';e={[string]$_.AMRunningMode}}")


@check("SEC-02", "보안 기능", "Microsoft Defender 패턴 및 변조 방지", "medium",
       "Windows 보안 > 바이러스 및 위협 방지 > '보호 업데이트'로 패턴을 갱신하고, "
       "'설정 관리'에서 '변조 방지'를 켜세요.")
def sec_defender(c):
    try:
        rows = c.ps("defender", _DEFENDER_Q)
    except Exception:
        return Finding(NA, "Microsoft Defender 정보를 가져올 수 없습니다 (다른 백신 사용 중일 수 있음).")
    if not rows:
        return Finding(NA, "Microsoft Defender 정보가 없습니다.")
    d = rows[0]
    mode = str(d.get("AMRunningMode") or "")
    if not d.get("AntivirusEnabled") or mode.lower().startswith(("passive", "sxs", "edr")):
        return Finding(NA, f"Defender가 주 백신이 아닙니다 (모드: {mode or '비활성'}).")
    problems = []
    if not d.get("RealTimeProtectionEnabled"):
        problems.append("실시간 보호 꺼짐")
    age = _int(d.get("AntivirusSignatureAge"), 0)
    if age > 7:
        problems.append(f"패턴 {age}일 경과")
    if d.get("IsTamperProtected") is False:
        problems.append("변조 방지 꺼짐")
    if not problems:
        return Finding(PASS, f"Defender 정상 (패턴 {age}일 전 갱신, 변조 방지 켜짐).")
    status = FAIL if "실시간 보호 꺼짐" in problems else WARN
    return Finding(status, "Defender 문제: " + ", ".join(problems))


@check("SEC-03", "보안 기능", "방화벽 사용", "high",
       "Windows 보안 > 방화벽 및 네트워크 보호에서 도메인/개인/공용 네트워크 방화벽을 모두 켜세요.\n"
       "V3, 알약 등 타사 보안 제품의 방화벽을 쓴다면 그 제품에서 방화벽(네트워크 보호)을 켜세요.\n"
       "관리자 PowerShell: Set-NetFirewallProfile -All -Enabled True")
def sec_firewall(c):
    rows = c.ps("firewall", "Get-NetFirewallProfile | Select-Object Name,"
                            "@{n='Enabled';e={[string]$_.Enabled}}")
    if not rows:
        return Finding(ERROR, "방화벽 프로필 정보를 가져올 수 없습니다.")
    off = [r["Name"] for r in rows if not _truthy(r.get("Enabled"))]
    data = [{"프로필": r["Name"], "상태": "켜짐" if _truthy(r.get("Enabled")) else "꺼짐"} for r in rows]
    if off:
        # V3, 알약 등 타사 보안 제품의 방화벽이 Windows 방화벽을 대신하는 경우
        try:
            products = c.ps("fw_products",
                            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct "
                            "| Select-Object displayName,productState")
        except Exception:
            products = []
        active = [p.get("displayName") for p in products if _av_state(p.get("productState"))[0]]
        for p in products:
            data.append({"프로필": f"타사: {p.get('displayName')}",
                         "상태": "켜짐" if _av_state(p.get("productState"))[0] else "꺼짐"})
        if active:
            return Finding(PASS, "Windows 방화벽은 꺼져 있지만 타사 방화벽이 동작 중입니다: "
                           + ", ".join(active), data)
        return Finding(FAIL, "방화벽이 꺼진 프로필: " + ", ".join(off), data)
    return Finding(PASS, "모든 방화벽 프로필이 켜져 있습니다.", data)


@check("SEC-04", "보안 기능", "사용자 계정 컨트롤(UAC) 사용", "high",
       "제어판 > 사용자 계정 > '사용자 계정 컨트롤 설정 변경'에서 기본값(위에서 두 번째) 이상으로 설정하세요.")
def sec_uac(c):
    lua = _int(c.reg(HKLM, POL_SYSTEM, "EnableLUA"), 1)
    consent = _int(c.reg(HKLM, POL_SYSTEM, "ConsentPromptBehaviorAdmin"), 5)
    secure = _int(c.reg(HKLM, POL_SYSTEM, "PromptOnSecureDesktop"), 1)
    if lua == 0:
        return Finding(FAIL, "UAC가 완전히 꺼져 있습니다 (EnableLUA=0).")
    if consent == 0:
        return Finding(FAIL, "관리자 권한 상승 시 확인 없이 자동 승인됩니다 (알림 안 함).")
    if secure == 0:
        return Finding(WARN, "UAC 확인 창이 보안 데스크톱에 표시되지 않습니다.")
    return Finding(PASS, "UAC가 켜져 있고 권한 상승 시 확인을 요청합니다.")


@check("SEC-05", "보안 기능", "시스템 드라이브 암호화(BitLocker)", "medium",
       "설정 > 개인 정보 및 보안 > 장치 암호화 또는 제어판 > BitLocker 드라이브 암호화에서 켜세요.\n"
       "복구 키는 Microsoft 계정이나 안전한 곳에 꼭 보관하세요.", needs_admin=True)
def sec_bitlocker(c):
    script = (
        "try { Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop | Select-Object "
        "@{n='Protection';e={[string]$_.ProtectionStatus}},@{n='Volume';e={[string]$_.VolumeStatus}},"
        "EncryptionPercentage } catch [System.Management.Automation.CommandNotFoundException] { "
        "Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption "
        "-ClassName Win32_EncryptableVolume -Filter \"DriveLetter='$env:SystemDrive'\" | "
        "Select-Object @{n='Protection';e={[string]$_.ProtectionStatus}} }"
    )
    rows = c.ps("bitlocker", script)
    if not rows:
        return Finding(FAIL, "시스템 드라이브 암호화 정보를 찾을 수 없습니다 (암호화되지 않았을 수 있음).")
    p = str(rows[0].get("Protection") or "")
    if p in ("On", "1"):
        return Finding(PASS, "시스템 드라이브가 BitLocker로 보호되고 있습니다.")
    vol = rows[0].get("Volume")
    extra = f" (볼륨 상태: {vol})" if vol else ""
    return Finding(FAIL, "시스템 드라이브가 암호화되어 있지 않거나 보호가 일시 중단되었습니다." + extra)


@check("SEC-06", "보안 기능", "SmartScreen 사용", "low",
       "Windows 보안 > 앱 및 브라우저 컨트롤 > '평판 기반 보호'에서 '앱 및 파일 확인'을 켜세요.")
def sec_smartscreen(c):
    pol = c.reg(HKLM, SMARTSCREEN_POL, "EnableSmartScreen")
    if pol is not None and _int(pol) == 0:
        return Finding(FAIL, "그룹 정책으로 SmartScreen이 꺼져 있습니다.")
    val = c.reg(HKLM, EXPLORER, "SmartScreenEnabled")
    if val is not None and str(val).lower() == "off":
        return Finding(FAIL, "SmartScreen(앱 및 파일 확인)이 꺼져 있습니다.")
    return Finding(PASS, "SmartScreen이 켜져 있습니다.")


@check("SEC-07", "보안 기능", "보안 부팅(Secure Boot)", "medium",
       "PC의 UEFI(BIOS) 설정에서 Secure Boot를 켜세요. 레거시 BIOS(CSM) 모드라면 UEFI 모드 전환이 필요합니다.",
       needs_admin=True)
def sec_secureboot(c):
    rows = c.ps("secureboot",
                "try { $v = Confirm-SecureBootUEFI; [pscustomobject]@{State=$(if ($v) {'On'} else {'Off'})} } "
                "catch [System.PlatformNotSupportedException] { [pscustomobject]@{State='Unsupported'} }")
    state = rows[0].get("State") if rows else None
    if state == "On":
        return Finding(PASS, "Secure Boot가 켜져 있습니다.")
    if state == "Off":
        return Finding(FAIL, "Secure Boot가 꺼져 있습니다.")
    return Finding(WARN, "레거시 BIOS 모드라 Secure Boot를 지원하지 않습니다.")


# =================================================================== 네트워크
@check("NET-01", "네트워크", "SMBv1 프로토콜 비활성화", "high",
       "관리자 PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n"
       "또는 'Windows 기능 켜기/끄기'에서 'SMB 1.0/CIFS 파일 공유 지원'을 해제하세요.",
       needs_admin=True)
def net_smb1(c):
    rows = c.ps("smb1", "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol")
    if rows and rows[0].get("EnableSMB1Protocol"):
        return Finding(FAIL, "SMBv1이 켜져 있습니다 (WannaCry 등 웜 공격에 악용).")
    return Finding(PASS, "SMBv1이 꺼져 있습니다.")


@check("NET-02", "네트워크", "원격 데스크톱(RDP) 보안", "high",
       "사용하지 않으면 설정 > 시스템 > 원격 데스크톱을 끄세요.\n"
       "사용해야 한다면 '네트워크 수준 인증(NLA)'을 켜고, 외부 공개 대신 VPN을 통해 접속하세요.")
def net_rdp(c):
    deny = _int(c.reg(HKLM, TS_KEY, "fDenyTSConnections"), 1)
    if deny == 1:
        return Finding(PASS, "원격 데스크톱이 꺼져 있습니다.")
    nla = _int(c.reg(HKLM, RDP_TCP, "UserAuthentication"), 0)
    if nla == 1:
        return Finding(WARN, "원격 데스크톱이 켜져 있습니다 (NLA 사용). 꼭 필요한지 확인하세요.")
    return Finding(FAIL, "원격 데스크톱이 NLA 없이 켜져 있습니다.")


RISKY_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 69: "TFTP", 1433: "MS SQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5901: "VNC", 5985: "WinRM",
    5986: "WinRM(HTTPS)", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB",
}


@check("NET-03", "네트워크", "외부 노출 서비스 포트", "medium",
       "사용하지 않는 서비스는 중지하고(services.msc), 필요한 서비스는 방화벽에서 접근 대상을 제한하세요.\n"
       "개발용 DB 등은 127.0.0.1에만 바인딩하는 것이 안전합니다.")
def net_ports(c):
    rows = c.ps("listen_ports",
                "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess,"
                "@{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}")
    seen, data, risky = set(), [], []
    for r in rows:
        addr = str(r.get("LocalAddress") or "")
        if addr == "::1" or addr.startswith("127."):
            continue
        port = _int(r.get("LocalPort"), 0)
        proc = r.get("Process") or f"PID {r.get('OwningProcess')}"
        if (port, proc) in seen:
            continue
        seen.add((port, proc))
        svc = RISKY_PORTS.get(port, "")
        data.append({"포트": port, "주소": addr, "프로세스": proc, "위험 서비스": svc})
        if svc:
            risky.append(f"{port}/{svc}({proc})")
    data.sort(key=lambda d: d["포트"])
    if risky:
        return Finding(WARN, f"외부에서 접근 가능한 대기 포트 {len(data)}개 중 주의가 필요한 서비스: "
                             + ", ".join(risky) + "\n(방화벽이 막고 있다면 실제로는 노출되지 않습니다.)", data)
    return Finding(PASS, f"외부 대기 포트 {len(data)}개, 주의가 필요한 서비스 없음.", data)


@check("NET-04", "네트워크", "공유 폴더 관리", "medium",
       "불필요한 공유는 해제하고(fsmgmt.msc > 공유), Everyone 권한 대신 특정 사용자에게만 권한을 주세요.",
       needs_admin=True)
def net_shares(c):
    rows = c.ps("shares",
                "Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object { $s=$_; "
                "$ev=@(Get-SmbShareAccess -Name $s.Name | Where-Object { "
                "$_.AccountName -match '^(Everyone|모든 사용자)$' -and [string]$_.AccessControlType -eq 'Allow' } "
                "| ForEach-Object { [string]$_.AccessRight }); "
                "[pscustomobject]@{Name=$s.Name;Path=$s.Path;Everyone=($ev -join ',')} }")
    if not rows:
        return Finding(PASS, "사용자가 만든 공유 폴더가 없습니다.")
    data = [{"공유 이름": r.get("Name"), "경로": r.get("Path"), "Everyone 권한": r.get("Everyone") or "-"}
            for r in rows]
    wide = [r["Name"] for r in rows if re.search(r"Full|Change", str(r.get("Everyone") or ""))]
    if wide:
        return Finding(FAIL, "Everyone에게 쓰기/모든 권한이 허용된 공유: " + ", ".join(wide), data)
    return Finding(WARN, f"공유 폴더 {len(rows)}개: " + ", ".join(r["Name"] for r in rows), data)


# =================================================================== 시스템
@check("SYS-01", "시스템 설정", "화면 잠금(화면 보호기) 설정", "medium",
       "설정 > 개인 설정 > 잠금 화면 > 화면 보호기에서 대기 시간 10분 이하, "
       "'다시 시작할 때 로그온 화면 표시'를 체크하세요. 자리를 비울 때는 Win+L.")
def sys_screen_lock(c):
    if not getattr(c, "hkcu_available", True):
        return Finding(NA, "로그인한 사용자가 없어 사용자별 설정을 확인할 수 없습니다.")
    inactivity = _int(c.reg(HKLM, POL_SYSTEM, "InactivityTimeoutSecs"), 0)
    if 0 < inactivity <= 900:
        return Finding(PASS, f"정책으로 {inactivity // 60}분 비활성 시 자동 잠금됩니다.")

    def val(name):
        v = c.reg(HKCU, DESKTOP_POL, name)
        return v if v is not None else c.reg(HKCU, DESKTOP, name)

    active = _int(val("ScreenSaveActive"), 0) == 1
    secure = _int(val("ScreenSaverIsSecure"), 0) == 1
    timeout = _int(val("ScreenSaveTimeOut"), 0)
    if active and secure and 0 < timeout <= 600:
        return Finding(PASS, f"화면 보호기 {timeout // 60}분 후 실행, 해제 시 암호 필요.")
    problems = []
    if not active:
        problems.append("화면 보호기 사용 안 함")
    if not secure:
        problems.append("해제 시 암호 요구 안 함")
    if active and timeout > 600:
        problems.append(f"대기 시간 {timeout // 60}분")
    return Finding(WARN, "자동 화면 잠금이 충분하지 않습니다: " + ", ".join(problems))


@check("SYS-02", "시스템 설정", "이동식 미디어 자동 실행 차단", "low",
       "설정 > Bluetooth 및 장치 > 자동 실행에서 '모든 미디어 및 장치에 자동 실행 사용'을 끄세요.")
def sys_autorun(c):
    if not getattr(c, "hkcu_available", True):
        return Finding(NA, "로그인한 사용자가 없어 사용자별 설정을 확인할 수 없습니다.")
    for hive in (HKLM, HKCU):
        if _int(c.reg(hive, POL_EXPLORER, "NoDriveTypeAutoRun"), 0) == 255:
            return Finding(PASS, "정책으로 모든 드라이브의 자동 실행이 차단되어 있습니다.")
    if _int(c.reg(HKCU, AUTOPLAY, "DisableAutoplay"), 0) == 1:
        return Finding(PASS, "자동 실행이 꺼져 있습니다.")
    return Finding(WARN, "USB 등 이동식 미디어 자동 실행이 켜져 있습니다.")


EOL_SOFTWARE = [
    (r"Adobe Flash Player", "2020년 12월 지원 종료"),
    (r"Microsoft Silverlight", "2021년 10월 지원 종료"),
    (r"QuickTime", "Windows용 지원 종료"),
    (r"^Python 2\.", "2020년 1월 지원 종료"),
    (r"Java(\(TM\))? [67] Update", "지원 종료된 Java 버전"),
    (r"Adobe Reader (8|9|X|XI)\b|Adobe Acrobat (Reader )?(2015|2017|2020)\b", "지원 종료된 Adobe 제품"),
    (r"^Microsoft Office .*\b(2007|2010|2013|2016|2019|2021)\b", "지원 종료된 Office 버전"),
]
# (이름 패턴, 최소 안전 버전, 사유)
MIN_VERSIONS = [
    (r"^WinRAR", (7, 13), "7.13 미만은 경로 조작 취약점(CVE-2025-8088) 존재"),
    (r"^7-Zip", (25, 0), "25.00 미만은 원격 코드 실행 취약점(CVE-2025-11001) 존재"),
]


@check("SYS-03", "소프트웨어", "지원 종료·취약 버전 소프트웨어", "medium",
       "표시된 프로그램을 제거하거나 최신 버전으로 업데이트하세요 (설정 > 앱 > 설치된 앱).")
def sys_software(c):
    sw = c.installed_software()
    data = []
    for s in sw:
        name, ver = s["name"], s["version"]
        reason = next((r for pat, r in EOL_SOFTWARE if re.search(pat, name, re.I)), None)
        if not reason:
            for pat, minv, r in MIN_VERSIONS:
                v = _version(ver) or _version(name)
                if re.search(pat, name, re.I) and v and v < minv:
                    reason = r
                    break
        if reason:
            data.append({"프로그램": name, "버전": ver or "-", "사유": reason})
    if data:
        return Finding(WARN, f"설치된 프로그램 {len(sw)}개 중 {len(data)}개가 지원 종료 또는 취약 버전입니다.", data)
    return Finding(PASS, f"설치된 프로그램 {len(sw)}개 중 알려진 지원 종료·취약 버전이 없습니다.")


# ============================================================ 웹 서버 (IIS)
IIS_SCRIPT = r"""
$svc = Get-Service W3SVC -ErrorAction SilentlyContinue
if (-not $svc) { [pscustomobject]@{Installed=$false}; return }
$ver = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue).VersionString
$sites=@(); $pools=@(); $mods=@(); $err=$null
try {
  Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
  $sm = New-Object Microsoft.Web.Administration.ServerManager
  $pools = @($sm.ApplicationPools | ForEach-Object { $p=$_; [pscustomobject]@{
    Name=$p.Name; Runtime=$p.ManagedRuntimeVersion; Pipeline=[string]$p.ManagedPipelineMode;
    Identity=[string]$p.ProcessModel.IdentityType; State=$(try{[string]$p.State}catch{'Unknown'}) } })
  $sites = @($sm.Sites | ForEach-Object { $s=$_; $db=$null; $pool=$null; $path=$null
    try { $db = $sm.GetWebConfiguration($s.Name).GetSection('system.webServer/directoryBrowse').GetAttributeValue('enabled') } catch {}
    try { $root=$s.Applications['/']; $pool=$root.ApplicationPoolName
          $path=[Environment]::ExpandEnvironmentVariables($root.VirtualDirectories['/'].PhysicalPath) } catch {}
    [pscustomobject]@{ Name=$s.Name; Id=$s.Id; State=$(try{[string]$s.State}catch{'Unknown'}); AppPool=$pool;
      Path=$path; Apps=$s.Applications.Count; DirectoryBrowse=$db;
      Bindings=@($s.Bindings | ForEach-Object { [pscustomobject]@{Protocol=$_.Protocol; Info=$_.BindingInformation} }) } })
  $mods = @($sm.GetApplicationHostConfiguration().GetSection('system.webServer/globalModules').GetCollection() |
    ForEach-Object { [string]$_.GetAttributeValue('name') })
} catch { $err = $_.Exception.Message }
[pscustomobject]@{Installed=$true; Version=$ver; Service=[string]$svc.Status; StartType=[string]$svc.StartType;
  Sites=$sites; AppPools=$pools; Modules=$mods; Error=$err}
"""
WEB_SERVICES_SCRIPT = (
    "Get-Service | Where-Object { $_.Name -match 'Apache|nginx|Tomcat|httpd|jetty|caddy|lighttpd|wildfly|jboss' "
    "-or $_.DisplayName -match 'Apache|nginx|Tomcat|Jetty|Caddy|WildFly|JBoss' } "
    "| Select-Object Name,DisplayName,@{n='Status';e={[string]$_.Status}}"
)


def _iis(c) -> dict:
    rows = c.ps("iis", IIS_SCRIPT)
    return rows[0] if rows else {"Installed": False}


def _binding_exposed(b: dict) -> bool:
    ip = str(b.get("Info") or "").rsplit(":", 2)[0] if ":" in str(b.get("Info") or "") else ""
    return ip not in ("127.0.0.1", "[::1]", "localhost")


def _iis_bindings(site: dict) -> str:
    return ", ".join(f"{b.get('Protocol')} {b.get('Info')}" for b in site.get("Bindings") or [])


@check("WEB-01", "웹 서버", "IIS 웹 서버 사용 현황", "medium",
       "IIS를 쓰지 않으면 'Windows 기능 켜기/끄기'에서 '인터넷 정보 서비스'를 해제하세요.\n"
       "사용 중이라면 필요한 사이트만 실행하고, 방화벽으로 접근 대상을 제한하세요.")
def web_iis_usage(c):
    iis = _iis(c)
    others = c.ps("web_services", WEB_SERVICES_SCRIPT)
    other_txt = ""
    if others:
        other_txt = "\n다른 웹/WAS 서비스: " + ", ".join(
            f"{o.get('DisplayName') or o.get('Name')}({o.get('Status')})" for o in others)
    if not iis.get("Installed"):
        return Finding(NA, "IIS가 설치되어 있지 않습니다." + other_txt)
    sites = iis.get("Sites") or []
    data = [{"사이트": s.get("Name"), "상태": s.get("State"), "바인딩": _iis_bindings(s),
             "앱 풀": s.get("AppPool"), "경로": s.get("Path")} for s in sites]
    head = f"IIS {iis.get('Version') or ''} 설치됨 (W3SVC 서비스: {iis.get('Service')}, 시작 유형: {iis.get('StartType')})"
    if str(iis.get("Service")) != "Running":
        return Finding(PASS, head + ". 서비스가 중지되어 있습니다. 사용하지 않으면 제거를 권장합니다." + other_txt, data)
    exposed = [s for s in sites if s.get("State") == "Started"
               and any(_binding_exposed(b) for b in s.get("Bindings") or [])]
    if iis.get("Error") and not sites:
        return Finding(WARN, head + f".\n사이트 정보를 읽지 못했습니다 (관리자 권한 필요): {iis['Error']}" + other_txt)
    if exposed:
        return Finding(WARN, head + f".\n외부에서 접근 가능한 실행 중 사이트 {len(exposed)}개: "
                       + ", ".join(f"{s['Name']} [{_iis_bindings(s)}]" for s in exposed)
                       + "\n이 PC에서 웹 서비스를 제공해야 하는지 확인하세요." + other_txt, data)
    return Finding(PASS, head + ". 외부에 노출된 실행 중 사이트가 없습니다." + other_txt, data)


@check("WEB-02", "웹 서버", "IIS 보안 구성", "high",
       "IIS 관리자(inetmgr)에서 다음을 조치하세요.\n"
       "· 디렉터리 검색: 사이트 > 디렉터리 검색 > 사용 안 함\n"
       "· 앱 풀 ID: 응용 프로그램 풀 > 고급 설정 > ID를 ApplicationPoolIdentity로 변경 (LocalSystem 금지)\n"
       "· HTTPS: 사이트 바인딩에 https와 인증서를 추가하고 http는 https로 리디렉션\n"
       "· WebDAV: 사용하지 않으면 'WebDAV 게시' 기능 제거\n"
       "· .NET CLR v2.0 앱 풀: v4.0 또는 '관리 코드 없음'으로 전환", needs_admin=True)
def web_iis_config(c):
    iis = _iis(c)
    if not iis.get("Installed"):
        return Finding(NA, "IIS가 설치되어 있지 않습니다.")
    if iis.get("Error"):
        raise RuntimeError(iis["Error"])
    fails, warns, data = [], [], []

    def add(level, target, msg):
        (fails if level == FAIL else warns).append(f"{target}: {msg}")
        data.append({"대상": target, "위험도": STATUS_LABEL[level], "문제": msg})

    pools = {p.get("Name"): p for p in iis.get("AppPools") or []}
    for p in pools.values():
        if p.get("Identity") == "LocalSystem":
            add(FAIL, f"앱 풀 {p['Name']}", "LocalSystem 권한으로 실행 (침해 시 PC 전체 장악)")
        if str(p.get("Runtime") or "").startswith("v2"):
            add(WARN, f"앱 풀 {p['Name']}", ".NET CLR v2.0(.NET 3.5) 사용")
    for s in iis.get("Sites") or []:
        name = f"사이트 {s.get('Name')}"
        if s.get("DirectoryBrowse") is True:
            add(FAIL, name, "디렉터리 검색 사용 (파일 목록 노출)")
        binds = s.get("Bindings") or []
        protos = {str(b.get("Protocol")).lower() for b in binds}
        if s.get("State") == "Started" and "http" in protos and "https" not in protos \
                and any(_binding_exposed(b) for b in binds):
            add(WARN, name, "HTTPS 없이 HTTP로만 외부 서비스")
    if "WebDAVModule" in (iis.get("Modules") or []):
        add(WARN, "IIS 전역 모듈", "WebDAV 모듈 설치됨")
    if fails:
        return Finding(FAIL, "IIS 취약 구성: " + "; ".join(fails), data)
    if warns:
        return Finding(WARN, "IIS 확인 필요: " + "; ".join(warns), data)
    return Finding(PASS, f"앱 풀 {len(pools)}개, 사이트 {len(iis.get('Sites') or [])}개에서 취약 구성이 발견되지 않았습니다.")


# ================================================================ .NET
DOTNET_INDEX_URLS = [
    "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json",
    "https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json",
    "https://raw.githubusercontent.com/dotnet/core/main/release-notes/releases-index.json",
]
DOTNET_RELEASES_MIRROR = "https://raw.githubusercontent.com/dotnet/core/main/release-notes/{}/releases.json"
# 온라인 정보를 못 받을 때 쓰는 지원 종료일 (2026년 12월 기준)
DOTNET_EOL = {
    "1.0": "2019-06-27", "1.1": "2019-06-27", "2.0": "2018-10-01", "2.1": "2021-08-21",
    "2.2": "2019-12-23", "3.0": "2020-03-03", "3.1": "2022-12-13", "5.0": "2022-05-10",
    "6.0": "2024-11-12", "7.0": "2024-05-14", "8.0": "2026-11-10", "9.0": "2026-11-10",
    "10.0": "2028-11-14", "11.0": "2028-11-14",
}
DOTNET_PRODUCTS = {
    "Microsoft.NETCore.App": (".NET 런타임", "runtime"),
    "Microsoft.AspNetCore.App": ("ASP.NET Core 런타임", "aspnetcore-runtime"),
    "Microsoft.WindowsDesktop.App": ("Windows Desktop 런타임", "windowsdesktop"),
}
_DOTNET_REMEDY_NOTE = ("\n참고: 자체 포함(self-contained) 방식으로 배포된 앱은 런타임을 앱 폴더에 내장하므로 "
                       "여기에 나타나지 않습니다. 해당 앱은 개발사 업데이트가 필요합니다.")


def _semver(v: str) -> tuple:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-(.+))?", v or "")
    if not m:
        return (0, 0, 0, 0)
    return (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1)


def _dotnet_channels(runtimes) -> dict:
    """{(product, '8.0'): 설치된 최고 버전}. 같은 채널의 앱은 최신 패치로 자동 롤포워드됩니다."""
    out = {}
    for r in runtimes:
        if r["product"] not in DOTNET_PRODUCTS:
            continue
        key = (r["product"], ".".join(r["version"].split(".")[:2]))
        if key not in out or _semver(r["version"]) > _semver(out[key]):
            out[key] = r["version"]
    return dict(sorted(out.items(), key=lambda kv: (kv[0][0], _semver(kv[1]))))


def _dotnet_index(c):
    err = None
    for url in DOTNET_INDEX_URLS:
        try:
            data = c.fetch_json(url)
            return {e["channel-version"]: e for e in data.get("releases-index", [])}, None
        except Exception as e:
            err = e
    return None, err


@check("DOT-01", ".NET", ".NET 런타임 지원 종료 여부", "high",
       "지원이 끝난 .NET 버전에는 보안 패치가 나오지 않습니다. 앱을 지원되는 LTS 버전(.NET 10 등)으로 "
       "옮긴 뒤, 설정 > 앱에서 오래된 .NET 런타임/Hosting Bundle을 제거하세요.\n"
       "지원 일정: https://dotnet.microsoft.com/platform/support/policy/dotnet-core" + _DOTNET_REMEDY_NOTE)
def dot_eol(c):
    channels = _dotnet_channels(c.dotnet_runtimes())
    if not channels:
        return Finding(NA, ".NET(Core) 런타임이 설치되어 있지 않습니다.")
    idx, _ = _dotnet_index(c)
    rows, eol, soon = [], [], []
    for (prod, ch), ver in channels.items():
        e = (idx or {}).get(ch) or {}
        eol_s = e.get("eol-date") or DOTNET_EOL.get(ch)
        days = (date.fromisoformat(eol_s) - today()).days if eol_s else None
        name = f"{DOTNET_PRODUCTS[prod][0]} {ch}"
        if e.get("support-phase") == "eol" or (days is not None and days < 0):
            state = "지원 종료"
            eol.append(f"{name} ({ver})")
        elif days is not None and days <= 90:
            state = f"{days}일 후 종료"
            soon.append(name)
        else:
            state = "지원 중"
        rows.append({"구성요소": DOTNET_PRODUCTS[prod][0], "채널": ch, "설치 버전": ver,
                     "지원 종료일": eol_s or "-", "상태": state})
    src = "" if idx else "\n(인터넷에 연결할 수 없어 내장된 지원 일정 표로 판단했습니다.)"
    if eol:
        return Finding(FAIL, "지원이 종료된 .NET 런타임: " + ", ".join(eol) + src, rows)
    if soon:
        return Finding(WARN, "곧 지원이 종료되는 .NET 런타임: " + ", ".join(soon) + src, rows)
    return Finding(PASS, f".NET 런타임 {len(rows)}개 채널 모두 지원 중입니다." + src, rows)


@check("DOT-02", ".NET", ".NET 런타임 최신 보안 패치", "high",
       "표시된 채널의 최신 런타임을 설치하세요 (https://dotnet.microsoft.com/download/dotnet).\n"
       "IIS에서 ASP.NET Core 앱을 운영 중이면 'Hosting Bundle'을 설치한 뒤 IIS를 재시작하세요 (iisreset).\n"
       "Microsoft Update에서 '다른 Microsoft 제품 업데이트 받기'를 켜면 Windows 업데이트로도 패치됩니다."
       + _DOTNET_REMEDY_NOTE)
def dot_patch(c):
    channels = _dotnet_channels(c.dotnet_runtimes())
    if not channels:
        return Finding(NA, ".NET(Core) 런타임이 설치되어 있지 않습니다.")
    idx, err = _dotnet_index(c)
    if idx is None:
        return Finding(ERROR, f"최신 .NET 릴리스 정보를 가져오지 못했습니다 (인터넷 연결 필요): {err}")
    rows, vuln, behind = [], [], []
    for (prod, ch), ver in channels.items():
        label, key = DOTNET_PRODUCTS[prod]
        e = idx.get(ch)
        if not e or e.get("support-phase") == "eol":
            continue  # 지원 종료 채널은 DOT-01에서 다룹니다
        try:
            try:
                releases = c.fetch_json(e["releases.json"])["releases"]
            except Exception:
                releases = c.fetch_json(DOTNET_RELEASES_MIRROR.format(ch))["releases"]
        except Exception as ex:
            rows.append({"구성요소": label, "채널": ch, "설치 버전": ver, "최신 버전": "확인 실패",
                         "누락된 보안 패치": str(ex)[:80]})
            continue
        cur, latest, cves = _semver(ver), None, set()
        for r in releases:
            pv = (r.get(key) or {}).get("version")
            if not pv:
                continue
            if latest is None or _semver(pv) > _semver(latest):
                latest = pv
            if _semver(pv) > cur and r.get("security"):
                cves.update(x.get("cve-id") for x in r.get("cve-list") or [] if x.get("cve-id"))
        cves = sorted(cves)
        cve_txt = ", ".join(cves[:8]) + (f" 외 {len(cves) - 8}건" if len(cves) > 8 else "")
        rows.append({"구성요소": label, "채널": ch, "설치 버전": ver, "최신 버전": latest or "-",
                     "누락된 보안 패치": cve_txt or "-"})
        if cves:
            vuln.append(f"{label} {ver} → {latest} (CVE {len(cves)}건)")
        elif latest and _semver(latest) > cur:
            behind.append(f"{label} {ver} → {latest}")
    if vuln:
        return Finding(FAIL, "보안 패치가 누락된 .NET 런타임: " + "; ".join(vuln), rows)
    if behind:
        return Finding(WARN, "최신이 아닌 .NET 런타임 (보안 패치 누락 없음): " + "; ".join(behind), rows)
    if not rows:
        return Finding(NA, "지원 중인 .NET 런타임 채널이 없습니다 (DOT-01 참고).")
    return Finding(PASS, "설치된 .NET 런타임이 모두 최신 패치 상태입니다.", rows)


NDP_KEY = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"
NETFX_RELEASES = [  # (최소 Release 값, 버전, 지원 종료일 또는 None=OS 수명 주기 따름)
    (533320, "4.8.1", None), (528040, "4.8", None), (461808, "4.7.2", None), (461308, "4.7.1", None),
    (460798, "4.7", None), (394802, "4.6.2", "2027-01-12"), (394254, "4.6.1", "2022-04-26"),
    (393295, "4.6", "2022-04-26"), (379893, "4.5.2", "2022-04-26"), (378389, "4.5", "2016-01-12"),
]


def netfx_version(c) -> tuple:
    rel = _int(c.reg(HKLM, NDP_KEY, "Release"))
    if rel is None:
        return None, None, None
    for minimum, ver, eol in NETFX_RELEASES:
        if rel >= minimum:
            return ver, eol, rel
    return "4.5 미만", "2016-01-12", rel


@check("DOT-03", ".NET", ".NET Framework 버전", "medium",
       ".NET Framework 4.8 또는 4.8.1로 업데이트하세요. .NET Framework 보안 패치는 "
       "Windows 업데이트의 '.NET Framework 누적 업데이트'로 배포됩니다 (UPD-01 참고).")
def dot_framework(c):
    ver, eol, rel = netfx_version(c)
    if ver is None:
        return Finding(NA, ".NET Framework 4.x가 설치되어 있지 않습니다.")
    msg = f".NET Framework {ver} (Release {rel})"
    if eol:
        days = (date.fromisoformat(eol) - today()).days
        if days < 0:
            return Finding(FAIL, f"{msg}: {eol}에 지원이 종료되었습니다.")
        if days <= 90:
            return Finding(WARN, f"{msg}: 지원 종료일({eol})까지 {days}일 남았습니다.")
    return Finding(PASS, msg + ": 지원되는 버전입니다.")


def collect_services(c) -> dict:
    """보고서의 '웹 서버 및 .NET 현황' 섹션용 정보."""
    out = {}
    try:
        out["iis"] = _iis(c)
    except Exception as e:
        out["iis"] = {"Installed": None, "Error": str(e)}
    try:
        out["web_services"] = c.ps("web_services", WEB_SERVICES_SCRIPT)
    except Exception:
        out["web_services"] = []
    try:
        out["dotnet"] = c.dotnet_runtimes()
    except Exception:
        out["dotnet"] = []
    ver, _, rel = netfx_version(c)
    out["netfx"] = f"{ver} (Release {rel})" if ver else None
    return out

# ============================================================= 시스템 정보
SYSINFO_SCRIPT = (
    "$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; "
    "$cpu=(Get-CimInstance Win32_Processor | Select-Object -First 1).Name; "
    "$ips=(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
    "Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | "
    "ForEach-Object { $_.IPAddress }) -join ', '; "
    "[pscustomobject]@{ 'computer_name'=$env:COMPUTERNAME; 'os'=$os.Caption; 'version'=$os.Version; "
    "'architecture'=$os.OSArchitecture; 'last_boot'=$os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm'); "
    "'manufacturer'=$cs.Manufacturer; 'model'=$cs.Model; 'cpu'=$cpu; "
    "'ram_gb'=[math]::Round($cs.TotalPhysicalMemory/1GB,1); 'domain'=$cs.Domain; "
    "'user'=\"$env:USERDOMAIN\\$env:USERNAME\"; 'ipv4'=$ips }"
)


def collect_sysinfo(c) -> dict:
    try:
        rows = c.ps("sysinfo", SYSINFO_SCRIPT)
        info = rows[0] if rows else {}
    except Exception as e:
        info = {"error": str(e)}
    display = c.reg(HKLM, NT_CV, "DisplayVersion")
    build = c.reg(HKLM, NT_CV, "CurrentBuildNumber")
    ubr = c.reg(HKLM, NT_CV, "UBR")
    if build:
        info["build"] = f"{build}.{ubr}" if ubr is not None else str(build)
    if display:
        info["display_version"] = display
    return info


# ============================================================== 위험 수용
def effective_status(r: Result) -> str:
    """점수와 목록에 쓰는 상태. 위험 수용된 FAIL/WARN은 ACCEPTED."""
    return ACCEPTED if r.accepted and r.status in (FAIL, WARN) else r.status


def apply_exceptions(results: list[Result], exceptions: list[dict]) -> list[Result]:
    """승인된 예외를 결과에 붙입니다 (원래 status는 유지).

    exceptions: [{"id", "check_id", "status": "approved", "until", "by", "note", "req_status"}]
    WARN 상태로 승인된 예외는 결과가 FAIL로 나빠지면 적용하지 않습니다.
    """
    active = {x.get("check_id"): x for x in exceptions or [] if x.get("status") == "approved"}
    for r in results:
        r.accepted = None
        x = active.get(r.id)
        if not x or r.status not in (FAIL, WARN):
            continue
        if x.get("req_status") == WARN and r.status == FAIL:
            continue
        r.accepted = {k: x.get(k) for k in ("id", "until", "by", "note")}
    return results


# ==================================================================== 점수
def summarize(results: list[Result]) -> dict:
    counts = {s: 0 for s in STATUS_LABEL}
    counts[ACCEPTED] = 0
    categories: dict[str, dict] = {}
    total = earned = 0.0
    high_fail = False
    for r in results:
        st = effective_status(r)
        counts[st] += 1
        cat = categories.setdefault(r.category, {s: 0 for s in (*STATUS_LABEL, ACCEPTED)})
        cat[st] += 1
        if st in (PASS, WARN, FAIL):
            w = SEVERITY_WEIGHT[r.severity]
            total += w
            earned += w if st == PASS else w * 0.5 if st == WARN else 0
            high_fail |= st == FAIL and r.severity == "high"
    score = round(earned / total * 100) if total else 0
    grade = next(g for t, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F")) if score >= t)
    if not total and counts[ACCEPTED]:
        score, grade = 100, "-"   # 평가 대상이 모두 위험 수용 또는 해당 없음: 등급 없음
    if high_fail and grade in ("A", "B"):
        grade = "C"  # 위험도 '상' 항목이 취약하면 최고 C 등급
    return {"score": score, "grade": grade, "counts": counts, "categories": categories,
            "high_fail": high_fail, "evaluated": counts[PASS] + counts[WARN] + counts[FAIL]}
