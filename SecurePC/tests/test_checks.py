"""Windows 없이 진단 로직을 검증하는 오프라인 테스트.

실행: python -m unittest discover -s tests -v
"""
import sys
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import checks  # noqa: E402
from checks import (CHECKS, ERROR, FAIL, HKCU, HKLM, NA, PASS, WARN, run_check,  # noqa: E402
                    summarize)
from collector import CollectorError  # noqa: E402
from report import render  # noqa: E402

checks.today = lambda: date(2026, 12, 19)


INDEX_URL = checks.DOTNET_INDEX_URLS[0]
FAKE_WEB = {
    INDEX_URL: {"releases-index": [
        {"channel-version": "10.0", "support-phase": "active", "eol-date": "2028-11-14", "releases.json": "u10"},
        {"channel-version": "8.0", "support-phase": "eol", "eol-date": "2026-11-10", "releases.json": "u8"},
    ]},
    "u10": {"releases": [
        {"release-version": "10.0.2", "security": True, "cve-list": [{"cve-id": "CVE-TEST-0001"}],
         "runtime": {"version": "10.0.2"}, "aspnetcore-runtime": {"version": "10.0.2"}},
        {"release-version": "10.0.1", "security": False,
         "runtime": {"version": "10.0.1"}, "aspnetcore-runtime": {"version": "10.0.1"}},
    ]},
}


def rt(product, version):
    return {"product": product, "version": version, "arch": "x64", "path": "C:\\Program Files\\dotnet"}


class FakeCollector:
    def __init__(self, ps=None, reg=None, secedit=None, software=None, fail=(), admin=True,
                 dotnet=None, web=None, hkcu_available=True):
        self._ps, self._reg = ps or {}, reg or {}
        self._secedit, self._software = secedit, software or []
        self._fail, self._admin = set(fail), admin
        self._dotnet, self._web = dotnet or [], web
        self.hkcu_available = hkcu_available

    def dotnet_runtimes(self):
        return self._dotnet

    def fetch_json(self, url):
        if self._web is None or url not in self._web:
            raise CollectorError("오프라인")
        return self._web[url]

    def is_admin(self):
        return self._admin

    def ps(self, name, script):
        if name in self._fail:
            raise CollectorError(f"{name} 실패")
        return self._ps.get(name, [])

    def reg(self, hive, path, name, default=None):
        return self._reg.get((hive, path, name), default)

    def secedit(self):
        if self._secedit is None:
            raise CollectorError("secedit 실행 실패 (관리자 권한이 필요합니다)")
        return self._secedit

    def installed_software(self):
        return self._software


SECURE = FakeCollector(
    ps={
        "guest": [{"Name": "Guest", "Enabled": False}],
        "admin_account": [{"Name": "Administrator", "Enabled": False}],
        "admin_members": [{"Name": "PC\\Administrator"}, {"Name": "PC\\kim"}],
        "hotfix": [{"HotFixID": "KB5070000", "Description": "Security Update", "Date": "2026-12-10"}],
        "av_products": [{"displayName": "Windows Defender", "productState": 397568}],
        "defender": [{"AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
                      "AntivirusSignatureAge": 0, "IsTamperProtected": True, "AMRunningMode": "Normal"}],
        "firewall": [{"Name": n, "Enabled": "True"} for n in ("Domain", "Private", "Public")],
        "bitlocker": [{"Protection": "On", "Volume": "FullyEncrypted"}],
        "secureboot": [{"State": "On"}],
        "smb1": [{"EnableSMB1Protocol": False}],
        "listen_ports": [{"LocalAddress": "0.0.0.0", "LocalPort": 135, "Process": "svchost"},
                         {"LocalAddress": "127.0.0.1", "LocalPort": 3306, "Process": "mysqld"}],
        "shares": [],
        "iis": [{"Installed": True, "Version": "Version 10.0", "Service": "Running", "StartType": "Automatic",
                 "Sites": [{"Name": "intranet", "State": "Started", "DirectoryBrowse": False, "AppPool": "app",
                            "Bindings": [{"Protocol": "https", "Info": "127.0.0.1:443:"}]}],
                 "AppPools": [{"Name": "app", "Identity": "ApplicationPoolIdentity", "Runtime": ""}],
                 "Modules": ["AspNetCoreModuleV2"]}],
        "sysinfo": [{"computer_name": "MY-PC", "os": "Microsoft Windows 11 Pro"}],
    },
    reg={
        (HKLM, checks.NT_CV, "CurrentBuildNumber"): "26200",
        (HKLM, checks.NT_CV, "EditionID"): "Professional",
        (HKLM, checks.NT_CV, "DisplayVersion"): "25H2",
        (HKLM, checks.POL_SYSTEM, "EnableLUA"): 1,
        (HKLM, checks.TS_KEY, "fDenyTSConnections"): 1,
        (HKCU, checks.DESKTOP, "ScreenSaveActive"): "1",
        (HKCU, checks.DESKTOP, "ScreenSaverIsSecure"): "1",
        (HKCU, checks.DESKTOP, "ScreenSaveTimeOut"): "300",
        (HKCU, checks.AUTOPLAY, "DisableAutoplay"): 1,
        (HKLM, checks.NDP_KEY, "Release"): 533320,
    },
    dotnet=[rt("Microsoft.NETCore.App", "10.0.2"), rt("Microsoft.AspNetCore.App", "10.0.2"),
            rt("Microsoft.NETCore.App", "10.0.1")],
    web=FAKE_WEB,
    secedit={"MinimumPasswordLength": "12", "PasswordComplexity": "1",
             "MaximumPasswordAge": "90", "LockoutBadCount": "5"},
    software=[{"name": "7-Zip 25.01 (x64)", "version": "25.01", "publisher": "Igor Pavlov",
               "install_date": "20260801"}],
)

INSECURE = FakeCollector(
    ps={
        "guest": [{"Name": "Guest", "Enabled": True}],
        "admin_account": [{"Name": "Administrator", "Enabled": True}],
        "admin_members": [{"Name": f"PC\\u{i}"} for i in range(5)],
        "hotfix": [{"HotFixID": "KB5040000", "Description": "Update", "Date": "2026-07-01"}],
        "av_products": [{"displayName": "Windows Defender", "productState": 393472}],
        "defender": [{"AntivirusEnabled": True, "RealTimeProtectionEnabled": False,
                      "AntivirusSignatureAge": 30, "IsTamperProtected": False}],
        "firewall": [{"Name": "Domain", "Enabled": "True"}, {"Name": "Public", "Enabled": "False"}],
        "bitlocker": [{"Protection": "Off", "Volume": "FullyDecrypted"}],
        "secureboot": [{"State": "Off"}],
        "smb1": [{"EnableSMB1Protocol": True}],
        "listen_ports": [{"LocalAddress": "0.0.0.0", "LocalPort": 3389, "Process": "svchost"},
                         {"LocalAddress": "::", "LocalPort": 23, "Process": "tlntsvr"}],
        "shares": [{"Name": "Data", "Path": "D:\\Data", "Everyone": "Full"}],
        "iis": [{"Installed": True, "Version": "Version 10.0", "Service": "Running", "StartType": "Automatic",
                 "Sites": [{"Name": "Default Web Site", "State": "Started", "DirectoryBrowse": True,
                            "AppPool": "DefaultAppPool", "Bindings": [{"Protocol": "http", "Info": "*:80:"}]}],
                 "AppPools": [{"Name": "DefaultAppPool", "Identity": "LocalSystem", "Runtime": "v2.0"}],
                 "Modules": ["WebDAVModule"]}],
        "web_services": [{"Name": "Tomcat9", "DisplayName": "Apache Tomcat 9.0", "Status": "Running"}],
    },
    reg={
        (HKLM, checks.NT_CV, "CurrentBuildNumber"): "19045",
        (HKLM, checks.NT_CV, "EditionID"): "Professional",
        (HKLM, checks.POL_SYSTEM, "EnableLUA"): 0,
        (HKLM, checks.EXPLORER, "SmartScreenEnabled"): "Off",
        (HKLM, checks.TS_KEY, "fDenyTSConnections"): 0,
        (HKLM, checks.RDP_TCP, "UserAuthentication"): 0,
        (HKLM, checks.NDP_KEY, "Release"): 394254,
    },
    dotnet=[rt("Microsoft.NETCore.App", "8.0.11"), rt("Microsoft.AspNetCore.App", "10.0.1")],
    web=FAKE_WEB,
    secedit={"MinimumPasswordLength": "0", "PasswordComplexity": "0",
             "MaximumPasswordAge": "-1", "LockoutBadCount": "0"},
    software=[{"name": "Adobe Flash Player 32 NPAPI", "version": "32.0", "publisher": "", "install_date": ""},
              {"name": "WinRAR 6.02 (64-bit)", "version": "6.02.0", "publisher": "", "install_date": ""},
              {"name": "Microsoft Office Professional Plus 2016", "version": "16.0", "publisher": "",
               "install_date": ""}],
    admin=False,
)


def run_all(c):
    return {r.id: r for r in (run_check(cd, c, c.is_admin()) for cd in CHECKS)}


class ChecksTest(unittest.TestCase):
    def test_ids_unique(self):
        ids = [cd.id for cd in CHECKS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_secure_profile_all_pass(self):
        res = run_all(SECURE)
        bad = {k: (r.status, r.detail) for k, r in res.items() if r.status != PASS}
        self.assertEqual(bad, {})
        s = summarize(list(res.values()))
        self.assertEqual((s["score"], s["grade"]), (100, "A"))

    def test_insecure_profile(self):
        res = run_all(INSECURE)
        expect_fail = ["ACC-01", "ACC-02", "UPD-01", "UPD-02", "SEC-01", "SEC-02", "SEC-03",
                       "SEC-04", "SEC-05", "SEC-06", "SEC-07", "NET-01", "NET-02", "NET-04",
                       "WEB-02", "DOT-01", "DOT-02", "DOT-03"]
        for cid in expect_fail:
            self.assertEqual(res[cid].status, FAIL, f"{cid}: {res[cid].detail}")
        for cid in ("ACC-03", "NET-03", "SYS-01", "SYS-02", "SYS-03", "WEB-01"):
            self.assertEqual(res[cid].status, WARN, f"{cid}: {res[cid].detail}")
        for cid in ("ACC-04", "ACC-05", "ACC-06"):
            self.assertEqual(res[cid].status, FAIL)
        self.assertEqual(res["ACC-07"].status, WARN)
        self.assertEqual(len(res["SYS-03"].data), 3)
        self.assertIn("ESU", res["UPD-02"].detail)
        s = summarize(list(res.values()))
        self.assertLess(s["score"], 30)
        self.assertEqual(s["grade"], "F")

    def test_iis_and_dotnet_details(self):
        res = run_all(INSECURE)
        self.assertIn("Tomcat", res["WEB-01"].detail)
        self.assertIn("LocalSystem", res["WEB-02"].detail)
        self.assertIn("디렉터리 검색", res["WEB-02"].detail)
        self.assertIn(".NET 런타임 8.0", res["DOT-01"].detail)
        self.assertIn("CVE-TEST-0001", res["DOT-02"].data[0]["누락된 보안 패치"])
        self.assertEqual(res["DOT-02"].data[0]["최신 버전"], "10.0.2")

    def test_dotnet_offline(self):
        c = FakeCollector(dotnet=[rt("Microsoft.NETCore.App", "9.0.5")])
        res = run_all(c)
        self.assertEqual(res["DOT-01"].status, FAIL)        # 내장 표: 9.0은 2026-11-10 종료
        self.assertIn("내장된 지원 일정", res["DOT-01"].detail)
        self.assertEqual(res["DOT-02"].status, ERROR)
        self.assertEqual(res["WEB-01"].status, NA)

    def test_dotnet_behind_without_security(self):
        web = {INDEX_URL: FAKE_WEB[INDEX_URL], "u10": {"releases": [
            {"release-version": "10.0.3", "security": False, "runtime": {"version": "10.0.3"}},
            {"release-version": "10.0.2", "security": False, "runtime": {"version": "10.0.2"}}]}}
        res = run_all(FakeCollector(dotnet=[rt("Microsoft.NETCore.App", "10.0.2")], web=web))
        self.assertEqual(res["DOT-02"].status, WARN)

    def test_system_without_logged_on_user(self):
        res = run_all(FakeCollector(hkcu_available=False))
        self.assertEqual(res["SYS-01"].status, NA)
        self.assertEqual(res["SYS-02"].status, NA)

    def test_non_admin_shows_hint(self):
        res = run_all(FakeCollector(admin=False))  # secedit 실패
        for cid in ("ACC-04", "ACC-05", "ACC-06", "ACC-07"):
            self.assertEqual(res[cid].status, ERROR)
            self.assertIn("관리자 권한", res[cid].detail)

    def test_password_policy_values(self):
        c = FakeCollector(secedit={"MinimumPasswordLength": "0", "PasswordComplexity": "1",
                                   "MaximumPasswordAge": "42", "LockoutBadCount": "20"})
        res = run_all(c)
        self.assertEqual(res["ACC-04"].status, FAIL)
        self.assertEqual(res["ACC-05"].status, PASS)
        self.assertEqual(res["ACC-06"].status, WARN)
        self.assertEqual(res["ACC-07"].status, PASS)

    def test_os_lifecycle(self):
        def status(build, edition="Professional"):
            c = FakeCollector(reg={(HKLM, checks.NT_CV, "CurrentBuildNumber"): str(build),
                                   (HKLM, checks.NT_CV, "EditionID"): edition})
            return run_check(next(cd for cd in CHECKS if cd.id == "UPD-02"), c, True).status
        self.assertEqual(status(26100), FAIL)            # 24H2 Home/Pro: 2026-10-13 종료
        self.assertEqual(status(26100, "Enterprise"), PASS)
        self.assertEqual(status(22631, "Enterprise"), FAIL)
        self.assertEqual(status(19044, "EnterpriseS"), WARN)  # LTSC 2021: 2027-01-12, 24일 남음
        self.assertEqual(status(26300), PASS)
        self.assertEqual(status(18363), FAIL)

    def test_av_state_decode(self):
        self.assertEqual(checks._av_state(397568), (True, True))    # 켜짐, 최신
        self.assertEqual(checks._av_state(397584), (True, False))   # 켜짐, 오래됨
        self.assertEqual(checks._av_state(393472), (False, True))   # 꺼짐

    def test_collector_error_is_isolated(self):
        c = FakeCollector(fail={"firewall"})
        r = run_check(next(cd for cd in CHECKS if cd.id == "SEC-03"), c, True)
        self.assertEqual(r.status, ERROR)
        self.assertIn("firewall 실패", r.detail)

    def test_history_and_dashboard(self):
        import json, tempfile
        import agent
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            for c, t in ((INSECURE, "2026-12-18 09:00:00"), (SECURE, "2026-12-19 09:00:00")):
                results, summary, sysinfo, software, meta, services = agent.run(c, progress=lambda m: None)
                meta["generated_at"] = t
                agent.save(out, results, summary, sysinfo, software, meta, services)
            hist = json.loads((out / "history.json").read_text(encoding="utf-8"))
            self.assertEqual([h["time"] for h in hist], ["2026-12-18 09:00:00", "2026-12-19 09:00:00"])
            self.assertIn("SEC-03", hist[0]["fail"])
            self.assertEqual(hist[1]["fail"], [])
            html = (out / "dashboard.html").read_text(encoding="utf-8")
            self.assertIn("점수 추이", html)
            self.assertIn("해결", html)                 # INSECURE → SECURE 로 해결된 항목 표시
            self.assertIn(f"+{hist[1]['score'] - hist[0]['score']}점", html)
            # history.json이 없으면 기존 보고서로 다시 만듭니다
            (out / "history.json").unlink()
            self.assertEqual(len(agent.load_history(out)), 2)

    def test_third_party_firewall(self):
        c = FakeCollector(ps={"firewall": [{"Name": "Public", "Enabled": "False"}],
                              "fw_products": [{"displayName": "AhnLab V3", "productState": 266240}]})
        r = run_check(next(cd for cd in CHECKS if cd.id == "SEC-03"), c, True)
        self.assertEqual(r.status, PASS)
        self.assertIn("AhnLab V3", r.detail)

    def test_report_renders(self):
        for c in (SECURE, INSECURE):
            results = list(run_all(c).values())
            html = render(results, summarize(results), {"computer_name": "<PC>"}, c.installed_software(),
                          {"generated_at": "2026-12-19 10:00:00", "is_admin": c.is_admin(), "elapsed": 1.2,
                           "version": "test"}, checks.collect_services(c))
            self.assertIn("웹 서버 및 .NET 현황", html)
            self.assertIn("PC 보안 진단 보고서", html)
            self.assertIn("&lt;PC&gt;", html)   # HTML 이스케이프
            self.assertNotIn("<PC>", html)


if __name__ == "__main__":
    unittest.main()


class RiskAcceptanceTest(unittest.TestCase):
    def mk(self, id, status, sev="high"):
        return checks.Result(id, "계정", id, sev, status, "detail", "fix")

    def test_accepted_items_excluded_from_score(self):
        base = [self.mk("A", PASS), self.mk("B", FAIL), self.mk("C", WARN, "low")]
        s0 = checks.summarize(base)
        self.assertTrue(s0["high_fail"])
        checks.apply_exceptions(base, [{"id": 1, "check_id": "B", "status": "approved", "req_status": FAIL,
                                        "until": "2027-03-01", "by": "admin"}])
        s1 = checks.summarize(base)
        self.assertEqual(base[1].status, FAIL)            # 원래 결과는 유지
        self.assertEqual(checks.effective_status(base[1]), checks.ACCEPTED)
        self.assertEqual(s1["counts"][FAIL], 0)
        self.assertEqual(s1["counts"][checks.ACCEPTED], 1)
        self.assertFalse(s1["high_fail"])
        # 분모에서 빠짐: PASS(3) + WARN(1*0.5) / 4
        self.assertEqual(s1["score"], round(3.5 / 4 * 100))
        self.assertGreater(s1["score"], s0["score"])

    def test_warn_exception_does_not_cover_fail(self):
        r = [self.mk("B", FAIL)]
        checks.apply_exceptions(r, [{"id": 1, "check_id": "B", "status": "approved", "req_status": WARN}])
        self.assertIsNone(r[0].accepted)

    def test_only_approved_and_failing_items(self):
        r = [self.mk("A", PASS), self.mk("B", FAIL)]
        checks.apply_exceptions(r, [{"check_id": "A", "status": "approved"},
                                    {"check_id": "B", "status": "pending"}])
        self.assertIsNone(r[0].accepted)
        self.assertIsNone(r[1].accepted)

    def test_all_accepted_has_no_grade(self):
        r = [self.mk("B", FAIL), self.mk("N", NA)]
        checks.apply_exceptions(r, [{"check_id": "B", "status": "approved"}])
        s = checks.summarize(r)
        self.assertEqual(s["grade"], "-")
        html = render(r, s, {}, [], {"generated_at": "now", "elapsed": 0})
        self.assertIn("위험 수용", html)

    def test_to_dict_keeps_accepted(self):
        r = self.mk("B", FAIL)
        r.accepted = {"id": 3, "until": None, "by": "x", "note": None}
        self.assertEqual(r.to_dict()["accepted"]["id"], 3)
