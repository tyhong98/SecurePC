"""관리 서버 + 에이전트 통신 종단 간 테스트 (오프라인, 임시 폴더 사용)."""
import gzip
import http.cookiejar
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent  # noqa: E402
import client  # noqa: E402
import server  # noqa: E402
from checks import FAIL, PASS  # noqa: E402
from test_checks import INSECURE, SECURE  # noqa: E402


class Browser:
    """쿠키를 유지하는 간단한 관리자 브라우저."""

    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                              urllib.request.ProxyHandler({}))
        self.csrf = ""

    def get(self, path):
        try:
            with self.op.open(self.base + path, timeout=10) as r:
                body = r.read().decode("utf-8")
                code, url = r.status, r.url
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8"), path
        m = re.search(r'name="_csrf" value="([^"]+)"', body)
        if m:
            self.csrf = m[1]
        return code, body, url

    def post(self, path, data, csrf=True, origin=None):
        if csrf:
            data = {**data, "_csrf": self.csrf}
        req = urllib.request.Request(self.base + path, data=urllib.parse.urlencode(data).encode(), method="POST")
        if origin:
            req.add_header("Origin", origin)
        try:
            with self.op.open(req, timeout=10) as r:
                return r.status, r.read().decode("utf-8"), r.url
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8"), path


class OpenDbErrorTest(unittest.TestCase):
    def test_unopenable_db_exits_with_code_3(self):
        # server.db를 열 수 없으면(여기서는 같은 이름의 폴더로 흉내) 트레이스백 대신 종료 코드 3과 안내 메시지
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "server.db").mkdir()
            with self.assertRaises(SystemExit) as cm:
                server.open_db(Path(d))
            self.assertEqual(cm.exception.code, 3)


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.srv = server.make_server("127.0.0.1", 0, Path(cls.tmp.name) / "srv", quiet=True)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def make_agent_dir(self, name, profiles):
        d = Path(self.tmp.name) / name
        for i, c in enumerate(profiles):
            results, summary, sysinfo, software, meta, services = agent.run(c, progress=lambda m: None)
            meta["generated_at"] = f"2026-12-1{5 + i} 09:00:00"
            meta["hostname"] = name
            sysinfo["computer_name"] = name
            agent.save(d / "reports", results, summary, sysinfo, software, meta, services)
        return d

    def test_end_to_end(self):
        b = Browser(self.base)
        # 1) 관리자 계정이 없으면 /setup 으로
        code, body, url = b.get("/")
        self.assertTrue(url.endswith("/setup"))
        code, body, url = b.post("/setup", {"username": "admin", "password": "short", "password2": "short"}, False)
        self.assertIn("10자", urllib.parse.unquote(url))
        b.post("/setup", {"username": "admin", "password": "correct-horse-1", "password2": "correct-horse-1"}, False)
        # 2) 로그인 실패 / 성공
        code, body, url = b.post("/login", {"username": "admin", "password": "wrong-password"}, False)
        self.assertIn("올바르지", urllib.parse.unquote(url))
        code, body, url = b.post("/login", {"username": "admin", "password": "correct-horse-1"}, False)
        self.assertEqual(code, 200)
        self.assertIn("보안 현황 대시보드", body)

        # 3) 에이전트 등록: 잘못된 토큰은 거부
        a1 = self.make_agent_dir("PC-DEV-01", [INSECURE, SECURE])
        with self.assertRaises(client.ServerError):
            client.register(a1, self.base, "wrong", "0.4.0", "PC-DEV-01")
        token = (Path(self.tmp.name) / "srv" / "enroll_token.txt").read_text()
        cfg = client.register(a1, self.base, token, "0.4.0", "PC-DEV-01")
        self.assertTrue(client.registered(client.load_config(a1)))
        self.assertEqual(client.sync(a1, cfg), 2)
        self.assertEqual(client.sync(a1, cfg), 0)          # 이미 보낸 보고서는 다시 보내지 않음

        a2 = self.make_agent_dir("PC-HR-02", [SECURE, INSECURE])
        cfg2 = client.register(a2, self.base, token, "0.4.0", "PC-HR-02")
        client.sync(a2, cfg2)

        # 4) 대시보드와 단말 목록
        code, body, _ = b.get("/")
        self.assertIn("PC-HR-02", body)
        self.assertIn("가장 많이 취약한 항목", body)
        self.assertIn("/devices?fail=", body)
        code, body, _ = b.get("/devices?fail=SEC-03")
        self.assertIn("PC-HR-02", body)
        self.assertNotIn("PC-DEV-01</b>", body)             # PC-DEV-01은 최신 진단에서 해결됨
        code, body, _ = b.get(f"/devices/{cfg['device_id']}")
        self.assertIn("점수 추이", body)
        rid = re.search(r'/reports/(\d+)', body)[1]
        code, body, _ = b.get(f"/devices/{cfg['device_id']}/reports/{rid}")
        self.assertEqual(code, 200)
        self.assertIn("보안 진단", body)

        # 5) CSRF 없는 POST는 거부
        code, _, _ = b.post(f"/devices/{cfg['device_id']}/command", {"type": "scan_now"}, csrf=False)
        self.assertEqual(code, 403)
        code, _, _ = b.post(f"/devices/{cfg['device_id']}/command", {"type": "scan_now"},
                            origin="http://evil.example")
        self.assertEqual(code, 403)

        # 6) 원격 명령: 지금 진단 + 시각 변경 → 에이전트가 poll로 실행
        b.get(f"/devices/{cfg['device_id']}")
        b.post(f"/devices/{cfg['device_id']}/command", {"type": "scan_now"})
        b.post(f"/devices/{cfg['device_id']}/command", {"type": "set_schedule", "time": "13:30"})
        code, body, url = b.post(f"/devices/{cfg['device_id']}/command", {"type": "rm -rf"})
        self.assertIn("지원하지", urllib.parse.unquote(url))
        calls = []

        def fake_scan():
            calls.append("scan")
            results, summary, sysinfo, software, meta, services = agent.run(SECURE, progress=lambda m: None)
            meta["generated_at"], meta["hostname"] = "2026-12-19 10:00:00", "PC-DEV-01"
            agent.save(a1 / "reports", results, summary, sysinfo, software, meta, services)
            return True

        done = client.poll(a1, client.load_config(a1), fake_scan, lambda t: calls.append(t) or 0)
        self.assertEqual(calls, ["scan", "13:30"])
        self.assertEqual(len(done), 2)
        self.assertEqual(client.poll(a1, client.load_config(a1), fake_scan, lambda t: 0), [])
        code, body, _ = b.get(f"/devices/{cfg['device_id']}")
        self.assertIn("2026-12-19 10:00:00", body)          # 명령으로 실행한 진단이 올라옴
        self.assertIn("매일 13:30로 변경", body)

        # 7) 그룹, CSV
        b.post(f"/devices/{cfg2['device_id']}/group", {"grp": "인사팀"})
        code, body, _ = b.get("/devices?grp=" + urllib.parse.quote("인사팀"))
        self.assertIn("PC-HR-02", body)
        with b.op.open(self.base + "/export/devices.csv") as r:
            csv_text = r.read().decode("utf-8-sig")
        self.assertIn("PC-HR-02", csv_text)
        self.assertIn("인사팀", csv_text)

        # 8) 차단하면 보고를 받지 않음
        b.get(f"/devices/{cfg2['device_id']}")
        b.post(f"/devices/{cfg2['device_id']}/status", {"status": "blocked"})
        with self.assertRaises(client.ServerError) as cm:
            client.poll(a2, client.load_config(a2), lambda: True, lambda t: 0)
        self.assertIn("차단", str(cm.exception))

        # 9) 잘못된 단말 키
        bad = {**client.load_config(a1), "device_key": "x" * 43}
        with self.assertRaises(client.ServerError):
            client.request(bad, "GET", "/api/v1/commands")

        # 10) 로그인하지 않으면 관리자 페이지 접근 불가
        code, body, url = Browser(self.base).get("/devices")
        self.assertTrue(url.endswith("/login"))
        # 감사 로그
        code, body, _ = b.get("/settings")
        self.assertIn("명령 요청: 지금 진단", body)
        self.assertIn(token, body)

    def test_payload_xss_escaped(self):
        db = self.srv.db
        with db.tx() as c:
            c.execute("INSERT INTO devices(machine_id,hostname,key_hash,status) VALUES('x','<script>alert(1)</script>','', 'approved')")
        tmp = Browser(self.base)
        tmp.post("/login", {"username": "admin", "password": "correct-horse-1"}, False)
        code, body, _ = tmp.get("/devices")
        if code == 200 and "단말" in body:
            self.assertNotIn("<script>alert(1)</script>", body)
            self.assertIn("&lt;script&gt;", body)

    def test_dns_rebinding_blocked(self):
        req = urllib.request.Request(self.base + "/setup", headers={"Host": "evil.example:8470"})
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as cm:
            op.open(req, timeout=5)
        self.assertEqual(cm.exception.code, 421)

    def test_https_required_for_remote(self):
        with self.assertRaises(client.ServerError) as cm:
            client.request({"server": "http://10.0.0.5:8470", "device_id": 1, "device_key": "k"}, "GET", "/x")
        self.assertIn("HTTPS", str(cm.exception))



class ExceptionFlowTest(unittest.TestCase):
    """위험 수용: 단말 요청 → 관리자 승인 → 점수에서 제외 → 취소/만료/해소."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.srv = server.make_server("127.0.0.1", 0, Path(cls.tmp.name) / "srv", quiet=True)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        b = cls.b = Browser(cls.base)
        b.post("/setup", {"username": "admin", "password": "correct-horse-1", "password2": "correct-horse-1"}, False)
        b.post("/login", {"username": "admin", "password": "correct-horse-1"}, False)
        cls.dir = Path(cls.tmp.name) / "PC-EXC"
        results, summary, sysinfo, software, meta, services = agent.run(INSECURE, progress=lambda m: None)
        meta["generated_at"], meta["hostname"] = "2026-12-15 09:00:00", "PC-EXC"
        agent.save(cls.dir / "reports", results, summary, sysinfo, software, meta, services)
        token = (Path(cls.tmp.name) / "srv" / "enroll_token.txt").read_text()
        cls.cfg = client.register(cls.dir, cls.base, token, "0.6.0", "PC-EXC")
        client.sync(cls.dir, cls.cfg)
        cls.fail_id = next(r.id for r in results if r.status == FAIL)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def dev(self):
        with self.srv.db.tx() as c:
            return dict(c.execute("SELECT * FROM devices WHERE id=?", (self.cfg["device_id"],)).fetchone())

    def req(self, check_id, reason="업무용 레거시 장비 연동 때문에 필요", uuid=None):
        return client.request(self.cfg, "POST", "/api/v1/exceptions",
                              {"request_uuid": uuid or os.urandom(16).hex(), "check_id": check_id,
                               "reason": reason, "requester": "PC-EXC\\kim"})

    def test_request_approve_revoke(self):
        before = self.dev()
        self.assertIn(self.fail_id, json.loads(before["fail_ids"]))
        # 검증: 짧은 사유, 양호 항목, 없는 항목
        for cid, reason in ((self.fail_id, "짧음"), ("NOPE-1", "충분히 긴 사유입니다 1234")):
            with self.assertRaises(client.ServerError):
                self.req(cid, reason)
        uid = os.urandom(16).hex()
        r1 = self.req(self.fail_id, uuid=uid)
        self.assertEqual(r1["status"], "pending")
        self.assertEqual(self.req(self.fail_id, uuid=uid)["id"], r1["id"])   # 같은 uuid는 멱등
        with self.assertRaises(client.ServerError):
            self.req(self.fail_id)                                          # 진행 중 건이 있으면 거부
        # 관리자 알림: 메뉴 배지와 목록
        code, body, _ = self.b.get("/exceptions")
        self.assertRegex(body, r'class="nbadge">\d+<')
        self.assertIn("업무용 레거시 장비", body)
        # CSRF 없는 승인은 거부
        code, _, _ = self.b.post(f"/exceptions/{r1['id']}/decide", {"action": "approve"}, csrf=False)
        self.assertEqual(code, 403)
        self.b.post(f"/exceptions/{r1['id']}/decide", {"action": "approve", "days": "30", "note": "보완 통제 확인"})
        after = self.dev()
        self.assertNotIn(self.fail_id, json.loads(after["fail_ids"]))
        self.assertEqual(after["accepted"], 1)
        self.assertGreater(after["score"], before["score"])
        # 단말에는 poll 응답으로 상태가 내려감
        res = client.request(self.cfg, "GET", "/api/v1/commands")
        x = next(e for e in res["exceptions"] if e["id"] == r1["id"])
        self.assertEqual(x["status"], "approved")
        self.assertTrue(res["exceptions_rev"])
        # 단말: 다시 진단하지 않고 최신 보고서·대시보드에 반영
        self.assertTrue(agent.sync_exceptions(self.dir, res))
        self.assertFalse(agent.sync_exceptions(self.dir, res))             # 같은 rev면 다시 만들지 않음
        latest = json.loads((self.dir / "reports" / "latest.json").read_text(encoding="utf-8"))
        self.assertEqual(latest["summary"]["counts"]["ACCEPTED"], 1)
        self.assertIn("위험 수용", (self.dir / "reports" / "dashboard.html").read_text(encoding="utf-8"))
        self.assertFalse(agent.sync_exceptions(self.dir, {"commands": []}))  # 구버전 서버 응답은 무시
        # 새 보고서가 와도 서버가 예외를 다시 적용
        results, summary, sysinfo, software, meta, services = agent.run(INSECURE, progress=lambda m: None)
        meta["generated_at"], meta["hostname"] = "2026-12-16 09:00:00", "PC-EXC"
        agent.save(self.dir / "reports", results, summary, sysinfo, software, meta, services)
        client.sync(self.dir, self.cfg)
        self.assertNotIn(self.fail_id, json.loads(self.dev()["fail_ids"]))
        # 취소하면 점수에 다시 반영
        self.b.get("/exceptions?tab=approved")
        self.b.post(f"/exceptions/{r1['id']}/decide", {"action": "revoke"})
        self.assertIn(self.fail_id, json.loads(self.dev()["fail_ids"]))
        self.assertEqual(self.dev()["score"], before["score"])

    def test_reject_needs_note_and_blocks_retry(self):
        cid = [r for r in json.loads(self.dev()["fail_ids"]) if r != self.fail_id][0]
        r = self.req(cid)
        self.b.get("/exceptions")
        code, body, url = self.b.post(f"/exceptions/{r['id']}/decide", {"action": "reject"})
        self.assertIn("반려 사유", urllib.parse.unquote_plus(url))
        self.b.post(f"/exceptions/{r['id']}/decide", {"action": "reject", "note": "조치 가능"})
        with self.assertRaises(client.ServerError) as cm:
            self.req(cid)
        self.assertIn("24시간", str(cm.exception))

    def test_expire_and_admin_create(self):
        did = self.cfg["device_id"]
        cid = json.loads(self.dev()["fail_ids"])[-1]
        self.b.get(f"/devices/{did}")
        self.b.post(f"/devices/{did}/exceptions", {"check_id": cid, "reason": "관리자 직접 등록 테스트", "days": "10"})
        self.assertNotIn(cid, json.loads(self.dev()["fail_ids"]))
        with self.srv.db.tx() as c:
            c.execute("UPDATE exceptions SET expires='2000-01-01' WHERE device_id=? AND check_id=?", (did, cid))
        code, body, _ = self.b.get("/exceptions?tab=all")
        self.assertIn("만료", body)
        self.assertIn(cid, json.loads(self.dev()["fail_ids"]))

    def test_zz_resolved_when_fixed(self):
        # 마지막에 실행: 조치된(양호) 보고서가 오면 진행 중인 예외가 '해소'로 닫힘
        with self.srv.db.tx() as c:
            open_ids = [r["check_id"] for r in c.execute(
                "SELECT check_id FROM exceptions WHERE device_id=? AND status IN ('pending','approved')",
                (self.cfg["device_id"],))]
        if not open_ids:
            self.req(json.loads(self.dev()["fail_ids"])[0])
        results, summary, sysinfo, software, meta, services = agent.run(SECURE, progress=lambda m: None)
        meta["generated_at"], meta["hostname"] = "2026-12-20 09:00:00", "PC-EXC"
        agent.save(self.dir / "reports", results, summary, sysinfo, software, meta, services)
        client.sync(self.dir, self.cfg)
        with self.srv.db.tx() as c:
            left = c.execute("SELECT COUNT(*) FROM exceptions WHERE device_id=? AND status IN ('pending','approved')",
                             (self.cfg["device_id"],)).fetchone()[0]
            resolved = c.execute("SELECT COUNT(*) FROM exceptions WHERE status='resolved'").fetchone()[0]
        self.assertEqual(left, 0)
        self.assertGreaterEqual(resolved, 1)

    def test_xss_and_csv_injection(self):
        cid = json.loads(self.dev()["fail_ids"])[0]
        with self.srv.db.tx() as c:
            c.execute("INSERT INTO exceptions(device_id,check_id,reason,requester,status,source,created,updated) "
                      "VALUES(?,?,?,?,?,?,?,?)", (self.cfg["device_id"], cid + "-X", "<script>x</script> 사유",
                                                  "=cmd|' /C calc'!A0", "rejected", "agent", "now", "now"))
        code, body, _ = self.b.get("/exceptions?tab=all")
        self.assertNotIn("<script>x</script>", body)
        self.assertEqual(server.csv_safe("=1+1"), "'=1+1")
        self.assertEqual(server.csv_safe("PC-01"), "PC-01")

if __name__ == "__main__":
    unittest.main()
