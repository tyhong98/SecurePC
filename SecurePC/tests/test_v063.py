"""0.6.3: 트레이 '내 예외 신청 내역', 요청 즉시 전송, 관리자 화면 새 요청 알림."""
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent  # noqa: E402
import client  # noqa: E402
import exreq  # noqa: E402
import server  # noqa: E402
from checks import FAIL  # noqa: E402
from test_checks import INSECURE  # noqa: E402
from test_server import Browser  # noqa: E402
from test_v061 import write_req  # noqa: E402


class LocalHistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dd = Path(self.tmp.name)
        self.q = exreq.ensure_requests_dir(self.dd)

    def tearDown(self):
        self.tmp.cleanup()

    def test_status_keeps_reason_days_created(self):
        ok = write_req(self.q, "ACC-01", days=365)
        exreq.process_queue(self.dd, lambda p: {"status": "pending"})
        wait = write_req(self.q, "ACC-02", days=30)

        def down(p):
            raise OSError("연결 실패")
        exreq.process_queue(self.dd, down)
        st = exreq.load_status(self.dd)
        self.assertEqual((st[wait]["status"], st[wait]["days"]), ("waiting", 30))
        self.assertIn("레거시", st[wait]["reason"])
        bad = write_req(self.q, "ACC-03", reason="짧음")
        exreq.process_queue(self.dd, lambda p: {"status": "pending"})
        st = exreq.load_status(self.dd)
        self.assertEqual(st[ok]["status"], "sent")
        self.assertEqual(st[ok]["days"], 365)
        self.assertIn("레거시", st[ok]["reason"])
        self.assertTrue(st[ok]["created"])
        self.assertEqual(st[wait]["status"], "sent")                 # 다음 실행 때 전송됨
        self.assertEqual(st[bad]["status"], "error")
        self.assertEqual(st[bad]["reason"], "짧음")

    def test_history_rows(self):
        exc = [
            {"request_uuid": "a" * 32, "check_id": "ACC-01", "status": "approved", "until": None, "req_days": 0,
             "reason": "사유 A", "source": "agent", "created": "2027-01-01 08:00:00", "decided": "2027-01-01 09:00:00"},
            {"request_uuid": "b" * 32, "check_id": "ACC-02", "status": "rejected", "note": "대체 통제 없음",
             "reason": "사유 B", "source": "agent", "created": "2027-01-02 08:00:00", "decided": "2027-01-02 09:00:00"},
            {"request_uuid": "c" * 32, "check_id": "ACC-03", "status": "approved", "until": "2027-03-01",
             "reason": "관리자", "source": "admin", "created": "2027-01-03 08:00:00"},
            {"request_uuid": "e" * 32, "check_id": "ACC-05", "status": "pending", "reason": "사유 E",
             "source": "agent", "created": "2027-01-04 08:00:00", "req_days": 90},
        ]
        status = {"d" * 32: {"check_id": "ACC-04", "status": "waiting", "days": 30, "reason": "사유 D",
                             "created": "2027-01-05 08:00:00", "message": "서버에 연결하지 못해 다음에 다시 보냅니다"},
                  "f" * 32: {"check_id": "ACC-06", "status": "error", "message": "사유를 10자 이상",
                             "reason": "짧음", "created": "2027-01-00 08:00:00"},
                  "e" * 32: {"check_id": "ACC-05", "status": "sent", "days": 90, "reason": "사유 E"}}
        rows = exreq.history_rows(exc, status, {"ACC-01": "Guest 계정"})
        by = {r["item"].split()[0]: r for r in rows}
        self.assertNotIn("ACC-03", by)                       # 관리자 등록은 '내 신청'이 아님
        self.assertEqual(by["ACC-01"]["item"], "ACC-01 Guest 계정")
        self.assertEqual((by["ACC-01"]["state"], by["ACC-01"]["until"], by["ACC-01"]["period"]), ("승인", "영구", "영구"))
        self.assertEqual(by["ACC-02"]["state"], "반려")
        self.assertIn("대체 통제 없음", by["ACC-02"]["note"])
        self.assertEqual((by["ACC-04"]["state"], by["ACC-04"]["period"]), ("전송 대기", "30일"))
        self.assertEqual(by["ACC-05"]["state"], "승인 대기")   # 서버 상태가 로컬 기록보다 우선, 중복 없음
        self.assertEqual(sum(1 for r in rows if r["item"].startswith("ACC-05")), 1)
        self.assertEqual(by["ACC-06"]["state"], "오류")
        self.assertEqual(rows[0]["item"].split()[0], "ACC-04")   # 최신순
        for r in rows:
            self.assertTrue(all(isinstance(v, str) for v in r.values()))

    def test_history_script_safe_and_short(self):
        path = Path(self.tmp.name) / "it's a dir" / "spc_hist_x.json"
        script = exreq.history_script(path)
        m = re.search(r"\$cfg = @'\n(.*)\n'@", script, re.S)
        self.assertEqual(json.loads(m.group(1))["data"], str(path))
        self.assertNotIn("'@", m.group(1))
        self.assertLess(len(" ".join(exreq._ps_argv(script))), 32000)   # 데이터는 파일로 넘기므로 항상 짧음
        items = [{"id": f"X-{i:02d}", "label": "가" * 120, "title": "t"} for i in range(30)]
        self.assertLess(len(" ".join(exreq.ps_command(items, Path("C:/x")))), 32000)

    def test_form_triggers_sync(self):
        self.assertIn(r"'/Run','/TN','\SecurePC\ServerSync'", exreq.PS_TEMPLATE)


class AdminAlertTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.srv = server.make_server("127.0.0.1", 0, Path(cls.tmp.name) / "srv", quiet=True)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        b = cls.b = Browser(cls.base)
        b.post("/setup", {"username": "admin", "password": "correct-horse-1", "password2": "correct-horse-1"}, False)
        b.post("/login", {"username": "admin", "password": "correct-horse-1"}, False)
        cls.dir = Path(cls.tmp.name) / "PC-A"
        results, summary, sysinfo, software, meta, services = agent.run(INSECURE, progress=lambda m: None)
        meta["generated_at"], meta["hostname"] = "2026-12-15 09:00:00", "PC-A"
        agent.save(cls.dir / "reports", results, summary, sysinfo, software, meta, services)
        token = (Path(cls.tmp.name) / "srv" / "enroll_token.txt").read_text()
        cls.cfg = client.register(cls.dir, cls.base, token, "0.6.2", "PC-A")
        client.sync(cls.dir, cls.cfg)
        cls.fails = [r.id for r in results if r.status == FAIL]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def summary(self, since=None):
        _, body, _ = self.b.get("/api/admin/pending-summary" + (f"?since={since}" if since is not None else ""))
        return json.loads(body)

    def test_alert_flow(self):
        # 로그인하지 않으면 리다이렉트 없이 401 JSON
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(self.base + "/api/admin/pending-summary", timeout=10)
        self.assertEqual(cm.exception.code, 401)
        self.assertEqual(json.loads(cm.exception.read())["error"], "unauthorized")

        _, page, _ = self.b.get("/")
        self.assertIn('id="exc-badge" class="nbadge" hidden>', page)
        self.assertNotRegex(page, r"<script>(?!</script>)")          # 인라인 스크립트 없음
        first = self.summary()
        self.assertEqual(first["count"], 0)

        q = exreq.ensure_requests_dir(self.dir)
        u = write_req(q, self.fails[0], days=30)
        send = lambda p: client.request(self.cfg, "POST", "/api/v1/exceptions", p)  # noqa: E731
        self.assertEqual(exreq.process_queue(self.dir, send)[0][:2], (u, "sent"))
        s0 = self.summary()
        self.assertEqual((s0["count"], s0["items"]), (1, []))            # 기준점만 (처음 접속 시 알림 폭주 방지)
        new = self.summary(s0["latest_id"] - 1)
        self.assertEqual(new["items"][0]["pc"], "PC-A")
        self.assertEqual(new["items"][0]["check_id"], self.fails[0])
        self.assertTrue(new["items"][0]["title"])
        self.assertEqual(self.summary(s0["latest_id"])["items"], [])
        _, page, _ = self.b.get("/")
        self.assertRegex(page, r'class="nbadge">1<')

        # 단말에 내려가는 상태에 요청·처리 시각과 출처가 포함
        res = client.request(self.cfg, "GET", "/api/v1/commands")
        x = [e for e in res["exceptions"] if e["request_uuid"] == u][0]
        self.assertEqual(x["source"], "agent")
        self.assertTrue(x["created"])
        self.b.post(f"/exceptions/{x['id']}/decide", {"action": "approve", "days": "30", "back": "/exceptions"})
        self.assertEqual(self.summary()["count"], 0)
        res = client.request(self.cfg, "GET", "/api/v1/commands")
        x = [e for e in res["exceptions"] if e["request_uuid"] == u][0]
        self.assertTrue(x["decided"])
        rows = exreq.history_rows(res["exceptions"], exreq.load_status(self.dir))
        self.assertEqual(rows[0]["state"], "승인")

    def test_app_js(self):
        _, js, _ = self.b.get("/static/app.js")
        self.assertIn("pending-summary", js)
        self.assertIn("textContent", js)
        self.assertNotIn("innerHTML", js)
        _, page, _ = self.b.get("/exceptions")
        self.assertIn("data-notify", page)


if __name__ == "__main__":
    unittest.main()
