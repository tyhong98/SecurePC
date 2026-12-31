"""0.6.1: 트레이 예외 요청(요청 폴더 → SYSTEM 전송), 기간·영구 지정, 업데이트 변경 내용·배포 이력."""
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from datetime import date, timedelta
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


def write_req(d: Path, check_id, reason="업무용 레거시 장비 연동 때문에 필요", days=90, uuid=None, **extra):
    uuid = uuid or os.urandom(16).hex()
    body = {"request_uuid": uuid, "check_id": check_id, "reason": reason, "days": days,
            "requester": "PC\\kim", **extra}
    (d / f"{uuid}.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(body, ensure_ascii=False).encode())  # BOM 허용
    return uuid


class QueueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dd = Path(self.tmp.name)
        self.q = exreq.ensure_requests_dir(self.dd)

    def tearDown(self):
        self.tmp.cleanup()

    def test_validate_and_send(self):
        sent = []
        ok = write_req(self.q, "ACC-01", days=0)
        short = write_req(self.q, "ACC-02", reason="짧음")
        bad_id = write_req(self.q, "../etc")
        (self.q / "readme.txt").write_text("무시")
        mismatch = os.urandom(16).hex()
        (self.q / f"{mismatch}.json").write_text(json.dumps({"request_uuid": "0" * 32, "check_id": "ACC-01",
                                                             "reason": "x" * 20}))
        res = {u: st for u, st, _ in exreq.process_queue(self.dd, lambda p: sent.append(p) or {"status": "pending"})}
        self.assertEqual(res[ok], "sent")
        for u in (short, bad_id, mismatch):
            self.assertEqual(res[u], "error")
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["days"], 0)
        self.assertEqual(sent[0]["requester"], "PC\\kim (확인 안 됨)")   # Windows가 아니면 파일 소유자를 알 수 없음
        self.assertEqual(sorted(p.name for p in self.q.iterdir()), ["readme.txt"])
        st = exreq.load_status(self.dd)
        self.assertEqual(st[ok]["status"], "sent")
        self.assertIn("10자", st[short]["message"])

    def test_server_down_keeps_request(self):
        class Down(Exception):
            status = None
        u = write_req(self.q, "ACC-01")

        def fail(p):
            raise Down("연결 실패")
        self.assertEqual(exreq.process_queue(self.dd, fail)[0][1], "waiting")
        self.assertTrue((self.q / f"{u}.json").exists())
        # 7일이 지나면 포기
        later = time.time() + 8 * 86400
        self.assertEqual(exreq.process_queue(self.dd, fail, now=lambda: later)[0][1], "error")
        self.assertFalse((self.q / f"{u}.json").exists())

    def test_server_rejection_is_final(self):
        class Rejected(Exception):
            status = 422
        write_req(self.q, "ACC-01")

        def rej(p):
            raise Rejected("이미 진행 중인 요청이 있습니다")
        self.assertEqual(exreq.process_queue(self.dd, rej)[0][1], "error")
        self.assertEqual(list(self.q.glob("*.json")), [])

    def test_oversized_and_symlink_ignored(self):
        big = os.urandom(16).hex()
        (self.q / f"{big}.json").write_bytes(b" " * (exreq.MAX_FILE + 10))
        secret = self.dd / "secret.json"
        secret.write_text(json.dumps({"request_uuid": "a" * 32, "check_id": "ACC-01", "reason": "x" * 20}))
        os.symlink(secret, self.q / ("a" * 32 + ".json"))
        sent = []
        out = dict((u, s) for u, s, _ in exreq.process_queue(self.dd, lambda p: sent.append(p) or {}))
        self.assertEqual(out[big], "error")
        self.assertEqual(out["a" * 32], "error")
        self.assertEqual(sent, [])
        self.assertTrue(secret.exists())        # 링크가 가리키는 파일은 건드리지 않음

    def test_ps_script(self):
        items = [{"id": "ACC-01", "label": "ACC-01  암호 '정책' (취약)\n'@"}]
        script = exreq.ps_script(items, Path(r"C:\ProgramData\SecurePC\requests"))
        cfg = script.split("@'\n", 1)[1].split("\n'@", 1)[0]
        self.assertEqual(json.loads(cfg)["items"], items)        # here-string이 값 때문에 끊기지 않음
        self.assertEqual(json.loads(cfg)["periods"][-1], {"days": 0, "label": "영구"})
        cmd = exreq.ps_command(items, Path("C:/x"))
        self.assertLess(len(" ".join(cmd)), 32000)               # Windows 명령줄 길이 제한

    def test_request_items_excludes_busy(self):
        rep = self.dd / "reports"
        rep.mkdir()
        (rep / "latest.json").write_text(json.dumps({"results": [
            {"id": "ACC-01", "title": "a", "status": "FAIL"}, {"id": "ACC-02", "title": "b", "status": "WARN"},
            {"id": "ACC-03", "title": "c", "status": "PASS"}]}))
        items = exreq.request_items(rep, [{"check_id": "ACC-01", "status": "pending"}])
        self.assertEqual([i["id"] for i in items], ["ACC-02"])


class PeriodAndHistoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.srv = server.make_server("127.0.0.1", 0, Path(cls.tmp.name) / "srv", quiet=True)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        b = cls.b = Browser(cls.base)
        b.post("/setup", {"username": "admin", "password": "correct-horse-1", "password2": "correct-horse-1"}, False)
        b.post("/login", {"username": "admin", "password": "correct-horse-1"}, False)
        cls.dir = Path(cls.tmp.name) / "PC-P"
        results, summary, sysinfo, software, meta, services = agent.run(INSECURE, progress=lambda m: None)
        meta["generated_at"], meta["hostname"] = "2026-12-15 09:00:00", "PC-P"
        agent.save(cls.dir / "reports", results, summary, sysinfo, software, meta, services)
        token = (Path(cls.tmp.name) / "srv" / "enroll_token.txt").read_text()
        cls.cfg = client.register(cls.dir, cls.base, token, "0.6.1", "PC-P")
        client.sync(cls.dir, cls.cfg)
        cls.fails = [r.id for r in results if r.status == FAIL]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def exc(self, check_id):
        with self.srv.db.tx() as c:
            return dict(c.execute("SELECT * FROM exceptions WHERE check_id=? ORDER BY id DESC",
                                  (check_id,)).fetchone())

    def test_queue_to_server_with_permanent(self):
        q = exreq.ensure_requests_dir(self.dir)
        u = write_req(q, self.fails[0], days=0)
        agent_send = lambda p: client.request(self.cfg, "POST", "/api/v1/exceptions", p)  # noqa: E731
        self.assertEqual(exreq.process_queue(self.dir, agent_send)[0][:2], (u, "sent"))
        x = self.exc(self.fails[0])
        self.assertEqual(x["req_days"], 0)
        _, body, _ = self.b.get("/exceptions")
        self.assertIn("요청 기간 영구", body)
        self.assertRegex(body, r'<option value="0" selected>영구</option>')   # 요청한 기간이 기본 선택
        self.b.post(f"/exceptions/{x['id']}/decide", {"action": "approve", "days": "0", "back": "/exceptions"})
        x = self.exc(self.fails[0])
        self.assertEqual(x["status"], "approved")
        self.assertIsNone(x["expires"])
        with self.srv.db.tx() as c:
            server.expire_exceptions(c)                          # 영구는 만료되지 않음
        self.assertEqual(self.exc(self.fails[0])["status"], "approved")
        res = client.request(self.cfg, "GET", "/api/v1/commands")
        item = next(i for i in res["exceptions"] if i["check_id"] == self.fails[0])
        self.assertIsNone(item["until"])

    def test_admin_changes_period(self):
        r = client.request(self.cfg, "POST", "/api/v1/exceptions",
                           {"request_uuid": os.urandom(16).hex(), "check_id": self.fails[1],
                            "reason": "업무용 레거시 장비 연동 때문에 필요", "days": 365})
        self.b.get("/exceptions")
        self.b.post(f"/exceptions/{r['id']}/decide", {"action": "approve", "days": "30", "back": "/exceptions"})
        self.assertEqual(self.exc(self.fails[1])["expires"], (date.today() + timedelta(days=30)).isoformat())
        _, body, _ = self.b.get("/settings")
        self.assertIn("요청 1년 → 30일", body)                   # 감사 로그에 변경 기록

    def test_update_notes_and_history(self):
        with self.srv.db.tx() as c:
            server.update_history_add(c, "admin", "배포", "0.6.1", "모든 단말", "트레이 예외 요청")
        self.b.get("/settings")
        self.b.post("/settings/updates/note", {"version": "0.6.1", "note": "트레이 예외 요청 추가"})
        _, body, _ = self.b.get("/settings")
        self.assertIn("배포 이력", body)
        self.assertIn("변경 내용 수정", body)
        self.assertRegex(body, r"<td>\d\d-\d\d-\d\d \d\d:\d\d</td><td>배포</td><td>0\.6\.1</td>")
        self.assertEqual(server.short_ts("2026-12-21 14:05:33"), "26-12-21 14:05")
        ids = re.findall(r'name="ids" value="(\d+)"', body)
        self.assertTrue(ids)
        # 비밀번호가 틀리면 지우지 않음
        self.b.post("/settings/updates/history/delete", {"ids": ids[0], "password": "wrong-password"})
        _, body2, _ = self.b.get("/settings")
        self.assertIn(f'name="ids" value="{ids[0]}"', body2)
        self.assertIn("배포 이력 삭제 실패", body2)
        import urllib.parse
        data = urllib.parse.urlencode([("ids", i) for i in ids] + [("password", "correct-horse-1"),
                                                                    ("_csrf", self.b.csrf)]).encode()
        self.b.op.open(urllib.request.Request(self.base + "/settings/updates/history/delete", data=data), timeout=10)
        _, body3, _ = self.b.get("/settings")
        self.assertNotIn('name="ids"', body3)
        self.assertIn(f"배포 이력 삭제</td><td>{len(ids)}건:", body3)   # 감사 로그에 남음


class SyncNowTest(unittest.TestCase):
    def test_mark_synced(self):
        with tempfile.TemporaryDirectory() as d:
            agent.allow_user_sync()                      # Windows가 아니면 아무것도 하지 않음
            agent.mark_synced(Path(d))
            data = json.loads((Path(d) / "last_sync.json").read_text(encoding="utf-8"))
            self.assertRegex(data["time"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
            self.assertEqual(data["version"], agent.VERSION)
            self.assertEqual([p.name for p in Path(d).iterdir()], ["last_sync.json"])   # 임시 파일 남지 않음


if __name__ == "__main__":
    unittest.main()
