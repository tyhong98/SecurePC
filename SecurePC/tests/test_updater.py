"""자동 업데이트: 서명 검증, 패키지 검사, 버전 폴더 전환·롤백, 서버 배포 흐름."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import agent  # noqa: E402
import build_installer  # noqa: E402
import client  # noqa: E402
import server  # noqa: E402
import updater  # noqa: E402
from test_server import Browser  # noqa: E402

OPENSSL = shutil.which("openssl")


def gen_key(folder: Path, name="key") -> tuple[Path, dict]:
    priv, pub = folder / f"{name}.pem", folder / f"{name}.pub.pem"
    subprocess.run([OPENSSL, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", str(priv)],
                   check=True, capture_output=True)
    subprocess.run([OPENSSL, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return priv, build_installer.public_key_from_pem(pub.read_text())


def sign(priv: Path, data: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "m").write_bytes(data)
        subprocess.run([OPENSSL, "dgst", "-sha256", "-sign", str(priv), "-out", str(Path(d) / "s"), str(Path(d) / "m")],
                       check=True)
        return (Path(d) / "s").read_bytes()


def make_pkg(priv: Path, version: str, files: dict, *, extra=None, manifest_files=None, tamper=None) -> bytes:
    manifest = {"format": 1, "version": version, "min_runtime": "3.9",
                "files": manifest_files or {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}
    mbytes = json.dumps(manifest).encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("manifest.json", mbytes)
        z.writestr("manifest.sig", sign(priv, mbytes))
        for n, b in files.items():
            z.writestr(f"files/{n}", tamper.get(n, b) if tamper else b)
        for n, b in (extra or {}).items():
            z.writestr(n, b)
    return buf.getvalue()


def real_code(version: str) -> dict:
    """저장소의 실제 코드에서 버전만 바꾼 업데이트 파일."""
    files = {f: (ROOT / f).read_bytes() for f in build_installer.AGENT_FILES}
    for f in ("agent.py", "server.py"):
        files[f] = files[f].replace(f'VERSION = "{server.VERSION}"'.encode(), f'VERSION = "{version}"'.encode())
    files["update_keys.py"] = b"PUBLIC_KEYS = []\n"
    return files


MINI = {"agent.py": b"print('x')\n", "checks.py": b"", "updater.py": b""}


@unittest.skipUnless(OPENSSL, "openssl 필요")
class SignatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.priv, cls.pub = gen_key(Path(cls.tmp.name))
        cls.priv2, cls.pub2 = gen_key(Path(cls.tmp.name), "other")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_pem_parse_matches_openssl(self):
        out = subprocess.run([OPENSSL, "rsa", "-in", str(self.priv), "-noout", "-modulus"],
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(int(out.split("=", 1)[1], 16), int(self.pub["n"], 16))
        self.assertEqual(self.pub["e"], 65537)

    def test_rsa_verify(self):
        sig = sign(self.priv, b"hello")
        self.assertTrue(updater.verify_rsa_pkcs1_sha256(self.pub, b"hello", sig))
        self.assertFalse(updater.verify_rsa_pkcs1_sha256(self.pub, b"hellp", sig))
        self.assertFalse(updater.verify_rsa_pkcs1_sha256(self.pub2, b"hello", sig))
        bad = bytearray(sig)
        bad[-1] ^= 1
        self.assertFalse(updater.verify_rsa_pkcs1_sha256(self.pub, b"hello", bytes(bad)))
        self.assertFalse(updater.verify_rsa_pkcs1_sha256(self.pub, b"hello", sig[1:]))
        self.assertFalse(updater.verify_rsa_pkcs1_sha256(self.pub, b"hello", b"\xff" * len(sig)))

    def test_good_package(self):
        m, files = updater.verify_package(make_pkg(self.priv, "1.2.3", MINI), [self.pub], "1.2.2")
        self.assertEqual(m["version"], "1.2.3")
        self.assertEqual(files, MINI)
        # 키를 여러 개 넣어 두면(키 교체 기간) 어느 쪽이든 통과
        updater.verify_package(make_pkg(self.priv2, "1.2.3", MINI), [self.pub, self.pub2], "1.0.0")

    def test_rejections(self):
        cases = {
            "서명": lambda: updater.verify_package(make_pkg(self.priv2, "2.0.0", MINI), [self.pub], "1.0.0"),
            "해시": lambda: updater.verify_package(make_pkg(self.priv, "2.0.0", MINI, tamper={"checks.py": b"evil"}),
                                                  [self.pub], "1.0.0"),
            "새 버전": lambda: updater.verify_package(make_pkg(self.priv, "1.0.0", MINI), [self.pub], "1.0.0"),
            "허용되지 않는": lambda: updater.verify_package(
                make_pkg(self.priv, "2.0.0", {**MINI, "../x.py": b""}), [self.pub], "1.0.0"),
            "필수": lambda: updater.verify_package(make_pkg(self.priv, "2.0.0", {"agent.py": b""}), [self.pub], "1.0.0"),
            "공개키": lambda: updater.verify_package(make_pkg(self.priv, "2.0.0", MINI), [], "1.0.0"),
            "읽을 수 없": lambda: updater.verify_package(b"not a zip", [self.pub], "1.0.0"),
            "패키지에 파일이 없": lambda: updater.verify_package(
                make_pkg(self.priv, "2.0.0", MINI, manifest_files={**{n: hashlib.sha256(b).hexdigest()
                                                                      for n, b in MINI.items()}, "tray.py": "00"}),
                [self.pub], "1.0.0"),
        }
        for word, fn in cases.items():
            with self.subTest(word):
                with self.assertRaises(updater.UpdateError) as cm:
                    fn()
                self.assertIn(word, str(cm.exception))

    def test_extra_members_are_ignored(self):
        # manifest에 없는 파일(경로 조작 이름 포함)은 설치 대상이 아님
        _, files = updater.verify_package(make_pkg(self.priv, "2.0.0", MINI, extra={"files/../../evil.py": b"x"}),
                                          [self.pub], "1.0.0")
        self.assertEqual(set(files), set(MINI))


@unittest.skipUnless(OPENSSL, "openssl 필요")
class InstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ktmp = tempfile.TemporaryDirectory()
        cls.priv, cls.pub = gen_key(Path(cls.ktmp.name))

    @classmethod
    def tearDownClass(cls):
        cls.ktmp.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.inst = Path(self.tmp.name)
        (self.inst / "agent").mkdir()
        shutil.copy2(ROOT / "installer" / "shim.py", self.inst / "agent" / "agent.py")
        app = self.inst / "app" / "1.0.0"
        app.mkdir(parents=True)
        for n, b in real_code("1.0.0").items():
            (app / n).write_bytes(b)
        (self.inst / "app" / "current").write_text("1.0.0")

    def tearDown(self):
        self.tmp.cleanup()

    def run_entry(self, *args):
        return subprocess.run([sys.executable, "-E", "-s", str(self.inst / "agent" / "agent.py"), *args],
                              capture_output=True, text=True, timeout=120)

    def test_install_switch_and_shim(self):
        r = self.run_entry("selftest")
        self.assertIn("selftest ok 1.0.0", r.stdout, r.stderr)
        m, files = updater.verify_package(make_pkg(self.priv, "1.1.0", real_code("1.1.0")), [self.pub], "1.0.0")
        updater.install(self.inst, m, files, sys.executable)
        root = self.inst / "app"
        self.assertEqual((root / "current").read_text(), "1.1.0")
        self.assertEqual((root / "previous").read_text(), "1.0.0")
        self.assertTrue((root / "pending_boot").exists())
        self.assertIn("selftest ok 1.1.0", self.run_entry("selftest").stdout)
        updater.confirm_boot(self.inst)
        self.assertFalse((root / "pending_boot").exists())

    def test_selftest_failure_keeps_current(self):
        files = real_code("1.1.0")
        files["checks.py"] = b"raise RuntimeError('broken')\n"
        m, files = updater.verify_package(make_pkg(self.priv, "1.1.0", files), [self.pub], "1.0.0")
        with self.assertRaises(updater.UpdateError):
            updater.install(self.inst, m, files, sys.executable)
        self.assertEqual((self.inst / "app" / "current").read_text(), "1.0.0")
        self.assertFalse((self.inst / "app" / "1.1.0").exists())

    def test_shim_rolls_back_after_two_crashes(self):
        root = self.inst / "app"
        bad = root / "1.1.0"
        bad.mkdir()
        (bad / "agent.py").write_text("raise RuntimeError('boom')\n")
        (root / "current").write_text("1.1.0")
        (root / "previous").write_text("1.0.0")
        (root / "pending_boot").write_text(json.dumps({"version": "1.1.0", "failures": 0}))
        self.assertNotEqual(self.run_entry().returncode, 0)
        self.assertEqual((root / "current").read_text(), "1.1.0")     # 한 번은 일시 오류일 수 있음
        self.assertNotEqual(self.run_entry().returncode, 0)
        self.assertEqual((root / "current").read_text(), "1.0.0")
        self.assertEqual(json.loads((root / "rolled_back").read_text()), {"from": "1.1.0", "to": "1.0.0"})
        self.assertIn("selftest ok 1.0.0", self.run_entry("selftest").stdout)

    def test_confirmed_version_is_not_rolled_back(self):
        root = self.inst / "app"
        bad = root / "1.1.0"
        bad.mkdir()
        (bad / "agent.py").write_text("raise RuntimeError('boom')\n")
        (root / "current").write_text("1.1.0")
        (root / "previous").write_text("1.0.0")
        for _ in range(3):
            self.run_entry()
        self.assertEqual((root / "current").read_text(), "1.1.0")

    def test_prune_keeps_current_and_previous(self):
        root = self.inst / "app"
        for v in ("0.1.0", "0.2.0", "0.3.0", "0.9.0"):
            (root / v).mkdir()
            (root / v / "agent.py").write_text("")
        (root / "previous").write_text("0.1.0")
        (root / "x.staging").mkdir()
        updater.prune(self.inst, keep=2)
        left = sorted(p.name for p in root.iterdir() if p.is_dir())
        self.assertEqual(left, ["0.1.0", "0.9.0", "1.0.0"])


@unittest.skipUnless(OPENSSL, "openssl 필요")
class ServerUpdateTest(unittest.TestCase):
    """관리자 업로드 → 배포 대상 지정 → 단말 poll 응답에 제안 → 내려받기 → 결과 보고."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.priv, cls.pub = gen_key(Path(cls.tmp.name))
        cls.patch = mock.patch.object(updater, "load_pubkeys", return_value=[cls.pub])
        cls.patch.start()
        cls.srv = server.make_server("127.0.0.1", 0, Path(cls.tmp.name) / "srv", quiet=True)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        b = cls.b = Browser(cls.base)
        b.post("/setup", {"username": "admin", "password": "correct-horse-1", "password2": "correct-horse-1"}, False)
        b.post("/login", {"username": "admin", "password": "correct-horse-1"}, False)
        token = (Path(cls.tmp.name) / "srv" / "enroll_token.txt").read_text()
        cls.cfg = client.register(Path(cls.tmp.name) / "pc", cls.base, token, "0.6.0", "PC-UPD")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.patch.stop()
        cls.tmp.cleanup()

    def upload(self, data, csrf=None):
        self.b.get("/settings")
        req = urllib.request.Request(self.base + "/settings/updates/upload", data=data, method="POST",
                                     headers={"Content-Type": "application/octet-stream",
                                              "X-CSRF-Token": csrf if csrf is not None else self.b.csrf})
        try:
            with self.b.op.open(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def poll(self, v="0.6.0"):
        return client.request(dict(self.cfg), "GET", f"/api/v1/commands?v={v}")

    def test_flow(self):
        pkg = make_pkg(self.priv, "0.6.1", MINI)
        self.assertEqual(self.upload(pkg, csrf="wrong")[0], 403)
        _, other = gen_key(Path(self.tmp.name), "attacker")
        code, j = self.upload(make_pkg(Path(self.tmp.name) / "attacker.pem", "0.6.1", MINI))
        self.assertEqual(code, 400)
        self.assertIn("서명", j["message"])
        code, j = self.upload(pkg)
        self.assertEqual(code, 200, j)
        self.assertNotIn("update", self.poll())            # 배포 대상을 정하기 전에는 제안하지 않음
        _, body, _ = self.b.get("/settings")
        self.assertIn('<option value="0.6.1" selected>0.6.1 배포</option>', body)   # 최신 패키지 미리 선택

        self.b.post("/settings/updates/target", {"target": "0.6.1", "group": "시험"})
        self.assertIn("update", self.poll())               # 서버 PC(같은 PC 접속)는 그룹과 관계없이 포함
        with self.srv.db.tx() as c:
            dev = dict(c.execute("SELECT * FROM devices WHERE id=?", (self.cfg["device_id"],)).fetchone())
            self.assertIsNone(server.update_offer(c, dev, self.srv.db, server_pc=False))   # 다른 그룹의 일반 PC
            self.assertIsNotNone(server.update_offer(c, dict(dev, grp="시험"), self.srv.db))
        self.b.post("/settings/updates/target", {"target": "0.6.1", "group": ""})
        offer = self.poll()["update"]
        self.assertEqual(offer["version"], "0.6.1")
        self.assertEqual(offer["sha256"], hashlib.sha256(pkg).hexdigest())
        data = client.download(self.cfg, "/api/v1/update/0.6.1", updater.MAX_PACKAGE)
        self.assertEqual(data, pkg)
        with self.assertRaises(client.ServerError):
            client.download(dict(self.cfg, device_key="x" * 30), "/api/v1/update/0.6.1", updater.MAX_PACKAGE)

        # 실패를 보고하면 잠시 다시 제안하지 않음
        client.request(self.cfg, "POST", "/api/v1/update-result", {"status": "failed", "version": "0.6.1",
                                                                   "message": "디스크 부족"})
        self.assertNotIn("update", self.poll())
        _, body, _ = self.b.get("/settings")
        self.assertIn("디스크 부족", body)
        # 설치에 성공하면 버전이 올라가고 더 이상 제안하지 않음
        client.request(self.cfg, "POST", "/api/v1/update-result", {"status": "installed", "version": "0.6.1",
                                                                   "message": "ok"})
        self.assertNotIn("update", self.poll("0.6.1"))
        with self.srv.db.tx() as c:
            self.assertEqual(c.execute("SELECT agent_version FROM devices WHERE id=?",
                                       (self.cfg["device_id"],)).fetchone()[0], "0.6.1")

    def test_zz_agent_apply_update(self):
        """에이전트 쪽 전체 경로: 제안 → 내려받기 → 해시·서명 검증 → 설치 → 전환."""
        inst = Path(self.tmp.name) / "inst"
        app = inst / "app" / "0.6.0"
        app.mkdir(parents=True)
        for n, b in real_code("0.6.0").items():
            (app / n).write_bytes(b)
        (inst / "app" / "current").write_text("0.6.0")
        self.assertEqual(self.upload(make_pkg(self.priv, "0.6.2", real_code("0.6.2")))[0], 200)
        self.b.post("/settings/updates/target", {"target": "0.6.2", "group": ""})
        offer = self.poll()["update"]
        with mock.patch.multiple(agent, VERSIONED=True, INSTALL_DIR=inst, VERSION="0.6.0"), \
                mock.patch.object(agent, "_run_post_update"):
            bad = dict(offer, sha256="0" * 64)
            self.assertEqual(agent.apply_update(self.cfg, bad)[0], "failed")
            self.assertEqual((inst / "app" / "current").read_text(), "0.6.0")
            status, msg = agent.apply_update(self.cfg, offer)
        self.assertEqual(status, "installed", msg)
        self.assertEqual((inst / "app" / "current").read_text(), "0.6.2")


if __name__ == "__main__":
    unittest.main()
