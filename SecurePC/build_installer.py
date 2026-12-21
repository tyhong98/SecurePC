r"""SecurePC 설치 파일(Setup.exe) 빌드 스크립트.

Windows 또는 Linux에서 실행할 수 있습니다. 필요한 것: Python 3.9+, NSIS(makensis).
  Windows: https://nsis.sourceforge.io 에서 NSIS 설치
  Ubuntu : sudo apt install nsis

  python build_installer.py              설치 파일 + (서명 키가 있으면) 업데이트 패키지
  python build_installer.py --update     업데이트 패키지만 (NSIS 불필요)
  python build_installer.py --gen-key 폴더   서명 키 만들기 (처음 한 번)

자동 업데이트 서명 (0.6.0+):
  - 공개키: installer/update_keys/*.pem (저장소에 커밋, 설치 파일에 들어감)
  - 개인키: 환경 변수 SECUREPC_SIGNING_KEY 또는 --key 로 경로 지정. 저장소에 절대 넣지 마세요.
  - 서명에는 openssl이 필요합니다 (Git for Windows에 포함: C:\Program Files\Git\usr\bin\openssl.exe).

동작:
  1. NuGet에서 Windows용 Python(x64)을 내려받아 설치 파일에 내장합니다 (대상 PC에 Python 불필요).
  2. 불필요한 파일(pip, 헤더 등)을 제거하고 에이전트 코드와 함께 build/stage에 모읍니다.
  3. makensis로 dist/SecurePC-Setup-<버전>.exe를 만듭니다.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY_VERSION = "3.12.10"          # 내장할 Windows Python 버전 (NuGet 'python' 패키지)
NUGET_URL = f"https://api.nuget.org/v3-flatcontainer/python/{PY_VERSION}/python.{PY_VERSION}.nupkg"
AGENT_FILES = ["agent.py", "checks.py", "collector.py", "report.py", "tray.py", "client.py", "server.py",
               "updater.py", "exreq.py"]
SHIM_NAMES = ["agent.py", "tray.py", "server.py"]   # <설치>\agent\에 놓이는 고정 진입점
KEYS_DIR = ROOT / "installer" / "update_keys"
MIN_RUNTIME = "3.12"
TRIM = ["include", "libs", "Lib/site-packages/pip", "Lib/ensurepip", "Lib/idlelib", "Lib/lib2to3",
        "Lib/pydoc_data", "Lib/turtledemo", "Lib/tkinter", "Lib/test", "Lib/unittest/test",
        "DLLs/_msi.pyd", "DLLs/winsound.pyd"]


def agent_version() -> str:
    m = re.search(r'^VERSION = "([\d.]+)"', (ROOT / "agent.py").read_text(encoding="utf-8"), re.M)
    return m[1]


def fetch_python(cache: Path) -> Path:
    pkg = cache / f"python.{PY_VERSION}.nupkg"
    if not pkg.exists():
        print(f"Windows Python {PY_VERSION} 다운로드: {NUGET_URL}")
        cache.mkdir(parents=True, exist_ok=True)
        tmp = pkg.with_suffix(".part")
        with urllib.request.urlopen(NUGET_URL, timeout=120) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
        tmp.rename(pkg)
    print(f"  SHA-256 {hashlib.sha256(pkg.read_bytes()).hexdigest()}")
    return pkg


def stage(pkg: Path, out: Path):
    if out.exists():
        shutil.rmtree(out)
    py = out / "python"
    with zipfile.ZipFile(pkg) as z:
        for info in z.infolist():
            if not info.filename.startswith("tools/") or info.is_dir():
                continue
            dest = py / info.filename[len("tools/"):]
            dest.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
    for rel in TRIM:
        p = py / rel
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()
    for p in py.glob("Lib/site-packages/pip-*"):
        shutil.rmtree(p)
    for p in list(py.rglob("__pycache__")):
        shutil.rmtree(p)

    # 0.6.0+: 코드는 app\<버전>\, 고정 진입점은 agent\ (자동 업데이트가 app 안의 버전만 바꿉니다)
    version = agent_version()
    code = out / "app" / version
    code.mkdir(parents=True)
    for name, body in code_files().items():
        (code / name).write_bytes(body)
    (out / "app" / "current").write_text(version, encoding="utf-8")
    agent = out / "agent"
    agent.mkdir()
    for name in SHIM_NAMES:
        shutil.copy2(ROOT / "installer" / "shim.py", agent / name)
    for f in ("scan.cmd", "status.cmd", "SecurePC.cmd"):
        shutil.copy2(ROOT / "installer" / f, out / f)
    shutil.copy2(ROOT / "README.md", out / "README.md")
    icons = out / "icons"
    icons.mkdir()
    for ico in (ROOT / "installer" / "icons").glob("*.ico"):
        shutil.copy2(ico, icons / ico.name)
    shutil.copy2(ROOT / "installer" / "icons" / "app_256.png", icons / "app_256.png")  # 관리자 페이지 로고
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(f"스테이징 완료: {out} ({size / 1e6:.1f} MB)")


# ===================================================================== 서명
def _der_read(buf: bytes, i: int) -> tuple[int, bytes, int]:
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + ln], i + ln


def public_key_from_pem(text: str) -> dict:
    """PEM 공개키(SubjectPublicKeyInfo 또는 RSAPublicKey)에서 n, e를 꺼냅니다."""
    m = re.search(r"-----BEGIN (RSA )?PUBLIC KEY-----(.+?)-----END", text, re.S)
    if not m:
        raise ValueError("PEM 공개키가 아닙니다")
    der = base64.b64decode("".join(m[2].split()))
    _, seq, _ = _der_read(der, 0)
    if not m[1]:                                   # SubjectPublicKeyInfo: SEQ{ algId, BIT STRING{ RSAPublicKey } }
        _, _, j = _der_read(seq, 0)
        tag, bits, _ = _der_read(seq, j)
        if tag != 0x03:
            raise ValueError("RSA 공개키가 아닙니다")
        _, seq, _ = _der_read(bits[1:], 0)
    _, n, j = _der_read(seq, 0)
    _, e, _ = _der_read(seq, j)
    n_int = int.from_bytes(n, "big")
    if n_int.bit_length() < 2048:
        raise ValueError("2048비트 이상 RSA 키가 필요합니다")
    return {"n": format(n_int, "x"), "e": int.from_bytes(e, "big")}


def code_files() -> dict[str, bytes]:
    """설치·업데이트에 들어갈 코드 (공개키 파일 update_keys.py 포함)."""
    files = {f: (ROOT / f).read_bytes() for f in AGENT_FILES}
    pems = sorted(KEYS_DIR.glob("*.pem")) if KEYS_DIR.is_dir() else []
    if not pems:
        sys.exit(f"업데이트 공개키가 없습니다: {KEYS_DIR}\\*.pem\n"
                 "먼저 'python build_installer.py --gen-key 개인키_보관_폴더'로 키를 만드세요 (README 참고).")
    keys = [public_key_from_pem(p.read_text(encoding="ascii")) for p in pems]
    files["update_keys.py"] = ('"""자동 업데이트 서명 공개키 (build_installer.py가 만듦, 직접 고치지 마세요)."""\n'
                               f"PUBLIC_KEYS = {json.dumps(keys, indent=1)}\n").encode("utf-8")
    return files


def find_openssl() -> str:
    for cand in ("openssl", r"C:\Program Files\Git\usr\bin\openssl.exe", r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        path = shutil.which(cand) or (cand if Path(cand).exists() else None)
        if path:
            return path
    sys.exit("openssl을 찾을 수 없습니다. Git for Windows를 설치하거나 openssl 경로를 PATH에 추가하세요.")


def gen_key(folder: Path) -> int:
    folder.mkdir(parents=True, exist_ok=True)
    priv = folder / "securepc_signing_key.pem"
    if priv.exists():
        sys.exit(f"이미 키가 있습니다: {priv} (덮어쓰지 않습니다)")
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    pub = KEYS_DIR / f"key-{datetime.now():%Y%m%d}.pem"
    ossl = find_openssl()
    subprocess.run([ossl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", str(priv)],
                   check=True)
    subprocess.run([ossl, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True)
    public_key_from_pem(pub.read_text(encoding="ascii"))
    print(f"\n개인키: {priv}\n  → 다른 곳(USB 등)에도 백업하세요. 잃어버리면 업데이트를 배포할 수 없고,"
          f" 유출되면 누구나 가짜 업데이트를 만들 수 있습니다. 저장소에 넣지 마세요.\n"
          f"공개키: {pub}\n  → 저장소에 커밋하세요 (설치 파일에 들어갑니다).\n"
          f"이후 빌드할 때: set SECUREPC_SIGNING_KEY={priv}")
    return 0


def build_update(dist: Path, key: Path, notes: str = "") -> Path:
    """서명된 업데이트 패키지 dist/SecurePC-Update-<버전>.zip을 만듭니다."""
    sys.path.insert(0, str(ROOT))
    import updater
    version = agent_version()
    files = code_files()
    manifest = {"format": 1, "version": version, "built": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "min_runtime": MIN_RUNTIME, "notes": notes,
                "files": {n: hashlib.sha256(b).hexdigest() for n, b in sorted(files.items())}}
    mbytes = json.dumps(manifest, ensure_ascii=False, indent=1).encode("utf-8")
    tmpdir = ROOT / "build" / "sign"
    tmpdir.mkdir(parents=True, exist_ok=True)
    (tmpdir / "manifest.json").write_bytes(mbytes)
    subprocess.run([find_openssl(), "dgst", "-sha256", "-sign", str(key), "-out", str(tmpdir / "manifest.sig"),
                    str(tmpdir / "manifest.json")], check=True)
    sig = (tmpdir / "manifest.sig").read_bytes()
    out = dist / f"SecurePC-Update-{version}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", mbytes)
        z.writestr("manifest.sig", sig)
        for n, b in sorted(files.items()):
            z.writestr(f"files/{n}", b)
    shutil.rmtree(tmpdir)
    # 설치 파일에 들어가는 공개키로 실제 검증이 되는지 확인 (키가 서로 맞지 않으면 여기서 실패)
    keys = json.loads(files["update_keys.py"].decode().split("PUBLIC_KEYS = ", 1)[1])
    updater.verify_package(out.read_bytes(), keys, "0.0.0")
    print(f"업데이트 패키지: {out} ({out.stat().st_size / 1e3:.0f} KB, 서명 검증 통과)")
    return out


def find_makensis() -> str:
    for cand in ("makensis", r"C:\Program Files (x86)\NSIS\makensis.exe", r"C:\Program Files\NSIS\makensis.exe"):
        path = shutil.which(cand) or (cand if Path(cand).exists() else None)
        if path:
            return path
    sys.exit("makensis를 찾을 수 없습니다. NSIS를 설치하세요 (Windows: nsis.sourceforge.io, Ubuntu: apt install nsis).")


def main() -> int:
    ap = argparse.ArgumentParser(description="SecurePC 설치 파일·업데이트 패키지 빌드")
    ap.add_argument("--update", action="store_true", help="업데이트 패키지만 만들기")
    ap.add_argument("--key", help="서명 개인키 경로 (기본: 환경 변수 SECUREPC_SIGNING_KEY)")
    ap.add_argument("--notes", default="", help="업데이트 설명 (관리자 페이지에 표시)")
    ap.add_argument("--gen-key", metavar="FOLDER", help="서명 키를 만들어 FOLDER에 개인키 저장")
    args = ap.parse_args()
    if args.gen_key:
        return gen_key(Path(args.gen_key))
    key = args.key or os.environ.get("SECUREPC_SIGNING_KEY")
    if key and not Path(key).is_file():
        sys.exit(f"서명 개인키를 찾을 수 없습니다: {key}")
    dist = ROOT / "dist"
    if args.update:
        if not key:
            sys.exit("서명 개인키가 필요합니다: --key 경로 또는 환경 변수 SECUREPC_SIGNING_KEY")
        dist.mkdir(exist_ok=True)
        build_update(dist, Path(key), args.notes)
        return 0
    version = agent_version()
    build = ROOT / "build"
    out_stage = build / "stage"
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    stage(fetch_python(build / "cache"), out_stage)
    outfile = dist / f"SecurePC-Setup-{version}.exe"
    flag = "/" if sys.platform == "win32" else "-"
    cmd = [find_makensis(), f"{flag}V2", f"{flag}DVERSION={version}", f"{flag}DSTAGE={out_stage}",
           f"{flag}DOUTFILE={outfile}", str(ROOT / "installer" / "installer.nsi")]
    print("NSIS 빌드:", " ".join(cmd))
    subprocess.run(cmd, check=True)
    uninst = dist / f"SecurePC-Uninstall-{version}.exe"
    subprocess.run([find_makensis(), f"{flag}V2", f"{flag}DVERSION={version}", f"{flag}DOUTFILE={uninst}",
                    str(ROOT / "installer" / "uninstaller.nsi")], check=True)
    for f in (outfile, uninst):
        print(f"\n완료: {f} ({f.stat().st_size / 1e6:.1f} MB)")
        print(f"SHA-256 {hashlib.sha256(f.read_bytes()).hexdigest()}")
    if key:
        build_update(dist, Path(key), args.notes)
    else:
        print("\n서명 개인키가 지정되지 않아 업데이트 패키지는 만들지 않았습니다 (SECUREPC_SIGNING_KEY).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
