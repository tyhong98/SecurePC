"""WinSecAgent 설치 파일(Setup.exe) 빌드 스크립트.

Windows 또는 Linux에서 실행할 수 있습니다. 필요한 것: Python 3.9+, NSIS(makensis).
  Windows: https://nsis.sourceforge.io 에서 NSIS 설치
  Ubuntu : sudo apt install nsis

  python build_installer.py

동작:
  1. NuGet에서 Windows용 Python(x64)을 내려받아 설치 파일에 내장합니다 (대상 PC에 Python 불필요).
  2. 불필요한 파일(pip, 헤더 등)을 제거하고 에이전트 코드와 함께 build/stage에 모읍니다.
  3. makensis로 dist/WinSecAgent-Setup-<버전>.exe를 만듭니다.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY_VERSION = "3.12.10"          # 내장할 Windows Python 버전 (NuGet 'python' 패키지)
NUGET_URL = f"https://api.nuget.org/v3-flatcontainer/python/{PY_VERSION}/python.{PY_VERSION}.nupkg"
AGENT_FILES = ["agent.py", "checks.py", "collector.py", "report.py", "tray.py", "client.py", "server.py"]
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

    agent = out / "agent"
    agent.mkdir()
    for f in AGENT_FILES:
        shutil.copy2(ROOT / f, agent / f)
    for f in ("scan.cmd", "status.cmd", "WinSecAgent.cmd"):
        shutil.copy2(ROOT / "installer" / f, out / f)
    shutil.copy2(ROOT / "README.md", out / "README.md")
    icons = out / "icons"
    icons.mkdir()
    for ico in (ROOT / "installer" / "icons").glob("*.ico"):
        shutil.copy2(ico, icons / ico.name)
    shutil.copy2(ROOT / "installer" / "icons" / "app_256.png", icons / "app_256.png")  # 관리자 페이지 로고
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(f"스테이징 완료: {out} ({size / 1e6:.1f} MB)")


def find_makensis() -> str:
    for cand in ("makensis", r"C:\Program Files (x86)\NSIS\makensis.exe", r"C:\Program Files\NSIS\makensis.exe"):
        path = shutil.which(cand) or (cand if Path(cand).exists() else None)
        if path:
            return path
    sys.exit("makensis를 찾을 수 없습니다. NSIS를 설치하세요 (Windows: nsis.sourceforge.io, Ubuntu: apt install nsis).")


def main() -> int:
    version = agent_version()
    build = ROOT / "build"
    out_stage = build / "stage"
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    stage(fetch_python(build / "cache"), out_stage)
    outfile = dist / f"WinSecAgent-Setup-{version}.exe"
    flag = "/" if sys.platform == "win32" else "-"
    cmd = [find_makensis(), f"{flag}V2", f"{flag}DVERSION={version}", f"{flag}DSTAGE={out_stage}",
           f"{flag}DOUTFILE={outfile}", str(ROOT / "installer" / "installer.nsi")]
    print("NSIS 빌드:", " ".join(cmd))
    subprocess.run(cmd, check=True)
    uninst = dist / f"WinSecAgent-Uninstall-{version}.exe"
    subprocess.run([find_makensis(), f"{flag}V2", f"{flag}DVERSION={version}", f"{flag}DOUTFILE={uninst}",
                    str(ROOT / "installer" / "uninstaller.nsi")], check=True)
    for f in (outfile, uninst):
        print(f"\n완료: {f} ({f.stat().st_size / 1e6:.1f} MB)")
        print(f"SHA-256 {hashlib.sha256(f.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
