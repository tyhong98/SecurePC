"""자동 업데이트: 서명 검증, 패키지 검사, 버전 폴더 설치와 전환, 롤백.

설치 구조 (자동 업데이트 지원 설치본, 0.6.0 이상)
  <설치>\\agent\\agent.py, tray.py, server.py   진입점(shim). 예약 작업과 자동 실행이 이 경로를 가리킵니다
  <설치>\\app\\<버전>\\*.py                       실제 코드
  <설치>\\app\\current                           현재 버전 (한 줄)
  <설치>\\app\\previous                          직전 버전 (롤백용)
  <설치>\\app\\pending_boot                      새 버전 확인 전 표시 (JSON)

보안
  업데이트 패키지는 개발자 PC에만 있는 RSA 개인키로 서명합니다. 단말은 설치 파일에 들어 있는
  공개키(update_keys.py)로만 검증하므로, 관리 서버가 탈취되어도 가짜 코드를 실행시킬 수 없습니다.
  다운그레이드는 거부합니다 (되돌리려면 옛 코드를 새 버전 번호로 다시 서명해 배포).

패키지 (zip)
  manifest.json  {"format": 1, "version": "0.6.1", "created": "...", "min_runtime": "3.12",
                  "files": {"agent.py": "<sha256>", ...}}
  manifest.sig   manifest.json 바이트에 대한 RSA PKCS#1 v1.5 SHA-256 서명
  files/<이름>    코드 파일
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

MAX_PACKAGE = 10 * 1024 * 1024      # 압축 파일 크기 상한
MAX_TOTAL = 20 * 1024 * 1024        # 풀었을 때 전체 크기 상한
MAX_FILES = 64
FILE_RE = re.compile(r"[a-z][a-z0-9_]{0,40}\.py")          # 허용 파일 이름 (폴더 없음)
VERSION_RE = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
KEEP_VERSIONS = 3

# SHA-256 DigestInfo (RFC 8017 9.2)
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


class UpdateError(Exception):
    pass


def vtuple(v: str) -> tuple[int, ...]:
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        raise UpdateError(f"버전 형식이 올바르지 않습니다: {v!r}")
    return tuple(int(x) for x in v.split("."))


# ================================================================ 서명 검증
def verify_rsa_pkcs1_sha256(pub: dict, message: bytes, sig: bytes) -> bool:
    """RSA PKCS#1 v1.5 + SHA-256 서명 검증.

    복호화 결과를 해석하지 않고, 기대하는 전체 인코딩을 직접 만들어 바이트 단위로 비교합니다
    (Bleichenbacher 계열 위조 방지).
    """
    try:
        n, e = int(pub["n"], 16), int(pub["e"])
    except (KeyError, TypeError, ValueError):
        return False
    k = (n.bit_length() + 7) // 8
    if k < 256 or e < 3 or len(sig) != k:        # 2048비트 미만 키는 받지 않음
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_PREFIX + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def load_pubkeys() -> list[dict]:
    """빌드할 때 만들어 넣은 공개키 목록. 없으면 자동 업데이트를 쓸 수 없습니다."""
    try:
        import update_keys
        keys = getattr(update_keys, "PUBLIC_KEYS", [])
        return [k for k in keys if isinstance(k, dict) and k.get("n") and k.get("e")]
    except ImportError:
        return []


# ================================================================ 패키지 검사
def verify_package(data: bytes, pubkeys: list[dict], current: str | None = None) -> tuple[dict, dict[str, bytes]]:
    """서명, 버전, 파일 해시, 경로를 모두 검사하고 (manifest, {이름: 내용})를 돌려줍니다."""
    if not pubkeys:
        raise UpdateError("업데이트 공개키가 없어 검증할 수 없습니다")
    if len(data) > MAX_PACKAGE:
        raise UpdateError("업데이트 패키지가 너무 큽니다")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        mbytes, sig = z.read("manifest.json"), z.read("manifest.sig")
    except (zipfile.BadZipFile, KeyError, OSError) as ex:
        raise UpdateError(f"업데이트 패키지를 읽을 수 없습니다: {ex}") from None
    if not any(verify_rsa_pkcs1_sha256(k, mbytes, sig) for k in pubkeys):
        raise UpdateError("서명이 올바르지 않습니다 (신뢰할 수 없는 업데이트)")
    try:
        manifest = json.loads(mbytes.decode("utf-8"))
    except ValueError:
        raise UpdateError("manifest 형식이 올바르지 않습니다") from None
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        raise UpdateError("지원하지 않는 업데이트 형식입니다")
    version = manifest.get("version")
    vt = vtuple(version)
    if current is not None and vt <= vtuple(current):
        raise UpdateError(f"현재 버전({current})보다 새 버전이 아닙니다: {version}")
    files = manifest.get("files")
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        raise UpdateError("파일 목록이 올바르지 않습니다")
    for required in ("agent.py", "checks.py", "updater.py"):
        if required not in files:
            raise UpdateError(f"필수 파일이 없습니다: {required}")
    names = {i.filename for i in z.infolist()}
    out, total = {}, 0
    for name, digest in files.items():
        if not isinstance(name, str) or not FILE_RE.fullmatch(name):
            raise UpdateError(f"허용되지 않는 파일 이름입니다: {name!r}")
        member = f"files/{name}"
        if member not in names:
            raise UpdateError(f"패키지에 파일이 없습니다: {name}")
        info = z.getinfo(member)
        total += info.file_size
        if total > MAX_TOTAL:
            raise UpdateError("업데이트 파일이 너무 큽니다")
        body = z.read(member)
        if not isinstance(digest, str) or not hmac.compare_digest(hashlib.sha256(body).hexdigest(), digest.lower()):
            raise UpdateError(f"파일 해시가 다릅니다: {name}")
        out[name] = body
    min_rt = str(manifest.get("min_runtime") or "")
    if min_rt and sys.version_info[:2] < tuple(int(x) for x in min_rt.split(".")[:2]):
        raise UpdateError(f"Python {min_rt} 이상이 필요합니다. 설치 파일로 다시 설치하세요")
    return manifest, out


# ================================================================ 버전 폴더
def app_root(install_dir: Path) -> Path:
    return install_dir / "app"


def read_pointer(path: Path) -> str | None:
    try:
        v = path.read_text(encoding="utf-8").strip()
        return v if VERSION_RE.fullmatch(v) else None
    except OSError:
        return None


def write_pointer(path: Path, value: str):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(value, encoding="utf-8")
    os.replace(tmp, path)           # 같은 볼륨에서 원자적으로 교체


def current_version(install_dir: Path) -> str | None:
    root = app_root(install_dir)
    v = read_pointer(root / "current")
    return v if v and (root / v / "agent.py").is_file() else None


def selftest(python: str, version_dir: Path, expect: str) -> tuple[bool, str]:
    """새 코드를 별도 프로세스로 import하고 버전을 확인합니다 (전환 전 검사)."""
    try:
        r = subprocess.run([python, "-E", "-s", str(version_dir / "agent.py"), "selftest", "--expect", expect],
                           capture_output=True, text=True, timeout=120, cwd=str(version_dir),
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as ex:
        return False, str(ex)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[-500:]


def install(install_dir: Path, manifest: dict, files: dict[str, bytes], python: str | None = None) -> str:
    """검증된 업데이트를 app\\<버전>에 풀고, 자체 검사 후 current를 전환합니다."""
    root = app_root(install_dir)
    version = manifest["version"]
    final = root / version
    stage = root / f"{version}.staging"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    for name, body in files.items():
        (stage / name).write_bytes(body)
    ok, out = selftest(python or sys.executable, stage, version)
    if not ok:
        shutil.rmtree(stage, ignore_errors=True)
        raise UpdateError(f"새 버전 자체 검사 실패: {out}")
    if final.exists():
        shutil.rmtree(final)
    os.replace(stage, final)
    prev = read_pointer(root / "current")
    if prev and prev != version:
        write_pointer(root / "previous", prev)
    (root / "pending_boot").write_text(json.dumps({"version": version, "failures": 0}), encoding="utf-8")
    write_pointer(root / "current", version)
    prune(install_dir)
    return version


def confirm_boot(install_dir: Path):
    """새 버전이 정상 동작했음을 표시합니다 (서버와 동기화에 성공한 뒤 호출)."""
    try:
        (app_root(install_dir) / "pending_boot").unlink()
    except OSError:
        pass


def rollback(install_dir: Path) -> str | None:
    root = app_root(install_dir)
    prev = read_pointer(root / "previous")
    if not prev or not (root / prev / "agent.py").is_file():
        return None
    write_pointer(root / "current", prev)
    try:
        (root / "pending_boot").unlink()
    except OSError:
        pass
    return prev


def prune(install_dir: Path, keep: int = KEEP_VERSIONS):
    """오래된 버전 폴더를 지웁니다 (current, previous는 남김)."""
    root = app_root(install_dir)
    protect = {read_pointer(root / "current"), read_pointer(root / "previous")}
    vers = []
    for d in root.iterdir() if root.is_dir() else []:
        if d.is_dir() and VERSION_RE.fullmatch(d.name):
            vers.append(d)
        elif d.is_dir() and d.name.endswith(".staging"):
            shutil.rmtree(d, ignore_errors=True)
    vers.sort(key=lambda d: vtuple(d.name), reverse=True)
    for d in vers[keep:]:
        if d.name not in protect:
            shutil.rmtree(d, ignore_errors=True)
