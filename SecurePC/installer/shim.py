"""SecurePC 진입점 (shim).

설치 폴더의 agent\\agent.py, agent\\tray.py, agent\\server.py는 모두 이 파일입니다.
예약 작업과 자동 실행은 이 고정 경로를 가리키고, 실제 코드는 app\\<버전>\\ 아래에 있습니다.
app\\current에 적힌 버전의 같은 이름 파일을 실행합니다.

새 버전이 확인되기 전(app\\pending_boot)에 예기치 않은 오류로 두 번 끝나면 직전 버전으로 되돌립니다.
(app 폴더는 관리자와 SYSTEM만 쓸 수 있어 일반 사용자 권한의 트레이는 기록하지 않습니다.)
"""
import json
import os
import re
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent / "app"
NAME = Path(__file__).name
VER = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")


def _ptr(name):
    try:
        v = (ROOT / name).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return v if VER.fullmatch(v) and (ROOT / v / NAME).is_file() else None


def _write(path, text):
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _record_failure(ver):
    try:
        p = json.loads((ROOT / "pending_boot").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(p, dict) or p.get("version") != ver:
        return
    p["failures"] = int(p.get("failures", 0)) + 1
    try:
        prev = _ptr("previous")
        if p["failures"] >= 2 and prev:
            _write(ROOT / "current", prev)
            _write(ROOT / "rolled_back", json.dumps({"from": ver, "to": prev}))
            (ROOT / "pending_boot").unlink()
        else:
            _write(ROOT / "pending_boot", json.dumps(p))
    except OSError:
        pass


def main():
    ver = _ptr("current") or _ptr("previous")
    if not ver:
        sys.stderr.write(f"SecurePC: 실행할 버전을 찾을 수 없습니다 ({ROOT}). 설치 파일로 다시 설치하세요.\n")
        sys.exit(3)
    target = ROOT / ver / NAME
    sys.path[:] = [str(target.parent)] + [p for p in sys.path[1:] if p and Path(p).resolve() != HERE]
    sys.argv[0] = str(target)
    try:
        runpy.run_path(str(target), run_name="__main__")
    except SystemExit:
        raise
    except BaseException:
        _record_failure(ver)
        raise


if __name__ == "__main__":
    main()
