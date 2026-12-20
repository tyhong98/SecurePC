"""B안(점수 게이지) 아이콘을 .ico로 만듭니다. 개발용: Playwright(Chromium)와 Pillow가 필요합니다.

  python make_icons.py

결과(app.ico, tray_*.ico)는 저장소에 포함되므로 설치 파일을 빌드할 때는 이 스크립트가 필요 없습니다.
"""
import io
import subprocess
import json
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
# 상태별 게이지 색과 채움 정도 (270도 게이지 중 비율)
STATES = {
    "app":  ("#22c55e", 0.80),
    "ok":   ("#22c55e", 0.80),
    "warn": ("#f59e0b", 0.55),
    "fail": ("#ef4444", 0.30),
    "none": ("#94a3b8", 0.0),
}


def svg(color: str, frac: float, size: int) -> str:
    import math
    cx = cy = 32
    r = 19
    sw = 8 if size > 24 else 9          # 작은 크기에서는 게이지를 더 굵게
    start = math.radians(135)           # 왼쪽 아래에서 시작해 시계 방향으로 270도
    def pt(a):
        return cx + r * math.cos(a), cy + r * math.sin(a)
    x0, y0 = pt(start)
    xe, ye = pt(start + math.radians(270))
    track = f'M{x0:.2f} {y0:.2f} A{r} {r} 0 1 1 {xe:.2f} {ye:.2f}'
    arc = ""
    if frac > 0:
        a1 = start + math.radians(270 * frac)
        x1, y1 = pt(a1)
        large = 1 if 270 * frac > 180 else 0
        arc = (f'<path d="M{x0:.2f} {y0:.2f} A{r} {r} 0 {large} 1 {x1:.2f} {y1:.2f}" fill="none" '
               f'stroke="{color}" stroke-width="{sw}" stroke-linecap="round"/>')
    shield = ('<path d="M32 21.5 L40.5 24.7 V31 C40.5 36.4 36.8 40.2 32 42.3 C27.2 40.2 23.5 36.4 23.5 31 V24.7 Z" '
              'fill="#ffffff"/>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 64 64">'
            '<rect x="3" y="3" width="58" height="58" rx="14" fill="#0f172a" stroke="#475569" stroke-width="2"/>'
            f'<path d="{track}" fill="none" stroke="#334155" stroke-width="{sw}" stroke-linecap="round"/>'
            f'{arc}{shield}</svg>')


def main():
    jobs = {f"{name}_{s}": svg(c, f, s) for name, (c, f) in STATES.items() for s in SIZES}
    (HERE / "_jobs.json").write_text(json.dumps(jobs))
    js = r"""
const {chromium}=require('playwright');const fs=require('fs');
(async()=>{const jobs=JSON.parse(fs.readFileSync(process.argv[1]));const b=await chromium.launch();
const p=await b.newPage({deviceScaleFactor:1});const out={};
for(const [k,s] of Object.entries(jobs)){const n=+k.split('_').pop();
 await p.setViewportSize({width:n,height:n});
 await p.setContent('<html><body style="margin:0;background:transparent">'+s+'</body></html>');
 out[k]=(await p.screenshot({omitBackground:true,clip:{x:0,y:0,width:n,height:n}})).toString('base64');}
fs.writeFileSync(process.argv[2],JSON.stringify(out));await b.close();})();"""
    subprocess.run(["node", "-e", js, str(HERE / "_jobs.json"), str(HERE / "_png.json")], check=True)
    import base64
    pngs = json.loads((HERE / "_png.json").read_text())
    for name in STATES:
        imgs = [Image.open(io.BytesIO(base64.b64decode(pngs[f"{name}_{s}"]))).convert("RGBA") for s in SIZES]
        target = "app.ico" if name == "app" else f"tray_{name}.ico"
        big = imgs[-1]
        big.save(HERE / target, format="ICO", sizes=[(s, s) for s in SIZES], append_images=imgs[:-1])
        if name == "app":
            big.save(HERE / "app_256.png")
        print(target, (HERE / target).stat().st_size, "bytes")
    (HERE / "_jobs.json").unlink()
    (HERE / "_png.json").unlink()


if __name__ == "__main__":
    main()
