"""진단 결과를 하나의 HTML 파일(외부 리소스 없음)로 만듭니다."""
from __future__ import annotations

from html import escape

from checks import ACCEPTED, FAIL, NA, PASS, SEVERITY_LABEL, STATUS_LABEL, WARN, ERROR, effective_status

STATUS_ORDER = {FAIL: 0, WARN: 1, ERROR: 2, ACCEPTED: 3, PASS: 4, NA: 5}
LABEL = {**STATUS_LABEL, ACCEPTED: "위험 수용"}
TILE_ORDER = (FAIL, WARN, PASS, ACCEPTED, ERROR, NA)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

SYSINFO_LABELS = [
    ("computer_name", "컴퓨터 이름"), ("user", "사용자"), ("os", "운영체제"),
    ("display_version", "버전"), ("build", "빌드"), ("architecture", "아키텍처"),
    ("manufacturer", "제조사"), ("model", "모델"), ("cpu", "CPU"), ("ram_gb", "메모리(GB)"),
    ("domain", "도메인/작업 그룹"), ("ipv4", "IPv4 주소"), ("last_boot", "마지막 부팅"),
    ("run_as", "실행 계정"), ("user_settings_of", "사용자 설정 기준"),
]

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5d6678;--line:#e3e6ec;
--pass:#1f8a4c;--warn:#b7791f;--fail:#c53030;--na:#718096;--err:#6b46c1;--acc:#2c7a7b;--accent:#2b6cb0}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 "Malgun Gothic","Apple SD Gothic Neo",
"Segoe UI",system-ui,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;margin-bottom:20px}
h1{font-size:24px;margin:0}h2{font-size:18px;margin:0 0 14px}h3{font-size:16px;margin:18px 0 6px}
.card h4{font-size:13px;color:var(--muted);margin:12px 0 2px}
.sub{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px;margin-bottom:18px}
.summary{display:grid;grid-template-columns:220px 1fr;gap:28px;align-items:center}
.ring{position:relative;width:180px;height:180px;margin:auto}
.ring svg{transform:rotate(-90deg)}
.ring .val{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ring .num{font-size:44px;font-weight:700;line-height:1}
.ring .grade{font-size:14px;color:var(--muted);margin-top:6px}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:18px}
.tile{border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.tile b{display:block;font-size:24px}
.tile span{font-size:13px;color:var(--muted)}
.cats{width:100%;border-collapse:collapse;font-size:14px}
.cats td{padding:6px 0}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line);min-width:160px}
.bar i{display:block}
.note{font-size:13px;color:var(--muted);margin-top:10px}
.alert{background:#fff8e6;border:1px solid #f0d48a;color:#7a5a00;border-radius:10px;padding:12px 16px;margin-bottom:18px}
table.list{width:100%;border-collapse:collapse;font-size:14px}
table.list th{text-align:left;font-weight:600;color:var(--muted);border-bottom:1px solid var(--line);padding:8px 10px}
table.list td{border-bottom:1px solid var(--line);padding:8px 10px;vertical-align:top}
.badge{display:inline-block;min-width:64px;text-align:center;border-radius:999px;padding:2px 10px;
font-size:12px;font-weight:700;color:#fff}
.b-PASS{background:var(--pass)}.b-WARN{background:var(--warn)}.b-FAIL{background:var(--fail)}
.b-NA{background:var(--na)}.b-ERROR{background:var(--err)}.b-ACCEPTED{background:var(--acc)}
.accept{background:#e6fffa;border:1px solid #81e6d9;border-radius:8px;padding:8px 12px;margin:8px 0;white-space:pre-wrap}
.sev{font-size:12px;border:1px solid var(--line);border-radius:6px;padding:1px 7px;color:var(--muted)}
.sev-high{color:var(--fail);border-color:#f1b5b5}
details.item{border-bottom:1px solid var(--line)}
details.item>summary{list-style:none;cursor:pointer;display:grid;
grid-template-columns:84px 70px 1fr 120px 36px;gap:12px;align-items:center;padding:11px 4px}
details.item>summary::-webkit-details-marker{display:none}
details.item>summary:hover{background:#fafbfc}
details.item .id{font-family:Consolas,monospace;font-size:13px;color:var(--muted)}
details.item .cat{font-size:13px;color:var(--muted)}
.body{padding:4px 4px 16px 98px}
.body h4{margin:12px 0 4px;font-size:13px;color:var(--muted)}
.body p{margin:0;white-space:pre-wrap}
.fix{background:#f1f6fc;border-left:3px solid var(--accent);padding:10px 12px;border-radius:4px;white-space:pre-wrap;
font-size:14px}
.data{margin-top:8px;font-size:13px}
.info{display:grid;grid-template-columns:repeat(2,1fr);gap:4px 28px;font-size:14px}
.info div{display:flex;gap:12px;border-bottom:1px dashed var(--line);padding:5px 0}
.info dt{color:var(--muted);min-width:118px}.info dd{margin:0;word-break:break-all}
details.more>summary{cursor:pointer;font-weight:600}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:6px}
.filters button{border:1px solid var(--line);background:#fff;border-radius:999px;padding:4px 12px;cursor:pointer;
font:inherit;font-size:13px}
.filters button.on{background:var(--ink);color:#fff;border-color:var(--ink)}
footer{color:var(--muted);font-size:12px;text-align:center;margin-top:28px}
@media(max-width:760px){.summary{grid-template-columns:1fr}.tiles{grid-template-columns:repeat(3,1fr)}
details.item>summary{grid-template-columns:76px 1fr 36px}details.item .cat,details.item .id{display:none}
.body{padding-left:4px}.info{grid-template-columns:1fr}}
@media print{body{background:#fff}.filters{display:none}details{display:block}details>*{display:block}
.card{break-inside:avoid}}
"""

JS = """
document.querySelectorAll('.filters button').forEach(b=>b.addEventListener('click',()=>{
 document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
 const f=b.dataset.f;document.querySelectorAll('details.item').forEach(d=>{
  d.style.display=(f==='all'||d.dataset.status===f)?'':'none';});
}));
document.getElementById('expand').addEventListener('click',e=>{e.preventDefault();
 const items=[...document.querySelectorAll('details.item')];const open=!items.every(d=>d.open);
 items.forEach(d=>d.open=open);});
"""

COLORS = {PASS: "var(--pass)", WARN: "var(--warn)", FAIL: "var(--fail)", NA: "var(--na)", ERROR: "var(--err)",
          ACCEPTED: "var(--acc)"}


def _e(v) -> str:
    return escape("" if v is None else str(v))


def _tiles(counts: dict) -> str:
    return "".join(
        f'<div class="tile" style="border-top:3px solid {COLORS[s]}"><b>{counts.get(s, 0)}</b><span>{LABEL[s]}</span></div>'
        for s in TILE_ORDER if s != ACCEPTED or counts.get(s))


def _accept_html(res) -> str:
    a = res.accepted or {}
    note = f"\n메모: {a['note']}" if a.get("note") else ""
    return (f'<h4>위험 수용</h4><div class="accept">원래 결과: {_e(LABEL[res.status])} · 승인: {_e(a.get("by"))}'
            f' · 만료: {_e(a.get("until") or "영구")}{_e(note)}\n'
            f'관리자가 위험을 수용하기로 승인해 점수 계산에서 제외했습니다. 만료되면 다시 반영됩니다.</div>')


def _table(rows: list[dict]) -> str:
    if not rows:
        return ""
    cols = list(rows[0].keys())
    head = "".join(f"<th>{_e(c)}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{_e(r.get(c))}</td>" for c in cols) + "</tr>" for r in rows)
    return f'<table class="list data"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _score_color(score: int) -> str:
    return "var(--pass)" if score >= 75 else "var(--warn)" if score >= 50 else "var(--fail)"


def _services_html(sv: dict) -> str:
    if not sv:
        return ""
    parts = []
    iis = sv.get("iis") or {}
    if iis.get("Installed"):
        parts.append(f"<h3>IIS {_e(iis.get('Version'))} <span class=\"sub\">· W3SVC {_e(iis.get('Service'))}"
                     f" · 시작 유형 {_e(iis.get('StartType'))}</span></h3>")
        if iis.get("Error"):
            parts.append(f"<p class=\"sub\">세부 정보를 읽지 못했습니다: {_e(iis['Error'])}</p>")
        sites = [{"사이트": s.get("Name"), "상태": s.get("State"),
                  "바인딩": ", ".join(f"{b.get('Protocol')} {b.get('Info')}" for b in s.get("Bindings") or []),
                  "앱 풀": s.get("AppPool"), "앱 수": s.get("Apps"), "실제 경로": s.get("Path")}
                 for s in iis.get("Sites") or []]
        pools = [{"앱 풀": p.get("Name"), "상태": p.get("State"), ".NET CLR": p.get("Runtime") or "관리 코드 없음",
                  "파이프라인": p.get("Pipeline"), "실행 ID": p.get("Identity")} for p in iis.get("AppPools") or []]
        if sites:
            parts.append("<h4>사이트</h4>" + _table(sites))
        if pools:
            parts.append("<h4>응용 프로그램 풀</h4>" + _table(pools))
        mods = iis.get("Modules") or []
        if mods:
            core = [m for m in mods if m.startswith("AspNetCoreModule")]
            parts.append(f"<p class=\"sub\">전역 모듈 {len(mods)}개"
                         + (f" · ASP.NET Core 호스팅 모듈: {_e(', '.join(core))}" if core else "") + "</p>")
    elif iis.get("Installed") is False:
        parts.append("<h3>IIS <span class=\"sub\">· 설치되어 있지 않음</span></h3>")
    others = sv.get("web_services") or []
    if others:
        parts.append("<h4>기타 웹/WAS 서비스</h4>" + _table(
            [{"서비스": o.get("Name"), "표시 이름": o.get("DisplayName"), "상태": o.get("Status")} for o in others]))
    rts = sv.get("dotnet") or []
    parts.append("<h3>.NET</h3>")
    parts.append(f"<p>.NET Framework: <b>{_e(sv.get('netfx') or '설치 안 됨')}</b></p>")
    if rts:
        parts.append(_table([{"런타임": r["product"], "버전": r["version"], "아키텍처": r["arch"],
                              "경로": r["path"]} for r in rts]))
    else:
        parts.append("<p class=\"sub\">.NET(Core) 공유 런타임이 설치되어 있지 않습니다.</p>")
    return '<section class="card"><h2>웹 서버 및 .NET 현황</h2>' + "".join(parts) + "</section>"


def render(results, summary: dict, sysinfo: dict, software: list[dict], meta: dict,
           services: dict | None = None) -> str:
    score = summary["score"]
    r = 76
    circ = 2 * 3.14159 * r
    ring = (f'<svg width="180" height="180"><circle cx="90" cy="90" r="{r}" fill="none" stroke="#e3e6ec" '
            f'stroke-width="14"/><circle cx="90" cy="90" r="{r}" fill="none" stroke="{_score_color(score)}" '
            f'stroke-width="14" stroke-linecap="round" stroke-dasharray="{circ * score / 100:.1f} {circ:.1f}"/></svg>')
    if summary.get("grade") == "-":
        score = "-"   # 평가 대상이 모두 위험 수용 또는 해당 없음

    counts = summary["counts"]
    tiles = _tiles(counts)

    cat_rows = ""
    for cat, c in summary["categories"].items():
        total = sum(c.values()) or 1
        segs = "".join(f'<i style="width:{c[s] / total * 100:.1f}%;background:{COLORS[s]}"></i>'
                       for s in TILE_ORDER if c.get(s))
        text = " · ".join(f"{LABEL[s]} {c[s]}" for s in (FAIL, WARN, PASS, ACCEPTED) if c.get(s))
        cat_rows += (f'<tr><td style="width:120px">{_e(cat)}</td><td><div class="bar">{segs}</div></td>'
                     f'<td style="width:190px;padding-left:12px;color:var(--muted);font-size:13px">{_e(text)}</td></tr>')

    alerts = ""
    if not meta.get("is_admin"):
        alerts += ('<div class="alert">관리자 권한 없이 실행되어 일부 항목(계정 정책, BitLocker, SMB 등)을 '
                   '점검하지 못했습니다. <b>run_as_admin.bat</b>으로 다시 실행하면 모든 항목을 점검합니다.</div>')
    if summary.get("high_fail"):
        alerts += ('<div class="alert" style="background:#fdeeee;border-color:#f1b5b5;color:#8a1c1c">'
                   '위험도 <b>상</b> 항목 중 취약한 항목이 있습니다. 아래 빨간색 항목을 먼저 조치하세요.</div>')

    items = ""
    for res in sorted(results, key=lambda x: (STATUS_ORDER[effective_status(x)], SEVERITY_ORDER[x.severity], x.id)):
        st = effective_status(res)
        sev_cls = "sev sev-high" if res.severity == "high" else "sev"
        show_fix = res.status in (FAIL, WARN, ERROR)
        body = f"<h4>진단 결과</h4><p>{_e(res.detail)}</p>"
        if st == ACCEPTED:
            body += _accept_html(res)
        if isinstance(res.data, list) and res.data and isinstance(res.data[0], dict):
            body += _table(res.data)
        body += f'<h4>{"조치 방법" if show_fix else "권고 사항"}</h4><div class="fix">{_e(res.remediation)}</div>'
        items += (
            f'<details class="item" data-status="{st}"{" open" if st == FAIL else ""}>'
            f'<summary><span class="badge b-{st}">{LABEL[st]}</span>'
            f'<span class="id">{_e(res.id)}</span><span><b>{_e(res.title)}</b></span>'
            f'<span class="cat">{_e(res.category)}</span>'
            f'<span class="{sev_cls}">{SEVERITY_LABEL[res.severity]}</span></summary>'
            f'<div class="body">{body}</div></details>')

    filters = '<button class="on" data-f="all">전체</button>' + "".join(
        f'<button data-f="{s}">{LABEL[s]} {counts[s]}</button>'
        for s in TILE_ORDER if counts.get(s))

    info = "".join(f"<div><dt>{label}</dt><dd>{_e(sysinfo.get(k))}</dd></div>"
                   for k, label in SYSINFO_LABELS if sysinfo.get(k) not in (None, ""))
    if sysinfo.get("error"):
        info += f"<div><dt>수집 오류</dt><dd>{_e(sysinfo['error'])}</dd></div>"

    sw_table = _table([{"프로그램": s["name"], "버전": s["version"], "게시자": s["publisher"],
                        "설치일": s["install_date"]} for s in software]) or "<p>정보 없음</p>"

    host = _e(sysinfo.get("computer_name") or meta.get("hostname", ""))
    return f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>보안 진단 보고서 - {host}</title><style>{CSS}</style></head>
<body><div class="wrap">
<header><div><h1>PC 보안 진단 보고서</h1>
<div class="sub">{host} · {_e(meta.get("generated_at"))} · 진단 {len(results)}개 항목 · 소요 {meta.get("elapsed", 0):.1f}초</div></div>
<div class="sub">관리자 권한: {"예" if meta.get("is_admin") else "아니요"}</div></header>
{alerts}
<section class="card summary">
 <div class="ring">{ring}<div class="val"><span class="num">{score}</span><span class="grade">등급 {summary["grade"]}</span></div></div>
 <div><div class="tiles">{tiles}</div><table class="cats">{cat_rows}</table>
 <div class="note">점수 = 위험도 가중치(상 3, 중 2, 하 1) 기준 획득 비율. 양호는 100%, 주의는 50%, 취약은 0%를 얻고,
 해당 없음·점검 불가·위험 수용은 제외합니다. 위험도 상 항목이 취약하면 등급은 최대 C입니다.</div></div>
</section>
<section class="card"><h2>진단 항목</h2>
 <div class="filters">{filters}<button id="expand" style="margin-left:auto">모두 펼치기/접기</button></div>
 {items}
</section>
{_services_html(services or {})}
<section class="card"><h2>시스템 정보</h2><dl class="info">{info}</dl></section>
<section class="card"><details class="more"><summary>설치된 프로그램 ({len(software)}개)</summary>{sw_table}</details></section>
<footer>Windows 보안 진단 에이전트 {_e(meta.get("version"))} · 이 보고서에는 PC 구성 정보가 들어 있으니 안전하게 보관하세요.</footer>
</div><script>{JS}</script></body></html>"""


# ================================================================ 대시보드
def _trend_svg(history: list[dict]) -> str:
    pts = history[-90:]
    if not pts:
        return ""
    w, h, pl, pr, pt, pb = 1000, 250, 36, 16, 30, 28
    n = len(pts)

    def x(i):
        return pl + (w - pl - pr) * (i / (n - 1) if n > 1 else 0.5)

    def y(v):
        return pt + (h - pt - pb) * (1 - v / 100)

    grid = ""
    for v, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        grid += (f'<line x1="{pl}" x2="{w - pr}" y1="{y(v):.1f}" y2="{y(v):.1f}" stroke="#e3e6ec"/>'
                 f'<text x="{pl - 8}" y="{y(v) + 4:.1f}" text-anchor="end" font-size="12" fill="#5d6678">{g}</text>')
    line = " ".join(f"{x(i):.1f},{y(p['score']):.1f}" for i, p in enumerate(pts))
    dots = ""
    for i, p in enumerate(pts):
        col = _score_color(p["score"])
        dots += (f'<circle cx="{x(i):.1f}" cy="{y(p["score"]):.1f}" r="{5 if i == n - 1 else 3.5}" fill="{col}">'
                 f'<title>{_e(p["time"])} · {p["score"]}점 ({_e(p["grade"])})</title></circle>')
    last = pts[-1]
    label = (f'<text x="{x(n - 1):.1f}" y="{y(last["score"]) - 10:.1f}" text-anchor="{"end" if n > 1 else "middle"}" '
             f'font-size="14" font-weight="700" fill="#1d2330">{last["score"]}점</text>')
    first_d, last_d = _e(pts[0]["time"][:10]), _e(last["time"][:10])
    axis = (f'<text x="{pl}" y="{h - 6}" font-size="12" fill="#5d6678">{first_d}</text>'
            f'<text x="{w - pr}" y="{h - 6}" font-size="12" fill="#5d6678" text-anchor="end">{last_d}</text>')
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="보안 점수 추이">{grid}'
            f'<polyline points="{line}" fill="none" stroke="#2b6cb0" stroke-width="2.5"/>{dots}{label}{axis}</svg>')


def render_dashboard(history: list[dict], results, summary: dict, meta: dict) -> str:
    from checks import CHECKS
    titles = {cd.id: cd.title for cd in CHECKS}
    cur = history[-1] if history else {"score": summary["score"], "fail": [], "warn": []}
    prev = history[-2] if len(history) > 1 else None

    delta_html = '<span class="sub">첫 진단입니다</span>'
    changes = ""
    if prev:
        d = cur["score"] - prev["score"]
        color = "var(--pass)" if d > 0 else "var(--fail)" if d < 0 else "var(--muted)"
        delta_html = (f'<span style="color:{color};font-weight:700">{"+" if d > 0 else ""}{d}점</span>'
                      f' <span class="sub">이전 진단({_e(prev["time"])}) 대비</span>')
        new_fail = [i for i in cur["fail"] if i not in prev.get("fail", [])]
        gone = [i for i in prev.get("fail", []) + prev.get("warn", []) if i not in cur["fail"] + cur["warn"]]
        accepted = [i for i in gone if i in cur.get("accepted", [])]
        fixed = [i for i in gone if i not in accepted]
        rows = "".join(f'<li><span class="badge b-FAIL">새 취약</span> {_e(i)} {_e(titles.get(i, ""))}</li>'
                       for i in new_fail)
        rows += "".join(f'<li><span class="badge b-PASS">해결</span> {_e(i)} {_e(titles.get(i, ""))}</li>'
                        for i in fixed)
        rows += "".join(f'<li><span class="badge b-ACCEPTED">위험 수용</span> {_e(i)} {_e(titles.get(i, ""))}</li>'
                        for i in accepted)
        changes = f'<ul class="chg">{rows}</ul>' if rows else '<p class="sub">이전 진단과 비교해 바뀐 항목이 없습니다.</p>'

    issues = acc_rows = ""
    for r in sorted(results, key=lambda x: (STATUS_ORDER[x.status], SEVERITY_ORDER[x.severity], x.id)):
        if r.status not in (FAIL, WARN):
            continue
        if effective_status(r) == ACCEPTED:
            a = r.accepted or {}
            acc_rows += (f'<tr><td><span class="badge b-ACCEPTED">위험 수용</span></td><td class="id">{_e(r.id)}</td>'
                         f'<td><b>{_e(r.title)}</b><div class="sub">원래 결과 {_e(LABEL[r.status])} · 승인 {_e(a.get("by"))}'
                         f' · 만료 {_e(a.get("until") or "영구")}</div></td><td>{SEVERITY_LABEL[r.severity]}</td></tr>')
            continue
        issues += (f'<tr><td><span class="badge b-{r.status}">{STATUS_LABEL[r.status]}</span></td>'
                   f'<td class="id">{_e(r.id)}</td><td><b>{_e(r.title)}</b><div class="sub">'
                   f'{_e(r.detail.splitlines()[0])}</div></td><td>{SEVERITY_LABEL[r.severity]}</td></tr>')
    issues = (f'<table class="list"><tbody>{issues}</tbody></table>' if issues
              else '<p>취약하거나 주의가 필요한 항목이 없습니다.</p>')
    if acc_rows:
        issues += f'<h3 style="margin-top:18px">위험 수용 항목</h3><table class="list"><tbody>{acc_rows}</tbody></table>'

    hist_rows = ""
    for i, h in enumerate(reversed(history[-60:])):
        older = history[-60:][::-1][i + 1] if i + 1 < len(history[-60:]) else None
        d = "" if not older else h["score"] - older["score"]
        dtxt = "" if d == "" else (f'<span style="color:var(--pass)">+{d}</span>' if d > 0 else
                                   f'<span style="color:var(--fail)">{d}</span>' if d < 0 else "0")
        c = h.get("counts", {})
        hist_rows += (f'<tr><td>{_e(h["time"])}</td><td><b>{h["score"]}</b></td><td>{_e(h["grade"])}</td>'
                      f'<td>{dtxt}</td><td>{c.get(FAIL, 0)}</td><td>{c.get(WARN, 0)}</td><td>{c.get(PASS, 0)}</td>'
                      f'<td><a href="{_e(h.get("report", ""))}">보기</a></td></tr>')

    counts = summary["counts"]
    tiles = _tiles(counts)
    host = _e(meta.get("hostname", ""))
    return f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="300">
<title>보안 진단 현황 - {host}</title><style>{CSS}
.top{{display:grid;grid-template-columns:200px 1fr;gap:24px;align-items:center}}
.big{{font-size:64px;font-weight:700;line-height:1}}.chg{{list-style:none;padding:0;margin:8px 0 0}}
.chg li{{padding:5px 0;border-bottom:1px solid var(--line)}}td.id{{font-family:Consolas,monospace;color:var(--muted)}}
@media(max-width:760px){{.top{{grid-template-columns:1fr}}}}</style></head>
<body><div class="wrap">
<header><div><h1>보안 진단 현황</h1><div class="sub">{host} · 마지막 진단 {_e(meta.get("generated_at"))} · 진단 {len(history)}회 기록</div></div>
<div class="sub"><a href="latest.html">최근 상세 보고서 열기</a></div></header>
<section class="card top">
 <div><div class="big" style="color:{_score_color(summary['score'])}">{summary['score']}</div>
 <div>등급 <b>{summary['grade']}</b> · {delta_html}</div></div>
 <div><div class="tiles">{tiles}</div>{changes}</div>
</section>
<section class="card"><h2>점수 추이 (최근 {min(len(history), 90)}회)</h2>{_trend_svg(history)}</section>
<section class="card"><h2>조치가 필요한 항목</h2>{issues}</section>
<section class="card"><h2>진단 이력</h2>
<table class="list"><thead><tr><th>일시</th><th>점수</th><th>등급</th><th>변화</th><th>취약</th><th>주의</th><th>양호</th><th>보고서</th></tr></thead>
<tbody>{hist_rows}</tbody></table>
<p class="note">상세 보고서는 최근 {30}회분만 보관합니다. 점수 이력은 최대 400회까지 보관합니다.</p></section>
<footer>SecurePC {_e(meta.get("version"))} · 이 페이지는 5분마다 새로 고칩니다.</footer>
</div></body></html>"""
