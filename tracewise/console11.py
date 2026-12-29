"""Read-only 1.5 review desk. Live imports remain on the serving origin.

All interactive plots use recorded data. Browser decisions are local annotations.
"""
import base64
import hashlib

from .desk import _payload


def html(reports, live=False):
    """Render sanitized packages, with optional same-origin loopback intake."""
    if type(live) is not bool:
        raise TypeError("Select live intake explicitly")
    data = (_payload(reports).replace("&", "\\u0026").replace("<", "\\u003c")
            .replace(">", "\\u003e"))
    script = _JS + (_LIVE if live else _OFFLINE) + _INPUT
    digest = base64.b64encode(hashlib.sha256(script.encode("utf8")).digest()).decode()
    settings = {
        "DIGEST": digest,
        "CONNECT": "'self'" if live else "'none'",
        "TITLE": "Investigate a case" if live else "Import reports",
        "ACTION": "+ New case" if live else "+ Open report",
        "MODE": "Local service" if live else "Offline",
        "PRESENT": ('<a class="present" href="/present" target="_blank" '
                    'rel="noopener noreferrer">Pitch ↗</a>' if live else ""),
        "FEED": ('<div class="between"><small id="feed" role="status">Connecting…</small>'
                 '<button class="textlink" id="latest" hidden>Open latest</button></div>' if live else ""),
        "HINT": ("Send case JSON, alerts, telemetry or a supported ZIP to the local investigator. Up to 32 cases and 4 MiB. "
                 "The browser will add the returned packages to this review queue." if live else
                 "Open a trusted, sanitized Tracewise report or JSONL export up to 16 MiB. "
                 "This offline viewer displays recorded results. Use the local service to analyze raw evidence."),
        "ACCEPT": ".json,.zip" if live else ".json,.jsonl",
        "PLACEHOLDER": "Paste an alert or JSON bundle" if live else "Paste a Tracewise report",
        "SUBMIT": "Investigate" if live else "Import",
    }
    page = _SHELL
    for name, value in settings.items():
        page = page.replace("%%" + name + "%%", value)
    return (page + '<script type="application/json" id="records">' + data
            + "</script><script>" + script + "</script></body></html>")


_SHELL = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-%%DIGEST%%'; style-src 'unsafe-inline'; connect-src %%CONNECT%%; base-uri 'none'; form-action 'none'; object-src 'none'">
<title>Tracewise 1.5 · Investigation desk</title>
<style>
*{box-sizing:border-box}
:root{--ink:#172d3b;--teal:#076c65;--sub:#516577;--line:#d8e1e6;--sea:#e0f3ef;--bg:#f3f6f8;--warn:#8c440e;--hot:#a23f27;--code:ui-monospace,Consolas,monospace}
body{margin:0;background:var(--bg);font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--ink);overflow-wrap:anywhere}
button,input,select,textarea{font:inherit;min-width:0;border:1px solid #bdcdd2;background:white;color:inherit;border-radius:7px;padding:8px 11px}
button,summary,select{cursor:pointer}
button{font-weight:600;line-height:1.32}
button:hover:not(:disabled),summary:hover{color:var(--teal);background:var(--sea)}
:focus-visible{outline:3px solid #3473d5;outline-offset:2px}
button:disabled{opacity:.48;cursor:default}
h1,h2,h3,p{margin:0}
h1{font-size:clamp(22px,2vw,30px);line-height:1.25;letter-spacing:-.025em}
h2{font-size:17px;line-height:1.4;letter-spacing:-.015em}
h3{font-size:14px}
header,.row,.between,.brand{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.between,header{justify-content:space-between}
header{background:#102c3a;color:white;min-height:58px;padding:10px 24px}
.brand{font-weight:650;font-size:20px;letter-spacing:-.03em}
.brand span{border-left:1px solid #446071;margin-left:10px;padding-left:15px;color:#c1d6e2;font-size:14px;letter-spacing:0;font-weight:400}
header small{font-size:13px;color:#bfe4df}
main{max-width:1680px;margin:auto;display:grid;grid-template-columns:238px minmax(0,1fr);gap:20px;padding:20px}
main>*,article>*,section,details{min-width:0}
nav{position:sticky;top:15px;align-self:start;max-height:calc(100vh - 40px);overflow-y:auto;padding:4px}
nav input,nav select,textarea{width:100%;margin-top:9px}
#queue{display:grid;grid-template-columns:minmax(0,1fr);gap:6px;margin:12px 0}
#queue button{display:block;width:100%;text-align:left;border:1px solid transparent;background:transparent;padding:12px}
#queue button:hover{background:#e5eeef}
#queue [aria-current=true]{border-color:#95c9c2;background:white;box-shadow:inset 4px 0 var(--teal)}
#queue button strong,#queue button>span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#queue button strong{margin:5px 0;font-size:14px}
.sub,small{font-size:13px;font-weight:400;color:var(--sub)}
.micro,.eyebrow,.badge{font-size:12px;font-weight:600}
.eyebrow{text-transform:uppercase;letter-spacing:.085em;color:var(--sub)}
.badge{padding:3px 8px;border-radius:6px;display:inline-block;line-height:1.45;background:#ecf0f3;color:#435c6e}
.good{color:var(--teal);background:var(--sea)}
.hot{color:var(--hot);background:#fce9e4}
.warn{color:var(--warn);background:#fff2d9}
.dot{display:inline-block;width:7px;height:7px;background:currentColor;border-radius:50%;margin-right:6px}
.head{margin:3px 0 16px}
.head h1{margin:5px 0}
.columns{display:grid;grid-template-columns:minmax(0,1.56fr) minmax(310px,1fr);align-items:start;gap:16px}
.stack{display:grid;grid-template-columns:minmax(0,1fr);gap:14px;min-width:0}
.panel,details{background:white;border:1px solid var(--line);border-radius:11px}
.panel{padding:18px}
.panel>*+*,.chunk>*+*{margin-top:9px}
.focus{border-top:3px solid var(--teal)}
.lead{font-size:16px;font-weight:550;line-height:1.48}
.callout{background:#fff5df;color:#743800;padding:10px 12px;border-radius:7px}
.statline{padding-top:12px;border-top:1px solid var(--line);gap:8px 15px}
.label{color:var(--sub);font-size:13px;font-weight:500}
summary{font-size:14px;font-weight:600;padding:13px 16px;border-radius:10px}
details[open]>summary{border-bottom:1px solid var(--line);border-radius:10px 10px 0 0}
.chunk{padding:12px 16px}
.chunk+.chunk{border-top:1px solid var(--line)}
.chunk p{white-space:pre-wrap}
.chunk .row{gap:5px}
.cite{font:600 12px var(--code);border:1px solid #cbe1dd;color:var(--teal);background:#f2f9f8;padding:4px 6px}
.map{overflow:auto;max-height:300px;margin:14px 0 0;border-radius:7px;outline-offset:0;background:radial-gradient(#dfe6ea .7px,transparent .9px) 1px 1px / 13px 13px,#f8fafb}
.map svg{display:block;max-width:none;margin:auto}
.legend{display:inline-block;width:20px;border-top:2px solid var(--teal)}
.legend.dash{border-top:2px dashed #627584;margin-left:8px}
.changes{max-height:265px;overflow:auto;background:#122f3e;color:#f3f8f8;font:13px/1.6 var(--code);padding:12px;white-space:pre-wrap;border-radius:7px}
.plus{color:#96f4d8}.minus{color:#ffb9a8}
.review{background:#f9fcfb;border:1px solid #accfc9}
.controls{display:grid;grid-template-columns:1fr 1fr;gap:7px}
.controls button:last-child{grid-column:1/-1}
.controls button[aria-pressed=true],.primary{background:var(--teal);border-color:var(--teal);color:white}
.controls button[aria-pressed=true]:hover,.primary:hover:not(:disabled){background:#085951;color:white}
.primary{padding:11px 15px;font-size:14px}
.textlink{font-size:13px;padding:5px 7px;border:none;color:var(--teal);background:transparent}
textarea{resize:vertical;display:block;min-height:48px;max-height:160px}
.review p{font-size:13px}
.review .note{padding:6px 0;color:var(--teal);background:transparent;border:0;font-size:13px}
.review .primary{padding:9px 12px}
dialog{border:1px solid var(--line);border-radius:14px;box-shadow:0 20px 80px #0e293740;width:min(630px,95vw);max-height:85vh;padding:0;color:var(--ink)}
dialog::backdrop{background:#0f283b73}
dialog>.between{position:sticky;top:0;background:white;padding:13px 15px;border-bottom:1px solid var(--line);z-index:1}
#record{background:#f2f9f8}
#record p{font-family:var(--code);font-size:14px}
.mutedline{border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
.empty{text-align:center;color:var(--sub);padding:40px}
.hide{display:none!important}
@media(max-width:1160px){main{grid-template-columns:205px minmax(0,1fr);padding:14px;gap:12px}.panel{padding:14px}.columns{gap:12px}}
@media(max-width:980px){main{display:block}nav{position:static;max-height:none;margin-bottom:14px}nav input{width:56%}nav select{width:42%;float:right}#queue{display:flex;overflow:auto;margin:8px 0}#queue button{min-width:184px;max-width:205px;flex-shrink:0;padding:8px 10px}}
@media(max-width:740px){.columns{display:flex;flex-direction:column}.stack{display:contents}.stack>*{width:100%}.focus{order:-4}.plan{order:-3}.review{order:-2}.graph{order:-1}header{padding:9px 16px}.brand span{display:none}main{padding:10px}.head{padding:0 5px}.between{gap:7px}}
@media print{nav,header,button,textarea,.controls,.review label,dialog{display:none!important}main,.columns,.stack{display:block}body{background:white}.panel,details{break-inside:avoid;margin-bottom:8px}}

:root{--bg:#f3f6fa;--ink:#102d3d;--teal:#006d64;--line:#d7e0e9;--sea:#ddf5ef;--blue:#315e9e}
body{font-size:14px;line-height:1.46}
header{padding:11px max(22px,calc(50% - 800px));background:#0d2c3a}
header .brand{font-size:21px}
header small{color:#b1d8d9}
header .version{font:600 11px var(--code);color:#78ebda;border:1px solid #42746e;border-radius:4px;padding:2px 5px;margin-left:1px;letter-spacing:0}
header a.present{color:#c1f4eb;font-size:13px;font-weight:600;text-decoration:none;padding:5px}
header a.present:hover{text-decoration:underline}
header .intake{background:#bdf4e7;color:#123e42;border:0;padding:10px 15px}
main{grid-template-columns:224px minmax(0,1fr);gap:19px;padding:17px 22px;max-width:1650px}
nav{padding:5px 3px 6px}
nav h2{font-size:15px}
nav input,nav select{border-color:var(--line);background:#fff}
#queue{gap:4px}
#queue button{border-radius:8px;padding:10px 11px}
#queue button[aria-current=true]{box-shadow:inset 3px 0 var(--teal),0 2px 6px #071b2a07}
.head{margin:4px 0 12px}
.head h1{font-size:clamp(23px,2vw,28px);margin:0}
.head .id{font:12px var(--code);margin-left:auto}
.tabs{display:flex;gap:5px;border-bottom:1px solid #cad8e2;margin-top:9px;overflow:auto}
.tabs button{border-radius:0;padding:10px 12px 9px;border:none;border-bottom:3px solid transparent;background:transparent;white-space:nowrap;font-weight:600;color:#476072;flex-shrink:0}
.tabs button[aria-pressed=true]{border-bottom-color:var(--teal);color:var(--teal)}
.tabs button:focus-visible{outline-offset:-3px}
.columns{gap:14px;grid-template-columns:minmax(0,1.5fr) minmax(320px,1fr)}
.stack{gap:12px}
.panel{padding:16px}
.panel,details{border-radius:10px;box-shadow:0 2px 5px #1b455004}
.panel h2{font-size:16px}
.panel .lead{font-size:16px;line-height:1.44}
.panel>*+*,.chunk>*+*{margin-top:8px}
.factGroup{display:grid;grid-template-columns:repeat(auto-fit,minmax(90px,1fr));gap:9px;margin-top:12px}
.factBox{padding:10px 12px;background:#f2f6f9;border-radius:7px;font-variant-numeric:tabular-nums;min-width:0}
.factBox span{display:block;font-size:12px;color:#415b6b;line-height:1.28}
.factBox strong{display:block;font-size:20px;font-weight:650;line-height:1.15;margin-top:5px;letter-spacing:-.02em}
.factBox.accent{background:#ddf5ef;color:#005b54}
.factBox.alert{background:#fff1e9;color:#963512}
.plain{padding:0;color:var(--teal);border:none;background:transparent;font-size:13px}
.separate{border-top:1px solid var(--line);padding-top:10px;margin-top:12px}
.graph .map{margin-top:8px}
.summarybar{display:grid;gap:6px}
.bar{display:grid;grid-template-columns:minmax(72px,1fr) minmax(70px,3fr) 54px;align-items:center;font-size:13px;gap:7px}
.bar strong{text-align:right;font:600 13px var(--code)}
.rail{height:9px;border-radius:3px;background:#e6edf0;overflow:hidden}
.rail i{height:100%;display:block;background:#4682a9;border-radius:3px}
.rail .teal{background:#09877c}.rail .salmon{background:#cd6b42}
.origin14{border-left:3px solid var(--teal);background:#eff8f7;padding:9px 12px;border-radius:0 7px 7px 0}
.origin14 .row{gap:6px}
.origin14 .row+.row,.advice14 .row+.row{margin-top:6px}
.origin14 strong{font:600 14px var(--code)}
.advice14{padding:10px 12px;background:#f3f6fb;border-radius:7px}
.advice14 small{display:block;margin-top:5px}
.rating14 .rail{height:6px}
.rating14 .value{font:600 14px var(--code);color:var(--blue)}
.rating14 .candidate{border-top:1px solid var(--line);padding-top:10px}
.rating14 .candidate>*+*{margin-top:6px}
.estimate15{display:grid;grid-template-columns:auto 1fr;align-items:center;gap:12px;padding:11px 13px;background:#eff4fb;border-radius:7px}
.estimate15 strong{font-size:24px;line-height:1.2;color:#204f89;letter-spacing:-.035em}
.estimate15 small,.trail15 small{display:block;margin-top:3px}
.trail15 .entry{border-top:1px solid var(--line);padding-top:9px}
.trail15 .entry>.row{margin-top:5px}
.trail15 .records{max-height:320px;overflow:auto}
.trail15 .entry+.entry{margin-top:10px}
.rating14 .sources15{gap:5px}
.sources15 .badge{font-weight:500}
.picks{display:flex;gap:7px;flex-wrap:wrap}
.picks button,.toolrow button{padding:7px 10px;font-size:13px}
.picks button[aria-pressed=true]{background:var(--sea);border-color:#579b95;color:#075953;box-shadow:inset 0 0 0 1px #579b95}
.compare{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.compare>div{background:#f3f6fa;border:1px solid var(--line);border-radius:8px;padding:13px;min-width:0}
.compare .contrast{background:#f4faf8;border-color:#afd4ca}
.compare .contrast.changed{background:#fffbf2;border-color:#f3d39d}
.compare p,.compare .row,.compare h3{margin-top:9px}
.compare h3{font-size:15px;line-height:1.4}
.compare .eyebrow{display:block}
.replayColor{background:linear-gradient(130deg,#0e3040,#14504e);color:white;border-color:#153c46}
.replayColor .sub{color:#c4e5e5}
.replayColor .badge{color:#96f3e0;background:#104039;border:1px solid #3f8075}
.replayColor .primary{background:#bdf4e7;border:0;color:#104144}
.replayColor .primary:hover{background:white!important;color:var(--teal)!important}
.replayColor .rail{background:#325763}
.replayColor .rail .teal{background:#6ce0c6}
.replayColor .rail i{background:#a6c9f4}
.replayColor .rail .salmon{background:#ffa477}
.replayColor h2{font-size:17px}
.replayColor .bar{margin-top:5px}
.matrix{display:grid;grid-template-columns:minmax(66px,1fr) 1.25fr 1.25fr;align-items:stretch;text-align:center;gap:6px;margin-top:11px}
.matrix span{font-size:12px;font-weight:600;color:#476072;align-self:center}
.matrix span:first-child,.matrix span:nth-child(3n+1){text-align:left}
.matrix button,.matrix div{border-radius:7px;display:grid;place-items:center;background:#f1f5f8;border:1px solid transparent;font-size:22px;line-height:1.1;font-weight:650;padding:12px 6px;color:var(--ink)}
.matrix button[aria-pressed=true]{background:var(--sea);border-color:#08685e;color:#075953}
.matrix button:disabled{opacity:.7}
.matrix b{font-size:11px;font-weight:550;color:#445766}
.noteBox{background:var(--sea);color:#09564d;padding:11px;border-radius:7px;font-size:13px}
.stepCard{border-left:3px solid #389180;padding:5px 12px;margin:14px 0}
.stepCard h3{font-size:16px;line-height:1.4}
.stepCard h3,.stepCard p{margin:5px 0}
.stepCard .row{margin-top:12px;max-height:114px;overflow:auto}
input[type=range]{width:100%;display:block;accent-color:var(--teal);padding:0;cursor:pointer}
.cardStack{display:grid;grid-template-columns:minmax(0,1fr);gap:12px}
.sectionLabel{margin:12px 0 6px;color:var(--sub)}
dialog h2{font-size:17px}
#inputPane{padding:16px 20px 20px}
#inputPane p{margin:0 0 12px}
#inputPane textarea{font:13px/1.45 var(--code);max-height:230px;height:185px;white-space:pre;margin:4px 0 12px}
#drop{display:grid;place-items:center;text-align:center;background:#eff8f5;border:1px dashed #49958e;border-radius:8px;padding:15px;margin-bottom:12px;cursor:pointer}
#drop.drag{background:#d8f4e7;border-color:#16746a}
#drop label{display:block;cursor:pointer}
#file{width:100%;padding:8px;border:none;background:none;cursor:pointer}
#inputError{margin-top:8px;white-space:pre-wrap;color:#983c17}
#inputError:empty{display:none}
#inputMessage{max-width:100%;margin-left:auto}
#inputMessage:empty{display:none}
@media(max-width:1160px){main{grid-template-columns:202px minmax(0,1fr);padding:14px;gap:14px}.columns{gap:12px}.panel{padding:14px}.factBox{padding:10px 8px}}
@media(max-width:980px){main{display:block}.columns{grid-template-columns:minmax(0,1.2fr) minmax(300px,1fr)}nav h2{font-size:14px}nav{margin-bottom:10px}#queue{margin:7px 0}#queue button{padding:8px 10px}#queue button strong{margin:3px 0}#queue button>span{font-size:12px}nav select{float:none;margin-left:1%}nav select,nav input{padding:6px 10px;margin-top:6px}.head .id{font-size:11px}#prev,#next{padding:5px 11px}#range{font-size:12px}}
@media(max-width:760px){main{padding:10px}.columns{display:flex;flex-direction:column;gap:10px}.stack{display:contents}.stack>*{width:100%;order:0}.columns .focus{order:-5}.columns .plan{order:-4}.columns .replayColor{order:-3}.columns .impact{order:-2}.columns .review{order:-1}.columns .graph{order:0}header{padding:9px 13px}.brand span,header small{display:none}.tabs button{padding:8px 7px;font-size:13px}.tabs{gap:1px}.head h1{font-size:22px}.head .id{margin:1px 0}.head{padding:0}.factBox strong{font-size:18px}.factGroup{gap:6px;grid-template-columns:repeat(auto-fit,minmax(76px,1fr))}.panel{padding:13px}.panel .lead{font-size:15px}.compare{grid-template-columns:1fr}.compare>div{padding:10px}.compare h3{font-size:14px}header .intake{font-size:13px}.head .between{gap:5px}.picks button{font-size:12px;padding:8px}.sectionLabel{font-size:12px}}
@media(max-width:420px){.tabs{justify-content:space-between}.tabs button{font-size:12px;padding:9px 5px}.head .sub{font-size:12px}.head .badge{font-size:11px}.factBox{padding:8px}.factBox strong{font-size:16px}}
@media print{.tabs,.toolrow,header,button,textarea,.controls,.review label,dialog,nav{display:none!important}main,.columns,.stack{display:block}}
</style></head><body>
<header><div class="brand">
<svg viewBox="0 0 32 32" width="30" height="30" aria-hidden="true"><path d="M5 7h22M5 16h9l5 9h8" stroke="#6cddd0" fill="none" stroke-width="3" stroke-linecap="round"/><path d="M16 7v9" stroke="white" stroke-width="3"/><circle cx="16" cy="16" r="4" fill="white"/></svg>
Tracewise <b class="version">1.5</b><span>Incident review</span></div>
<div class="row"><small>%%MODE%% &nbsp; · &nbsp; Read-only</small>
%%PRESENT%%<button id="openCase" class="intake">%%ACTION%%</button></div></header>
<main>
<nav aria-label="Review queue">
<div class="between"><h2>Review queue</h2><span class="badge" id="total"></span></div>
%%FEED%%
<input type="search" placeholder="Search cases" aria-label="Search cases" id="search" maxlength="160">
<select id="filter" aria-label="Filter cases">
<option value="">All cases</option><option value="incident">Incidents</option>
<option value="insufficient_evidence">Insufficient evidence</option><option value="false_alarm">False alarms</option>
<option value="pending">Awaiting decision</option><option value="done">Reviewed</option></select>
<div id="queue"></div>
<div class="between"><button id="prev" aria-label="Previous page">‹</button><small id="range" aria-live="polite"></small><button id="next" aria-label="Next page">›</button></div>
</nav>
<article id="view" aria-label="Selected incident"></article>
</main>
<dialog id="evidence" aria-labelledby="citation"><div class="between"><h2 id="citation">Evidence</h2><button id="close">Close</button></div><div id="record" class="chunk"></div></dialog>
<dialog id="intake" aria-labelledby="inputTitle">
<div class="between"><h2 id="inputTitle">%%TITLE%%</h2><button id="dismiss">Close</button></div>
<div id="inputPane">
<p class="sub">%%HINT%%</p>
<div id="drop"><label for="file"><strong>Drop a file here or choose a file</strong></label>
<input id="file" type="file" accept="%%ACCEPT%%" aria-label="Choose a file"></div>
<label for="entry">Or paste JSON below</label>
<textarea id="entry" spellcheck="false" autocorrect="off" autocomplete="off" placeholder="%%PLACEHOLDER%%"></textarea>
<div class="row"><button id="submit" class="primary">%%SUBMIT%%</button><button class="textlink" id="clearInput">Clear</button><span id="inputMessage" class="sub" role="status"></span></div>
<div id="inputError" role="alert"></div>
</div></dialog>

"""


_JS = r"""
'use strict';
const $ = id => document.getElementById(id);
const rows = JSON.parse($('records').textContent);
const decisions = new Map(), notes = new Map(), size = 10;
let current = -1, offset = 0, matches = [];
const arr = x => Array.isArray(x) ? x : x == null ? [] : [x];
const str = x => x == null ? '' : typeof x==='object' ? JSON.stringify(x) : String(x);
const label = x => str(x).replaceAll('_',' ');
const time = x => str(x).replace('T',' ').replace(/Z$/,' UTC');
function el(parent,tag,text='',cls=''){
  const n=document.createElement(tag);
  if(cls)n.className=cls;
  n.textContent=str(text);
  parent.append(n);
  return n;
}
const div=(p,cls='')=>el(p,'div','',cls);
const button=(p,txt,run,cls='')=>{
  const b=el(p,'button',txt,cls);
  b.type='button'; b.addEventListener('click',run);
  return b;
};
const badge=(p,x,tone='')=>el(p,'span',label(x),'badge '+tone);
const verdict=(p,r)=>badge(p,({incident:'Incident',insufficient_evidence:'Insufficient evidence',false_alarm:'False alarm'})[r.verdict]||label(r.verdict),
                           r.verdict==='incident'?'hot':r.verdict==='false_alarm'?'good':'warn');
function detail(p,title,count){
  const d=el(p,'details');
  el(d,'summary',title+(count==null?'':' · '+count));
  return d;
}
function lines(p,x){
  for(const s of arr(x))el(p,'p',s);
}
function fact(p,k,v){
  if(!arr(v).length)return;
  const d=div(p); el(d,'h3',k);lines(d,v);
}
function list(){
  const q=$('queue');q.replaceChildren();
  $('total').textContent=matches.length+' / '+rows.length;
  const end=Math.min(offset+size,matches.length);
  for(const i of matches.slice(offset,end)){
    const r=rows[i],b=button(q,'',()=>{current=i;section='Summary';list();render();$('title').focus()});
    b.setAttribute('aria-current',String(i===current));
    const top=div(b,'between');verdict(top,r);
    el(top,'span','#'+(i+1),'sub');el(b,'strong',r.target||r.id);
    el(b,'span',decisions.get(i)?.decision||r.domain||label(r.cause_status),'sub');
  }
  $('prev').disabled=!offset;
  $('next').disabled=end>=matches.length;
  $('range').textContent=matches.length?(offset+1)+'–'+end+' of '+matches.length:'No matches';
  q.scrollLeft=0;
  const active=q.querySelector('[aria-current=true]');
  if(active&&q.scrollWidth>q.clientWidth)q.scrollLeft=active.offsetLeft-q.offsetLeft;
}
function search(reset,preserve=false){
  const previous=current;
  const term=$('search').value.trim().toLowerCase(), f=$('filter').value;
  matches=[];
  rows.forEach((r,i)=>{
    if(f&&!(f==='pending'?!decisions.has(i):f==='done'?decisions.has(i):r.verdict===f))return;
    if(term&&![r.target,r.component,r.id,r.domain,r.family,r.cause,r.summary,r.diagnosis14?.location].some(x=>str(x).toLowerCase().includes(term)))return;
    matches.push(i);
  });
  if(reset||!matches.includes(current)){section="Summary";offset=0;current=matches[0]??-1}
  else offset=Math.floor(matches.indexOf(current)/size)*size;
  list();
  if(!preserve||previous!==current)render();
}
function page(delta){
  if(matches[offset+delta]===undefined)return;
  section="Summary";offset+=delta;current=matches[offset];list();render();
}
$('prev').onclick=()=>page(-size);$('next').onclick=()=>page(size);
$('search').oninput=$('filter').onchange=()=>search(true);
$('close').onclick=()=>$('evidence').close();
function show(record){
  const d=$('record');d.replaceChildren();
  $('citation').textContent='Evidence · '+record.id;
  el(d,'h3',record.source);el(d,'small',time(record.at));
  el(d,'p',record.detail);
  $('evidence').showModal();$('evidence').scrollTop=0;
}
function graph(p,dep,refs){
  const nodes=arr(dep.nodes),edges=arr(dep.edges);
  if(!nodes.length)return;
  const box=div(p,'panel graph');
  const top=div(box,'between');el(top,'h2','Dependency map');
  const legend=div(top,'row sub');
  el(legend,'i','','legend');el(legend,'span','Observed');
  el(legend,'i','','legend dash');el(legend,'span','Other links');
  // A bounded, deterministic layered layout. Never infer the cause from layout.
  const remaining=new Set(nodes.map(n=>n.id)),position=new Map(),layers=[];
  if(nodes.length<=80&&edges.length<=180){
    while(remaining.size){
      const blocked=new Set(edges.filter(e=>remaining.has(e.from)).map(e=>e.to));
      const layer=[...remaining].filter(id=>!blocked.has(id));
      if(!layer.length)break;
      layers.push(layer);
      layer.forEach(id=>remaining.delete(id));
    }
  }
  if(!remaining.size){
    const width=layers.length*185-20, height=88*Math.max(...layers.map(x=>x.length));
    const map=div(box,'map');map.tabIndex=0;
    const svg=(parent,tag,attrs,txt='')=>{
      const n=document.createElementNS('http://www.w3.org/2000/svg',tag);
      for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);
      n.textContent=str(txt);parent.append(n);return n;
    };
    const root=svg(map,'svg',{viewBox:'0 0 '+width+' '+height,role:'img','aria-label':'Dependency map. All links are listed below.'});
    root.style.width='100%';root.style.minWidth=Math.round(width*.85)+'px';
    root.style.maxWidth=Math.round(width*1.13)+'px';
    layers.forEach((layer,col)=>layer.forEach((id,i)=>position.set(id,[10+col*185,(i+.5)*height/layer.length])));
    for(const e of edges){
      if(!position.has(e.from)||!position.has(e.to))continue;
      const [a,b]=position.get(e.from),[x,y]=position.get(e.to);
      const start=a+145,mid=(start+x)/2,color=e.role==='observed'?'#076c65':'#627584';
      svg(root,'path',{d:'M'+start+' '+b+' C'+mid+' '+b+' '+mid+' '+y+' '+(x-4)+' '+y,fill:'none',stroke:color,'stroke-width':2,'stroke-dasharray':e.role==='observed'?'none':'5 4'});
      svg(root,'path',{d:'M'+(x-7)+' '+(y-4)+'l7 4-7 4z',fill:color});
    }
    for(const n of nodes){
      const [x,y]=position.get(n.id),origin=n.role==='root',target=n.role==='target';
      const group=svg(root,'g',{transform:'translate('+x+' '+y+')'});
      svg(group,'title',{},n.id);
      svg(group,'rect',{x:0,y:-27,width:145,height:54,rx:7,fill:origin?'#e0f3ef':target?'#e6effc':'#fff',stroke:origin?'#629e93':target?'#7f9cbe':'#bac9d2'});
      svg(group,'text',{x:72,y:-6,'text-anchor':'middle',fill:'#516577','font-size':11,'font-weight':600},label(n.role).toUpperCase());
      const name=str(n.id);
      svg(group,'text',{x:72,y:13,'text-anchor':'middle',fill:'#172d3b','font-size':13,'font-weight':600},name.length>18?name.slice(0,16)+'…':name);
    }
  }else el(box,'p','See the link list for this large or cyclic graph.','sub');
  if(edges.length){
    const table=detail(box,'Links and evidence',edges.length);
    for(const e of edges){
      const c=div(table,'chunk');badge(c,e.role,e.role==='observed'?'good':'');
      el(c,'p',e.from+' → '+e.to);refs(c,e.refs);
    }
  }else el(box,'p','No dependency links supplied.','sub');
}
function save(r,i){
  const review={...decisions.get(i),decision:decisions.get(i)?.decision||'Pending',note:notes.get(i)||'',local_only:true,applied:false};
  const body=JSON.stringify({...r,review},null,2);
  const url=URL.createObjectURL(new Blob([body],{type:'application/json'}));
  const a=el(document.body,'a');a.href=url;a.download='Tracewise_review_'+(i+1)+'.json';
  a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function controls(p,r,i){
  const wrap=div(p,'panel review');
  const head=div(wrap,'between');el(head,'h2','Engineer decision');
  const state=el(wrap,'p','','micro');state.setAttribute('role','status');
  const choices=div(wrap,'controls');
  const buttons=[];
  function sync(){
    const value=decisions.get(i)?.decision;
    state.textContent=value?'Recorded locally · '+value:'Awaiting human review';
    buttons.forEach(b=>b.setAttribute('aria-pressed',String(value===b.textContent)));
    clear.disabled=!value;
  }
  function choose(choice){
    if(choice)decisions.set(i,{decision:choice,reviewed_at:new Date().toISOString()});
    else decisions.delete(i);
    if(['done','pending'].includes($('filter').value)){
      // Keep the selected case visible after a decision so it can be exported.
      $('filter').value='';
      search(false);
    }else{sync();list()}
  }
  const clear=button(head,'Clear decision',()=>choose(null),'textlink');
  for(const c of ['Approve','Reject','Request more investigation']){
    buttons.push(button(choices,c,()=>choose(c)));
  }
  const actions=div(wrap,'between');
  button(actions,'Export review JSON',()=>save(r,i),'primary');
  const toggle=button(actions,'Add a note',()=>{
    note.hidden=!note.hidden;
    toggle.setAttribute('aria-expanded',String(!note.hidden));
    toggle.textContent=note.hidden?'Show note':'Hide note';
    if(!note.hidden)text.focus();
  },'note');
  const note=el(wrap,'label','Optional note for the exported review','sub');
  note.hidden=!notes.get(i);
  toggle.setAttribute('aria-expanded',String(!note.hidden));
  if(!note.hidden)toggle.textContent='Hide note';
  const text=el(note,'textarea');text.maxLength=1000;text.rows=2;
  text.placeholder='Record a reason or an evidence request';text.value=notes.get(i)||'';
  text.oninput=()=>notes.set(i,text.value);
  el(wrap,'p','Export to retain your decision. No change is applied and no request is sent.','sub');
  sync();
}
function render(){
  clearInterval(clock);clock=null;
  const view=$('view'),i=current,r=rows[i];
  view.replaceChildren();
  if(!r){el(view,'p',rows.length?'No matching cases. Try a different filter.':'No cases in this package.','panel empty');return}
  const index=new Map(arr(r.evidence).map(e=>[e.id,e]));
  const refs=(p,ids)=>{
    if(!arr(ids).length)return;
    const line=div(p,'row');
    for(const id of new Set(arr(ids))){
      const e=index.get(id),b=button(line,id,()=>show(e),'cite');
      b.disabled=!e;b.title=e?str(e.source):'Record unavailable';
      b.setAttribute('aria-label','Evidence '+id+' · '+b.title);
    }
  };
  const h=div(view,'head');
  const up=div(h,'between');
  const title=el(up,'h1',r.target||r.summary||'Review package');title.id='title';title.tabIndex=-1;
  const tools=div(up,'row');
  if(r.evidence_verification?.formal)badge(tools,'Lean · evidence policy passed','good');
  else if(r.gate?.formal)badge(tools,'Lean · review passed','good');
  button(tools,'Export review',()=>save(r,i),'textlink');
  const first=div(h,'between');
  const meta=div(first,'row');
  verdict(meta,r); badge(meta,label(r.severity||'Unknown')+' severity');
  el(meta,'span',time(r.at),'sub');
  el(first,'span',r.id,'sub id');
  const tabs=div(h,'tabs');
  tabs.setAttribute('role','group');tabs.setAttribute('aria-label','Investigation views');
  const names=['Summary',...(r.replay?['Replay']:[]),'Evidence','Timeline'];
  if(!names.includes(section))section='Summary';
  for(const name of names){
    const tab=button(tabs,name,()=>showSection(name));
    tab.setAttribute('aria-pressed',String(section===name));
  }
  const columns=div(view,'columns'),left=div(columns,'stack'),right=div(columns,'stack');
  const u=r.usage||{};
  const dx=r.diagnosis14;
  if(section==='Replay'){replayLab(left,right,r);return}
  if(section==='Summary'){
  const focus=div(left,'panel focus'),top=div(focus,'between');
  el(top,'h2',r.cause_status==='confirmed'?'Root cause':r.cause_status==='likely'?'Likely cause':'Assessment');
  badge(top,label(r.confidence||'unknown')+' confidence',r.confidence==='high'?'good':'warn');
  el(focus,'p',r.cause||r.summary,'lead');
  refs(focus,arr(r.chain)[0]?.refs||r.citations);
  if(dx&&r.verdict==='incident'){
    const box=div(focus,'origin14'),head=div(box,'between');
    el(head,'h3','Likely location');
    el(head,'strong',dx.location||'Unresolved');
    if(dx.location&&r.family==='unknown')el(box,'p','The evidence points to this component. The initiating cause remains open.','sub');
    refs(box,dx.location_refs);
    button(box,'Compare evidence →',()=>showSection('Evidence'),'plain');
    if(r.family!=='unknown')estimate15(focus,r);
  }
  if(r.conflict)el(focus,'p','Conflicting evidence needs investigation.','callout');
  if(arr(r.missing).length)fact(div(focus,'callout'),'Missing evidence',r.missing);
  if(r.review_lead){
    const lead=div(focus,'callout');
    fact(lead,'Unverified lead',[r.review_lead.component,r.review_lead.next_check]);
    refs(lead,r.review_lead.refs);
  }
  if(dx&&r.qwen){
    modelReview14(focus,r,refs);
  }else if(r.qwen?.calls){
    const q=div(focus,'callout');
    fact(q,'Qwen review · follow-up',r.qwen.suggestion);
    refs(q,r.qwen.refs);
    el(q,'small',str(r.qwen.total_tokens)+' tokens · CPU only · Advisory');
  }
  const notices=arr(r.warnings).filter(t=>!str(t).startsWith('Qwen advisory only.'));
  if(notices.length)fact(div(focus,'callout'),'Warnings',notices);
  if(r.severity_reason)el(focus,'p',r.severity_reason,'sub');
  const stat=div(focus,'row statline');
  for(const [k,v] of [['rounds',r.rounds],['tool calls',u.tool_calls],['records',index.size],['ms',u.elapsed_ms==null?null:Math.round(u.elapsed_ms)]]){
    if(v!=null)el(stat,'span',str(v)+' '+k,'label');
  }
  const a=r.approval,change=a.change||r.change;
  const plan=div(right,'panel plan'),upper=div(plan,'between');
  el(upper,'h2','Recommendation');badge(upper,'Not applied','good');
  el(plan,'p',a.proposal);
  if(change){
    const diff=detail(plan,change.path||'Proposed change');
    const body=div(diff,'chunk');
    if(change.rationale)el(body,'p',change.rationale);
    if(change.diff){
      const code=el(body,'pre','','changes');
      for(const line of str(change.diff).split('\n')){
        el(code,'span',line+'\n',line.startsWith('+')?'plus':line.startsWith('-')?'minus':'');
      }
    }
    refs(body,change.refs);
  }
  fact(plan,'Potential impact',a.impact);
  const checks=detail(plan,'Risks, validation and rollback'),review=div(checks,'chunk');
  fact(review,'Risks',a.risks);fact(review,'Validation',a.validation);fact(review,'Rollback',a.rollback);
  controls(right,r,i);
  preview(left,r);
  graph(left,r.dependency||{},refs);
  phase(right,r);
  return;
  }
  if(section==='Evidence'){
    if(dx)ratings14(left,r,refs);
    sensitivity(left,r);
    if(r.diagnosis15)trail15(right,r.diagnosis15,refs);
    graph(right,r.dependency||{},refs);
    phase(right,r);
  }else{
    player(left,r,refs);
    const counts=div(right,'panel');
    el(counts,'h2','Investigation cost');
    stats(counts,[['Passes',r.rounds],['Tool calls',u.tool_calls],['Records',index.size],
      ['Time (ms)',u.elapsed_ms==null?null:Math.round(u.elapsed_ms)],['LLM tokens',u.tokens]]);
    el(counts,'p','Playback follows the recorded trace and sends no tool requests.','sub');
  }
  function series(title,items,make){
    if(!arr(items).length)return;
    const bucket=detail(left,title,items.length);
    items.forEach((item,j)=>{
      const step=div(bucket,'chunk');
      make(step,item,j);refs(step,item.refs);
    });
  }
  if(section==='Evidence'){
  series('Causal chain',r.chain,(p,item,j)=>el(p,'p',(j+1)+'. '+item.text));
  series('Hypotheses',r.hypotheses,(p,item)=>{
    const head=div(p,'between');el(head,'h3',item.name);
    badge(head,item.status,item.status==='supported'?'good':item.status==='open'?'warn':'');
    el(p,'p',item.reason);
  });
  series('Evidence timeline',[...index.values()].sort((a,b)=>Date.parse(a.at)-Date.parse(b.at)),(p,item)=>{
    const head=div(p,'row');refs(head,[item.id]);el(head,'h3',item.source);el(head,'small',time(item.at));
    el(p,'p',item.detail);
  });
  }else{
  series('Investigation plan',r.planner,(p,item,j)=>{
    el(p,'h3','Pass '+str(item.round||j+1)+' · '+str(item.action));
    el(p,'p',item.reason);if(item.outcome)el(p,'p',item.outcome,'sub');
  });
  series('Investigation trace',r.trace,(p,item,j)=>{
    el(p,'h3',(j+1)+'. '+item.action);el(p,'p',item.reason);
  });
  series('Related incidents',r.related,(p,item)=>{
    el(p,'h3',item.id);if(item.similarity!=null)el(p,'small','Similarity · '+item.similarity);
    el(p,'p',item.resolution);
  });
  }
  const audit=detail(right,'Signals, policy checks and usage');
  const guard=div(audit,'chunk');
  const gate=r.gate||{};
  if(r.signal){
    fact(guard,'Signal source',r.signal.mode);
    if(r.signal.samples!=null)fact(guard,'Telemetry',r.signal.samples+' new samples · '+r.signal.history+' historical samples · '+arr(r.signal.leads).length+' leads');
  }
  if(arr(r.alerts).length>1)fact(guard,'Grouped alert IDs',r.alerts);
  fact(guard,'Review gate',gate.formal?'Lean '+str(gate.lean_version)+' checked the review conditions.':gate.review_only?'Local policy check. No formal attestation.':'No formal attestation supplied.');
  if(r.preview_verification){
    const v=r.preview_verification;
    fact(guard,'Change preview policy',v.formal?'Lean '+str(v.version)+' checked the preview conditions.':'Local policy check. No formal attestation.');
  }
  if(r.hybrid_verification){
    const h=r.hybrid_verification;
    fact(guard,'Hybrid evidence policy',h.formal?'Lean '+str(h.version)+' checked the diagnosis and change conditions.':'Python checked the diagnosis and change conditions.');
  }
  if(gate.formal||r.preview_verification?.formal||r.evidence_verification?.formal){
    el(guard,'p','Formal checks cover the rules for supplied inputs. The diagnosis still depends on the observed evidence.','sub');
  }
  if(r.attribution_verification){
    const p=r.attribution_verification;
    fact(guard,'Attribution rules',p.formal?'Lean '+str(p.version)+' · '+str(p.checked_rows)+' policy combinations verified.':'Python only. No formal attestation.');
    for(const test of arr(p.checks)){
      if(test.reason==='final disposition')continue;
      fact(guard,label(test.reason),test.allow_upstream?'Supported dependency':test.allow_cloud?'Provider evidence present':'Insufficient support');
      refs(guard,test.refs);
    }
  }
  if(r.evidence_verification){
    const v=r.evidence_verification;
    fact(guard,'Final evidence policy',v.formal?'Lean '+str(v.version)+' · '+fmt(v.checked_rows)+' policy combinations verified.':'Python checked the final report. No formal attestation.');
    if(v.inputs?.closed)el(guard,'p','All required evidence links resolved in this report.','sub');
    if(v.digest)fact(guard,'Lean source SHA-256',v.digest);
    if(v.prior){
      fact(guard,'Prior review and preview policy',v.prior.formal?'Lean '+str(v.prior.version)+' · '+fmt(v.prior.checked_rows)+' additional policy combinations verified.':'Python checked the prior review policy.');
      if(v.prior.digest)fact(guard,'Prior Lean source SHA-256',v.prior.digest);
    }
  }
  if(r.diagnosis15?.calibration?.model_sha256)fact(guard,'Training artifact SHA-256',r.diagnosis15.calibration.model_sha256);
  if(r.qwen)fact(guard,'Primary Qwen review',r.qwen.status+' · '+str(r.qwen.prompt_tokens)+' input tokens · '+str(r.qwen.completion_tokens)+' output tokens');
  if(dx&&u.qwen_calls)fact(guard,'All Qwen calls including evidence checks',fmt(u.qwen_calls)+' calls · '+fmt(u.tokens)+' tokens');
  fact(guard,'Checks',r.safety);
  fact(guard,'Triggered signals',arr(r.triggers).join(', ')||'None recorded');
  fact(guard,'Model',u.model??'Undeclared');
  fact(guard,'Tokens',u.tokens);
  fact(guard,'External services',u.external_services==null?'Undeclared':u.external_services.length?u.external_services:'None');
}

let section='Summary',clock=null;
const fmt=x=>typeof x==='number'&&Number.isFinite(x)?x.toLocaleString('en-US',{maximumFractionDigits:2}):str(x);

function estimate15(p,r){
  if(r.diagnosis17){
    const box=div(p,'estimate15');
    el(box,'h3',r.family==='unknown'?'Cause still open':'Likely cause under review');
    el(box,'small',r.diagnosis17.decision);
    return;
  }
  const d=r.diagnosis15,lead=d?.candidates?.[0],value=d?.calibration?.probability;
  if(!lead||!Number.isFinite(value))return;
  const box=div(p,'estimate15');
  el(box,'strong',fmt(Math.round(value*1000)/10)+'%');
  const text=div(box);
  el(text,'h3','Estimated chance the top cause family is correct');
  el(text,'small',label(lead.family)+(r.family==='unknown'?' · Cause still open':'')+' · Based on prior cases. Accuracy may vary on new workloads.');
}
function trail15(p,d,refs){
  const box=div(p,'panel trail15');
  el(box,'h2','Evidence used');
  el(box,'small','Cutoff · '+time(d.cutoff));
  function group(title,items,describe,empty){
    const head=div(box,'between');
    el(head,'h3',title);badge(head,items.length);
    if(!items.length){el(box,'p',empty,'sub');return}
    const list=div(box,'records');
    for(const item of items){
      const entry=div(list,'entry');
      el(entry,'p',describe(item));refs(entry,item.refs);
    }
  }
  group('Retrieved evidence',arr(d.retrieval),item=>item.purpose,'No additional evidence was retrieved.');
  group('Observed symptoms',arr(d.symptoms),item=>item.component,'No separate symptoms were recorded.');
  const observations=arr(d.facts??d.observations);
  if(observations.length){
    const timeline=detail(box,'Observation times and roles',observations.length);
    for(const item of observations){
      const row=div(timeline,'chunk');
      const heading=div(row,'between');
      el(heading,'h3',item.component);
      badge(heading,label(item.role));
      if(item.onset_at)el(row,'small','Onset · '+time(item.onset_at));
      el(row,'small','Observed · '+time(item.observed_at));
      if(item.timing==='late clue')el(row,'p','This observation came after the impact. Onset is unknown.','sub');
      else if(item.timing==='historical')el(row,'p','Earlier same-run context','sub');
      refs(row,[item.ref]);
    }
  }
}
function modelReview14(p,r,refs){
  const q=r.qwen,box=div(p,'advice14'),head=div(box,'between');
  el(head,'h3','Qwen review');
  badge(head,q.status==='suggested'?(r.diagnosis15?'Used in ranking':'Suggested a cause'):q.status==='abstained'?'Abstained':'Skipped');
  if(q.status==='skipped')el(box,'p','No model review was needed for this diagnosis.','sub');
  else if(q.suggestion&&q.status!=='suggested')el(box,'p',q.suggestion);
  const votes=arr(r.diagnosis15?.model_votes??r.diagnosis14.qwen);
  for(const vote of votes){
    const row=div(box,'row');
    el(row,'strong',label(vote.family));
    if(vote.role||q.role)badge(row,'Role · '+label(vote.role||q.role));
    badge(row,vote.accepted?'Supported by evidence':'Held for review',vote.accepted?'good':'warn');
    refs(row,vote.refs);
  }
  if(!votes.length)refs(box,q.refs);
  for(const item of arr(r.diagnosis17?.model_alternatives)){
    const row=div(box,'row');
    el(row,'strong',label(item.family));
    badge(row,item.status==='corroborated'?'Model agreement':'Unverified alternative',
          item.status==='corroborated'?'good':'warn');
    refs(row,item.model_refs);
  }
  if(r.diagnosis17?.historical_refs?.length){
    el(box,'small','Earlier same-run records');
    refs(box,r.diagnosis17.historical_refs);
  }
  if(q.calls){
    const name=str(q.model).split('/').pop().replace(/-GGUF$/i,'');
    el(box,'small',(name?name+' · ':'')+fmt(q.total_tokens)+' tokens · CPU only · Advisory');
  }
  const extra=(r.usage?.qwen_calls||0)-(q.calls||0);
  if(extra>0)el(box,'small',fmt(extra)+' additional CPU '+(extra===1?'call':'calls')+' during evidence withdrawal.');
}

function ratings14(p,r,refs){
  const dx=r.diagnosis14,box=div(p,'panel rating14'),head=div(box,'between');
  el(head,'h2','Evidence ratings');
  if(Number.isFinite(dx.window_hours))badge(head,fmt(dx.window_hours)+' h window');
  if(dx.location){
    const place=div(box,'row');
    el(place,'span','Likely location','label');el(place,'strong',dx.location);
    refs(place,dx.location_refs);
  }
  const candidates=arr(r.diagnosis15?.candidates??dx.ranking);
  if(candidates.length){
    if(r.diagnosis15){
      estimate15(box,r);
      el(box,'h3','Relative weights');
      el(box,'p','The bars divide support among the candidates and the unresolved option. The estimate above comes from a separate calibration model.','sub');
    }else el(box,'p','Scores from 0 to 1 compare support within this case. They do not estimate the chance of a correct diagnosis.','sub');
  }else{
    el(box,'p','No cause has enough evidence to rank.','sub');
  }
  function rating(title,value,color){
    const item=div(box,'candidate'),titleRow=div(item,'between');
    el(titleRow,'h3',title);
    if(Number.isFinite(value)){
      el(titleRow,'span',value.toFixed(3),'value');
      const track=div(item,'rail');
      track.setAttribute('aria-hidden','true');
      el(track,'i','',color).style.width=(100*Math.min(1,Math.max(0,value)))+'%';
    }
    return item;
  }
  const sourceNames={structured:'Structured record',parser13:'1.3 parser',parser14:'1.4 parser',
    semantic:'Concept match',graph:'Dependency graph',qwen:'Qwen',pointer:'Blocking link',comparison:'Comparison'};
  for(const [index,candidate] of candidates.entries()){
    const selected=candidate.family===r.family&&candidate.component===r.component;
    const item=rating(str(candidate.component)+' · '+label(candidate.family),candidate.probability,selected?'teal':'');
    if(r.diagnosis15){
      const sources=div(item,'row sources15');
      if(Number.isFinite(candidate.score))el(sources,'span','Score '+fmt(candidate.score),'sub');
      for(const key of arr(candidate.sources)){
        badge(sources,Object.hasOwn(sourceNames,key)?sourceNames[key]:label(key),key==='qwen'?'good':'');
      }
    }
    const factors=arr(candidate.factors??dx.ranking?.[index]?.factors);
    if(factors.length)el(item,'p',factors.map(label).join(' · '),'sub');
    refs(item,candidate.refs);
  }
  if(Number.isFinite(dx.unknown_probability))rating('Cause unresolved',dx.unknown_probability,'salmon');
  if(arr(dx.requests).length)fact(div(box,'separate'),'Evidence to request',dx.requests);
  if(r.qwen)modelReview14(box,r,refs);
}

function showSection(name){
  section=name;
  const y=$('view').getBoundingClientRect().top;
  render();
  if(y<0)$('view').scrollIntoView({block:'start'});
  const b=document.querySelector('.tabs button[aria-pressed=true]');
  if(b)b.focus({preventScroll:true});
}
function stats(p,pairs){
  const group=div(p,'factGroup');
  for(const [name,value,style] of pairs){
    if(value==null||value==='')continue;
    const box=div(group,'factBox '+(style||''));
    el(box,'span',name);el(box,'strong',fmt(value));
  }
  if(!group.children.length)group.remove();
}
function bars(p,items){
  const group=div(p,'summarybar'),maximum=Math.max(1,...items.map(([,n])=>Math.abs(n)));
  for(const [name,n,color] of items){
    if(!Number.isFinite(n))continue;
    const row=div(group,'bar');el(row,'span',name);
    const track=div(row,'rail'),bar=el(track,'i','',color||'');
    bar.style.width=Math.min(100,Math.abs(n)*100/maximum)+'%';
    el(row,'strong',fmt(n));
  }
}
function phase(p,r){
  const work=r.impact;
  if(!work)return;
  const box=div(p,'panel impact'),head=div(box,'between');
  el(head,'h2','Business impact');
  if(work.sla_status)badge(head,'SLA · '+label(work.sla_status),/breach|late|miss/i.test(work.sla_status)?'hot':'');
  stats(box,[['Affected',work.affected_count],['Delay',work.delay_minutes==null?null:fmt(work.delay_minutes)+' min'],['Deadline',work.deadline_minutes==null?null:fmt(work.deadline_minutes)+' min'],['Priority',work.priority]]);
  if(work.summary)el(box,'p',work.summary,'sub');
  if(arr(work.downstream).length)el(box,'p','Downstream · '+arr(work.downstream).join(', '),'sub');
}
function preview(p,r){
  const v=r.replay,w=arr(r.withdrawals),n=w.filter(x=>x.changed).length;
  if(!v&&!w.length)return;
  const box=div(p,'panel replayColor');
  const h=div(box,'between');
  el(h,'h2',v?'Counterfactual replay':'Evidence check');
  if(v){
    badge(h,v.status);
    if(v.status==='verified'){
      bars(box,[['Baseline',v.baseline],['Observed',v.current,'salmon'],['Trial output',v.best?.count,'teal']]);
      if(v.best)el(box,'p','Smallest passing trial · Restore '+arr(v.best.restore).map(label).join(' + ')+'.','sub');
    }else if(v.summary)el(box,'p',v.summary,'sub');
  }
  const nav=div(box,'between');
  if(w.length)el(nav,'span',n+' of '+w.length+' channel checks changed the result.','sub');
  button(nav,v?'Explore replay →':'Compare sources →',()=>showSection(v?'Replay':'Evidence'),'primary');
}
function replayLab(p,aux,r){
  const v=r.replay;
  if(!v)return;
  const box=div(p,'panel focus'),head=div(box,'between');
  el(head,'h2','Replay lab');badge(head,v.status,v.status==='verified'?'good':'warn');
  el(box,'p',v.summary||'No replay details supplied.');
  if(v.status!=='verified'){
    fact(box,'Evidence required',v.missing);
    el(box,'p','This package has no verified simulation. Source comparisons are available under Evidence.','sub');
    return;
  }
  const factors=arr(v.factors),all=2**factors.length-1;
  const trials=arr(v.trials),cells=arr(v.cells);
  const maskOf=t=>typeof t.mask==='number'?t.mask:factors.reduce((m,f,i)=>arr(t.restore).includes(f)?m:m+2**i,0);
  const known=new Map(cells.map(c=>[c.mask,c.count]));
  const definition={input:'Input',filter:'Filter',cap:'Limit'};
  const pretty=f=>Object.hasOwn(definition,f)?definition[f]:label(f);
  const changeName=t=>arr(t?.restore).length?t.restore.map(pretty).join(' + '):'Current';
  let mask=v.best?maskOf(v.best):all;
  const pickers=[],choices=[];
  const stage=div(box,'factGroup');
  const matrixHead=div(box,'row separate');
  el(matrixHead,'h3','Accepted shipments');
  const selections=div(box,'picks');
  const capChoices=[];
  const table=div(box,'matrix');
  const explanation=el(box,'p','Select a cell to inspect a combination. Each cell shows a measured replay count.','sub');
  const response=div(box);
  function update(){
    const cap=factors.indexOf('cap'),prior=cap>=0&&(mask&(1<<cap))===0;
    const trial=trials.find(t=>maskOf(t)===mask);
    pickers.forEach(([b,m])=>b.setAttribute('aria-pressed',String(m===mask)));
    capChoices.forEach(([b,usePrior])=>b.setAttribute('aria-pressed',String(usePrior===prior)));
    const base=mask&~3;
    const m=prior?v.matrix_prior_cap:v.matrix;
    for(const [b,k,c,d] of choices){
      const bit=base|k;const num=known.get(bit)??m?.[k&1]?.[(k>>1)&1];
      b.setAttribute('aria-pressed',String(mask===bit));
      b.setAttribute('aria-label',c+', '+d+', '+fmt(num)+' shipments');
      b.textContent=num==null?'–':fmt(num);b.disabled=num==null;
      b.onclick=()=>{mask=bit;update()};
    }
    const selected=known.get(mask)??trial?.count??(mask===all?v.current:mask===0?v.baseline:null);
    stage.replaceChildren();
    const numbers=[['Baseline',v.baseline],['Observed',v.current,'alert'],['Target',v.expected],['Selected',selected,'accent']];
    for(const [title,x,c] of numbers){
      const b=div(stage,'factBox '+(c||''));
      el(b,'span',title);el(b,'strong',x==null?'–':fmt(x));
    }
    response.replaceChildren();
    const desc=factors.map((f,i)=>pretty(f)+' '+((mask&(1<<i))?'current':'prior')).join('  ·  ');
    const line=div(response,'between');el(line,'h3',desc);
    if(mask===all){
      badge(line,'Recorded outcome');
      el(response,'p','Compare alternative inputs and rules against the observed output.','sub');
    }else if(trial){
      badge(line,trial.passed?'Checks passed':'Checks failed',trial.passed?'good':'hot');
      stats(response,[['Recovered IDs',trial.recovered_keys??trial.recovered],['Missing',trial.missing],['Unexpected',trial.unexpected],['Failed controls',trial.controls_failed]]);
    }else el(response,'p','This combination has a count only. No correction check was recorded.','sub');
    if(arr(trial?.blockers).length)el(response,'p','Failed checks · '+trial.blockers.map(label).join(', '),'sub');
    if(!(mask&1))el(response,'p','Prior input is a historical comparison. It cannot be proposed as a deployment.','callout');
  }
  const cap=factors.indexOf('cap');
  if(cap>=0){
    for(const prior of [false,true]){
      const b=button(selections,(prior?'Prior':'Current')+' limit',()=>{
        mask=prior?mask&~(1<<cap):mask|(1<<cap);
        update();
      });
      capChoices.push([b,prior]);
    }
  }
  if(factors[0]==='input'&&factors[1]==='filter'){
    el(table,'span','');el(table,'span','Prior filter');el(table,'span','Current filter');
    for(const a of [0,1]){
      const c=a?'Current input':'Prior input'; el(table,'span',c);
      for(const b of [0,1])choices.push([button(table,'',()=>{}),a+2*b,c,b?'Current filter':'Prior filter']);
    }
  }else{table.remove();explanation.remove()}
  const sandbox=div(aux,'panel');
  const heading=div(sandbox,'between');
  el(heading,'h2','Sandbox corrections');
  badge(heading,'Simulation only','good');
  if(v.best){
    el(sandbox,'p','Smallest passing trial','eyebrow');
    el(sandbox,'p','Restore '+changeName(v.best)+' to test '+fmt(v.best.count)+' output rows.','lead');
    button(sandbox,'Inspect passing trial',()=>{mask=maskOf(v.best);update()},'primary');
  }else el(sandbox,'p','No unique smallest passing trial was identified.','callout');
  if(trials.length){
    el(sandbox,'p','Inspect a recorded trial','sectionLabel');
    const select=div(sandbox,'picks');
    for(const t of [null,...trials]){
      const k=t?maskOf(t):all;
      const b=button(select,changeName(t),()=>{mask=k;update()});
      pickers.push([b,k]);
      b.title=t?(t.passed?'Passed':'Failed')+' checks, '+fmt(t.count)+' rows':'Observed output';
    }
  }
  el(sandbox,'p','A trial can recover rows and still fail identity or control checks. No trial writes to the platform.','sub');
  if(v.verification?.formal)el(sandbox,'p','Lean '+str(v.verification.version)+' checked the replay invariants. Correctness of source records remains a separate question.','noteBox');
  update();
  const attr=div(p,'panel'),a=div(attr,'between');
  el(a,'h2','What contributed to the loss?');
  badge(a,fmt(v.loss)+' rows net');
  if(arr(v.contributions).length){
    bars(attr,v.contributions.map((c,i)=>[pretty(c.factor),c.loss,c.loss<0?'salmon':i%2?'teal':'']));
    el(attr,'p','Shapley attribution averages each factor’s contribution across change orders. Negative contributions offset the loss.','sub');
    const details=detail(attr,'Exact shares and order sensitivity');
    for(const c of v.contributions){
      const row=div(details,'chunk');
      el(row,'h3',pretty(c.factor)+' · '+str(c.exact??c.loss)+' rows');
      if(c.min!=null&&c.max!=null)el(row,'p','Marginal range from '+fmt(c.min)+' to '+fmt(c.max)+' rows.');
    }
    for(const x of arr(v.interactions)){
      const row=div(details,'chunk');
      el(row,'h3',arr(x.factors).map(pretty).join(' × '));el(row,'p','Interaction loss · '+fmt(x.loss));
    }
  }
  if(arr(r.withdrawals).length)button(attr,'Remove evidence and compare →',()=>showSection('Evidence'),'plain');
}
function sensitivity(p,r){
  const w=arr(r.withdrawals);if(!w.length)return;
  const panel=div(p,'panel focus'),h=div(panel,'between');
  el(h,'h2','Test an evidence channel');badge(h,w.filter(x=>x.changed).length+' changed outcomes');
  el(panel,'p','Each stored recheck omits one input channel. Other channels may still contain related facts. Review decisions always refer to the original package.','sub');
  let chosen=Math.max(0,w.findIndex(x=>x.changed));
  const group=div(panel,'picks'),buttons=[];
  for(const [i,v] of w.entries()){
    const b=button(group,(v.changed?'● ':'')+label(v.source),()=>{chosen=i;paint()});
    buttons.push(b);
  }
  const comparison=div(panel,'compare');comparison.setAttribute('aria-live','polite');
  const caption=el(panel,'p','','sub');
  function paint(){
    const v=w[chosen];comparison.replaceChildren();
    buttons.forEach((b,j)=>b.setAttribute('aria-pressed',String(j===chosen)));
    for(const [title,x,cls] of [['Original',r,''],['Without '+label(v.source),v,'contrast '+(v.changed?'changed':'')]]){
      const c=div(comparison,cls);
      el(c,'span',title,'eyebrow');
      const head=div(c,'row');verdict(head,x);badge(head,x.cause_status||'unresolved');
      el(c,'h3',x.component||'Unresolved');
      el(c,'p',x.cause||x.summary,'sub');
      el(c,'p',label(x.confidence)+' confidence','micro');
      el(c,'p',(x===r?x.approval?.change:x.change)?'Change preview available':'Change preview withheld','sub');
      if(x.replay?.status||x.replay_status)el(c,'p','Replay · '+label(x.replay?.status||x.replay_status),'sub');
    }
    caption.textContent=(v.changed?'Result changed. ':'Result retained. ')+str(v.summary||'');
  }
  paint();
}
function player(p,r,refs){
  const seq=arr(r.trace);if(!seq.length)return;
  const box=div(p,'panel focus'),h=div(box,'between');
  el(h,'h2','Investigation playback');
  const count=badge(h,'');
  const stage=div(box,'stepCard');stage.setAttribute('aria-live','polite');
  const range=el(box,'input');range.type='range';range.min=1;range.max=seq.length;
  range.setAttribute('aria-label','Investigation step');
  let i=0;
  const nav=div(box,'row toolrow');
  const stop=()=>{clearInterval(clock);clock=null;play.textContent='Play'};
  const prev=button(nav,'Previous',()=>{stop();set(i-1)});
  const play=button(nav,'Play',()=>{
    if(clock){stop();return}
    if(i===seq.length-1)set(0);
    play.textContent='Pause';
    clock=setInterval(()=>{if(i>=seq.length-1)stop();else set(i+1)},2000);
  },'primary');
  const next=button(nav,'Next',()=>{stop();set(i+1)});
  button(nav,'Restart',()=>{stop();set(0)},'textlink');
  range.oninput=()=>{stop();set(+range.value-1)};
  function set(n){
    i=Math.max(0,Math.min(n,seq.length-1));
    range.value=String(i+1);count.textContent='Step '+(i+1)+' / '+seq.length;
    const x=seq[i];stage.replaceChildren();
    el(stage,'h3',x.action);el(stage,'p',x.reason,'sub');refs(stage,x.refs);
    prev.disabled=!i;next.disabled=i===seq.length-1;
    if(next.disabled)stop();
  }
  set(0);
}
"""


_INPUT = r"""
const intake=$('intake'),entry=$('entry'),submit=$('submit'),error=$('inputError'),statusText=$('inputMessage');
let file=null,pending=false;
function clearInput(){
  file=null;
  $('file').value='';entry.value='';error.textContent='';statusText.textContent='';
}
$('clearInput').onclick=clearInput;
$('openCase').onclick=()=>{intake.showModal();intake.scrollTop=0};
$('dismiss').onclick=()=>intake.close();
intake.onclose=clearInput;
function pick(f){
  if(!f||pending)return;
  if(f.size>maxBytes){clearInput();error.textContent='The selected file is too large.';return}
  file=f;entry.value='';error.textContent='';
  statusText.textContent=f.name;
}
$('file').onchange=()=>pick($('file').files[0]);
entry.oninput=()=>{file=null;$('file').value='';statusText.textContent='';error.textContent=''};
for(const kind of ['dragenter','dragover','dragleave','drop']){
  $('drop').addEventListener(kind,e=>{
    e.preventDefault();
    $('drop').classList.toggle('drag',kind==='dragenter'||kind==='dragover');
    if(kind==='drop')pick(e.dataTransfer.files[0]);
  });
}
function safeReport(x){
  if(!x||!x.approval||x.approval.executable!==false||x.approval.applied!==false||
     typeof x.verdict!=='string'||!Array.isArray(x.evidence)||!Array.isArray(x.trace))return false;
  for(const field of ['chain','trace','evidence','hypotheses','related','planner','withdrawals']){
    if(x[field]!=null&&(!Array.isArray(x[field])||x[field].some(v=>!v||typeof v!=='object')))return false;
  }
  for(const item of [x.replay?.factors,x.replay?.trials,x.replay?.contributions,x.replay?.interactions,x.dependency?.nodes,x.dependency?.edges]){
    if(item!=null&&(!Array.isArray(item)||item.some(v=>v==null)))return false;
  }
  for(const item of [x.diagnosis14?.ranking,x.diagnosis14?.qwen,x.diagnosis15?.candidates,x.diagnosis15?.model_votes,x.diagnosis15?.retrieval,x.diagnosis15?.symptoms,x.diagnosis15?.observations,x.diagnosis15?.facts]){
    if(item!=null&&(!Array.isArray(item)||item.some(v=>!v||typeof v!=='object')))return false;
  }
  return true;
}
function appendReports(items,background=false){
  if(!Array.isArray(items)||!items.length||items.length>1000||!items.every(safeReport)){
    throw new Error('Expected up to 1,000 complete, read-only Tracewise reports.');
  }
  const previous=current,start=rows.length;
  rows.push(...items);
  if(background){
    // Keep the open replay, notes and evidence selection intact on new arrivals.
    try{search(false,true)}catch(e){
      current=previous;rows.splice(start);search(false);throw e;
    }
    return;
  }
  $('search').value='';$('filter').value='';current=start;section='Summary';
  try{search(false)}catch{
    current=previous;rows.splice(start);search(false);
    throw new Error('A report could not be displayed. Check the package format.');
  }
  intake.close();$('title').focus();
}
submit.onclick=async()=>{
  if(pending)return;
  pending=true;submit.disabled=true;entry.disabled=true;$('file').disabled=true;
  $('clearInput').disabled=$('dismiss').disabled=true;
  error.textContent='';
  statusText.textContent='Working…';
  try{
    if(!file&&!entry.value.trim())throw new Error('Choose a file or paste JSON.');
    if(!file&&new Blob([entry.value]).size>maxBytes)throw new Error('The text exceeds the input limit.');
    appendReports(await receive(file,entry.value));
  }catch(e){
    statusText.textContent='';
    error.textContent=e instanceof SyntaxError?'Invalid JSON. Check the input format.':e instanceof TypeError?'Could not read the selected input. Check the file or local service.':e.message;
  }finally{
    pending=false;submit.disabled=entry.disabled=$('file').disabled=$('clearInput').disabled=$('dismiss').disabled=false;
  }
};
intake.oncancel=e=>{if(pending)e.preventDefault()};
search(true);
"""

_LIVE = r"""
const maxBytes=4*1024*1024;
let cursor=0,lastArrival=-1;
const feed=$('feed'),latest=$('latest');
latest.onclick=()=>{
  $('search').value=$('filter').value='';
  current=lastArrival;section='Summary';search(false);
  latest.hidden=true;$('title').focus();
};
async function poll(){
  const controller=new AbortController(),expiry=setTimeout(()=>controller.abort(),10000);
  try{
    const res=await fetch('/updates?after='+cursor,{
      mode:'same-origin',redirect:'error',credentials:'omit',cache:'no-store',
      headers:{'X-Tracewise':'local'},signal:controller.signal
    });
    if(!res.ok)throw new Error('Feed unavailable');
    const batch=await res.json();
    if(!Number.isSafeInteger(batch.cursor)||batch.cursor<0||!Array.isArray(batch.reports))throw new Error('Bad batch');
    if(batch.reports.length){
      appendReports(batch.reports,true);
      lastArrival=rows.length-1;latest.hidden=current===lastArrival;
    }
    cursor=batch.cursor;
    const status='Live feed'+(cursor?' · #'+cursor:'');
    if(feed.textContent!==status)feed.textContent=status;
  }catch{
    feed.textContent='Feed offline · retrying';
  }finally{
    clearTimeout(expiry);setTimeout(poll,3000);
  }
}
setTimeout(poll,0);
async function receive(file,value){
  const zip=file&&file.name.toLowerCase().endsWith('.zip');
  const response=await fetch('/analyze',{
    method:'POST',mode:'same-origin',redirect:'error',credentials:'omit',cache:'no-store',
    headers:{'Content-Type':zip?'application/zip':'application/json','X-Tracewise':'local'},
    body:file||value
  });
  if(!response.ok)throw new Error('The local investigator declined this input (HTTP '+response.status+'). Check the case format and input size.');
  return (await response.json()).reports;
}
"""

_OFFLINE = r"""
const maxBytes=16*1024*1024;
async function receive(file,value){
  const text=file?await file.text():value;
  try{
    const obj=JSON.parse(text);
    return Array.isArray(obj)?obj:obj.reports||[obj];
  }catch(e){
    if(!text.includes('\n'))throw e;
    return text.split(/\r?\n/).filter(s=>s.trim()).map(line=>JSON.parse(line));
  }
}
"""
