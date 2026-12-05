"""Single-file HTML report in the frosted glass style. No external requests: system fonts only."""

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ldap-lint report</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --rack: #3a2e27; --rack-2: #54443a; --led: #59d38f;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f9a72; --good-bg: rgba(31, 154, 114, .14); --bad: #c8452c; --bad-bg: rgba(226, 88, 58, .14); --warn: #a8670f; --warn-bg: rgba(200, 130, 20, .15);
  --crit: #9e1f3f; --crit-bg: rgba(158, 31, 63, .14); --info: #3f6b9a; --info-bg: rgba(63, 107, 154, .13);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Onest", "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif; --f-num: "Geist Mono", "Cascadia Mono", ui-monospace, Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120c09; --rack-2: #2a1e17;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff6f91; --crit-bg: rgba(255, 111, 145, .16); --info: #8db8e8; --info-bg: rgba(141, 184, 232, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --rack: #120c09; --rack-2: #2a1e17;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .68); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff6f91; --crit-bg: rgba(255, 111, 145, .16); --info: #8db8e8; --info-bg: rgba(141, 184, 232, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
/* subject object: a small server rack with status lights */
.room .rack { right: 11%; top: 12%; width: 18%; height: 38%; border-radius: 8px;
  background: radial-gradient(circle, var(--led) 0 3px, transparent 4px) 12px 10px / 100% 34px repeat-y,
              repeating-linear-gradient(180deg, var(--rack-2) 0 30px, var(--rack) 30px 34px); box-shadow: inset 0 0 0 6px var(--rack) }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 440px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; border: 0; cursor: pointer; padding: 6px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0; border-top: 4px solid var(--c, var(--glass-edge)) }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px; text-transform: capitalize }
.tile .big { font-size: 30px; font-weight: 500 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap; text-transform: uppercase; letter-spacing: .03em }
.sev-critical { background: var(--crit-bg); color: var(--crit) } .sev-high { background: var(--bad-bg); color: var(--bad) }
.sev-medium { background: var(--warn-bg); color: var(--warn) } .sev-low { background: var(--good-bg); color: var(--good) } .sev-info { background: var(--info-bg); color: var(--info) }
.pill.flat { background: var(--card); color: var(--ink-2); text-transform: none; letter-spacing: 0 }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 14px; align-items: start }
.stack { display: flex; flex-direction: column; gap: 14px; min-width: 0 }
.top { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px }
.top li { display: grid; grid-template-columns: 74px minmax(0, 1fr); gap: 10px; align-items: start; font-size: 13px }
.top li small { display: block; color: var(--ink-2); font-size: 12px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 70ch }
.kv { display: grid; grid-template-columns: auto 1fr; gap: 6px 16px; font-size: 13px; margin: 0 }
.kv dt { color: var(--ink-2) } .kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere }

.fc { display: grid; grid-template-columns: minmax(150px, 260px) minmax(0, 1fr) 36px; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 3px 0; min-width: 0 }
.fc .name small { display: block; font-size: 11px; color: var(--ink-3) }
.ftrack { position: relative; height: 22px; border-radius: 6px }
.ftrack::before { content: ""; position: absolute; inset: 9px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 5px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c) }
.fc .val { font-size: 12px; text-align: right }

.filters { display: flex; flex-wrap: wrap; gap: 6px; align-items: center }
.filters button { font: inherit; font-size: 12.5px; border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); padding: 6px 12px; border-radius: var(--r-pill); cursor: pointer }
.filters button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.search { font: inherit; font-size: 13px; padding: 7px 14px; border-radius: var(--r-pill); border: 1px solid var(--glass-edge); background: var(--card-hi); color: var(--ink); min-width: 200px; flex: 1; max-width: 320px }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 10px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
td.nw { white-space: nowrap }
.scroll { overflow-x: auto }
.scroll table { min-width: 640px }
td .ttl { display: block; font-size: 12px; color: var(--ink-2) }
td .dn { display: block; font-size: 11px; color: var(--ink-3); font-family: var(--f-num); overflow-wrap: anywhere }
td .fix { display: block; margin-top: 4px; font-size: 12px; color: var(--ink-2) }
td .fix::before { content: "Fix: "; font-weight: 600; color: var(--good) }
.flags { display: flex; flex-wrap: wrap; gap: 3px }
.flags span { font-family: var(--f-num); font-size: 10.5px; padding: 1px 6px; border-radius: 6px; background: var(--card); white-space: nowrap }
.flags span.risk { background: var(--bad-bg); color: var(--bad) }
.yes { color: var(--bad); font-weight: 600 } .muted { color: var(--ink-3) }

.tree { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px }
.tree li { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; font-size: 13px; padding: 6px 10px; border-radius: 12px; background: var(--card) }
.tree .hop { font-family: var(--f-num); font-size: 11.5px; color: var(--ink-2) }
.tree .sep { color: var(--ink-3); font-size: 12px }
.tree .leaf { font-weight: 600 }
.tree .grp { padding: 1px 7px; border-radius: 6px; background: var(--card-hi); font-size: 12px }
.tree .pg { padding: 1px 7px; border-radius: 6px; background: var(--warn-bg); color: var(--warn); font-size: 11.5px; font-family: var(--f-num) }
.tree .state { margin-left: auto }
.hint { font-size: 11.5px; color: var(--ink-3); margin: 8px 0 0 }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; transition: background .2s, color .2s; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, input:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(3, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) {
  .who span { display: none }
  .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) }
  .fc { grid-template-columns: minmax(0, 1fr) 36px } .fc .name { grid-column: 1 / -1; margin-top: 6px }
  .tile .big { font-size: 24px }
  .dock button { padding: 9px 11px; font-size: 12.5px }
}
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="rack"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who"><b>LL</b><span>ldap-lint</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="mid">Active Directory hygiene report</span></div>
    <span class="chip" id="asof"></span>
    <button type="button" class="theme" id="theme" aria-label="Switch light or dark theme">Dark</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="groups">Privileged groups</button>
  <button type="button" data-view="accounts">Accounts</button>
</nav>
<script>
const R = /*__DATA__*/null;
const SEVS = ["critical", "high", "medium", "low", "info"];
const SEVC = {critical: "var(--crit)", high: "var(--bad)", medium: "var(--warn)", low: "var(--good)", info: "var(--info)"};
const RISKY = new Set(["PASSWD_NOTREQD", "ENCRYPTED_TEXT_PWD_ALLOWED", "DONT_EXPIRE_PASSWORD", "TRUSTED_FOR_DELEGATION", "DONT_REQ_PREAUTH", "TRUSTED_TO_AUTH_FOR_DELEGATION", "USE_DES_KEY_ONLY"]);
const stage = document.getElementById("stage");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const sev = s => `<span class="pill sev-${s}">${s}</span>`;
let state = {sev: "all", q: "", aq: ""};

document.getElementById("asof").textContent = `as of ${R.as_of}, ${R.inputs.length} input file${R.inputs.length === 1 ? "" : "s"}`;
const total = R.findings.length;

function overview() {
  const sc = R.severity_counts, objs = R.objects;
  const byCheck = R.checks.map(c => ({...c, n: R.findings.filter(f => f.id === c.id).length})).filter(c => c.n);
  const max = Math.max(1, ...byCheck.map(c => c.n));
  const da = R.privileged_groups.find(g => g.group === "Domain Admins");
  const privAccounts = R.accounts.filter(a => a.privileged).length;
  const urgentAll = R.findings.filter(f => f.severity === "critical" || f.severity === "high").length;
  const urgent = R.findings.slice(0, Math.min(urgentAll, 6));
  return `<div class="head"><div><h1>Directory hygiene at a glance</h1>
    <p class="sub">${total} findings across ${R.accounts.length} accounts and ${objs.group || 0} groups, read offline from exported files. Severity reflects how directly the setting exposes an account, raised when the account is privileged.</p></div>
    <span class="tag">stale after ${R.settings.stale_days} days</span></div>
  <div class="tiles">${SEVS.map(s => `<div class="card lift tile" style="--c:${SEVC[s]}"><span class="lbl">${s}</span><span class="big num">${sc[s]}</span><span class="note">${s === "critical" ? "fix first" : s === "info" ? "for review" : "findings"}</span></div>`).join("")}</div>
  <div class="grid2">
    <section class="card panel-card"><h2>Findings by check</h2>
      <div class="fc">${byCheck.map(c => `<div class="row"><div class="name">${esc(c.title)}<small>${c.id} ${esc(c.check)}</small></div>
        <div class="ftrack"><i class="fill" style="width:${(c.n / max * 100).toFixed(1)}%;--c:${SEVC[c.severity]}"></i></div><div class="val num">${c.n}</div></div>`).join("")}</div>
      <p class="hint">Bar colour is the check's default severity.</p></section>
    <div class="stack"><section class="card panel-card solid-read"><h2>Scope</h2>
      <dl class="kv">
        <dt>As of</dt><dd class="num">${esc(R.as_of)}</dd>
        <dt>Inputs</dt><dd>${R.inputs.map(esc).join(", ") || "none"}</dd>
        <dt>Objects</dt><dd>${Object.entries(objs).map(([k, v]) => `${v} ${esc(k)}`).join(", ")}</dd>
        <dt>Privileged accounts</dt><dd class="num">${privAccounts}</dd>
        <dt>Domain Admins (effective)</dt><dd class="num">${da ? da.effective_accounts : "group not in export"}</dd>
        <dt>Nesting cycles</dt><dd class="num">${R.cycles.length}</dd>
        <dt>Parser warnings</dt><dd class="num">${R.warnings.length}</dd>
      </dl>
      <p class="hint">Offline snapshot only: no ACL, GPO or trust analysis.</p></section>
    <section class="card panel-card"><h2>Fix first</h2>
      <ul class="top">${urgent.map(f => `<li>${sev(f.severity)}<span><b>${esc(f.sam)}</b> ${esc(f.title)}<small>${esc(f.evidence)}</small></span></li>`).join("") || `<li class="muted">Nothing critical or high.</li>`}</ul>
      ${urgentAll > urgent.length ? `<p class="hint">${urgentAll - urgent.length} more in Findings.</p>` : ""}</section></div>
  </div>`;
}

function findingsRows() {
  const q = state.q.toLowerCase();
  return R.findings.filter(f => (state.sev === "all" || f.severity === state.sev) &&
    (!q || [f.sam, f.dn, f.title, f.evidence, f.id, f.check].join(" ").toLowerCase().includes(q)));
}
function findingsTable() {
  const rows = findingsRows();
  return `<table><thead><tr><th>Severity</th><th>Check</th><th>Account</th><th>Evidence and fix</th></tr></thead><tbody>${rows.map(f => `<tr>
    <td>${sev(f.severity)}</td><td><span class="num">${f.id}</span><span class="ttl">${esc(f.title)}</span></td>
    <td><b>${esc(f.sam)}</b> <span class="muted">${esc(f.kind)}</span><span class="dn">${esc(f.dn)}</span></td>
    <td>${esc(f.evidence)}<span class="fix">${esc(f.fix)}</span></td></tr>`).join("") || `<tr><td colspan="4" class="muted">No findings match.</td></tr>`}</tbody></table>
    <p class="hint">${rows.length} of ${total} shown.</p>`;
}
function findings() {
  const counts = R.severity_counts;
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Every finding names the object, the evidence read from the export, and a defensive fix.</p></div></div>
  <div class="filters" role="group" aria-label="Filter by severity">
    <button type="button" data-sev="all" aria-pressed="${state.sev === "all"}">All <span class="num">${total}</span></button>
    ${SEVS.map(s => `<button type="button" data-sev="${s}" aria-pressed="${state.sev === s}" style="text-transform:capitalize">${s} <span class="num">${counts[s]}</span></button>`).join("")}
    <input class="search" id="fq" type="search" placeholder="Search account, DN, evidence" aria-label="Search findings" value="${esc(state.q)}">
  </div>
  <section class="card panel-card solid-read"><div class="scroll" id="ftable">${findingsTable()}</div></section>`;
}

function chain(m) {
  const parts = m.path.map((p, i) => {
    if (i === m.path.length - 1) return `<span class="leaf">${esc(p)}</span>`;
    if (p.startsWith("(primaryGroupID")) return `<span class="pg">${esc(p.slice(1, -1))}</span>`;
    return `<span class="grp">${esc(p)}</span>`;
  });
  return parts.join(`<span class="sep" aria-hidden="true">&rsaquo;</span>`);
}
function groups() {
  const cards = R.privileged_groups.map(g => {
    const accts = g.members.filter(m => ["user", "computer", "gmsa"].includes(m.kind));
    const nested = g.members.filter(m => m.kind === "group");
    return `<section class="card panel-card ${g.group === "Domain Admins" ? "solid-read" : ""}">
      <h2>${esc(g.group)} <span class="pill flat">${g.effective_accounts} effective accounts</span> <span class="pill flat">${g.direct} direct members</span>${nested.length ? `<span class="pill flat">${nested.length} nested groups</span>` : ""}</h2>
      <ul class="tree">${accts.map(m => `<li>${chain(m)}<span class="state">${m.enabled ? "" : `<span class="pill sev-medium">disabled</span>`}${m.nested ? ` <span class="pill flat">nested</span>` : ""}</span></li>`).join("") || `<li class="muted">No accounts.</li>`}</ul></section>`;
  }).join("");
  return `<div class="head"><div><h1>Who is effectively privileged</h1>
    <p class="sub">Group membership resolved transitively, including primaryGroupID, which never shows in a group's member list. Each line reads from the privileged group down to the account.</p></div>
    <span class="tag">${R.cycles.length} nesting cycle${R.cycles.length === 1 ? "" : "s"}</span></div>
  ${cards || `<section class="card panel-card">No privileged groups found in the export.</section>`}`;
}

function accountRows() {
  const q = state.aq.toLowerCase();
  return R.accounts.filter(a => !q || [a.sam, a.dn, a.kind, a.uac_flags.join(" ")].join(" ").toLowerCase().includes(q));
}
function accountsTable() {
  const rows = accountRows();
  return `<table><thead><tr><th>Account</th><th>Kind</th><th>Enabled</th><th>Privileged</th><th>Last logon</th><th>Password set</th><th>userAccountControl</th><th class="n">Findings</th></tr></thead><tbody>
  ${rows.map(a => `<tr><td><b>${esc(a.sam)}</b><span class="dn">${esc(a.sid || "")}</span></td><td>${esc(a.kind)}</td>
    <td>${a.enabled ? "yes" : `<span class="muted">no</span>`}</td><td>${a.privileged ? `<span class="yes">yes</span>` : `<span class="muted">no</span>`}</td>
    <td class="num nw">${esc(a.last_logon || "never")}</td><td class="num nw">${esc(a.pwd_last_set || "never")}</td>
    <td><div class="flags">${a.uac_flags.map(f => `<span class="${RISKY.has(f) ? "risk" : ""}">${esc(f)}</span>`).join("")}</div></td>
    <td class="n num">${a.findings}</td></tr>`).join("")}</tbody></table><p class="hint">${rows.length} of ${R.accounts.length} accounts shown.</p>`;
}
function accounts() {
  return `<div class="head"><div><h1>Accounts</h1><p class="sub">Users, computers and managed service accounts with decoded userAccountControl flags. Risky flags are tinted.</p></div>
    <input class="search" id="aq" type="search" placeholder="Filter accounts or flags" aria-label="Filter accounts" value="${esc(state.aq)}"></div>
  <section class="card panel-card solid-read"><div class="scroll" id="atable">${accountsTable()}</div></section>`;
}

stage.addEventListener("click", e => {
  const b = e.target.closest("[data-sev]");
  if (!b) return;
  state.sev = b.dataset.sev;
  document.querySelectorAll("[data-sev]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
  document.getElementById("ftable").innerHTML = findingsTable();
});
stage.addEventListener("input", e => {
  if (e.target.id === "fq") { state.q = e.target.value; document.getElementById("ftable").innerHTML = findingsTable() }
  if (e.target.id === "aq") { state.aq = e.target.value; document.getElementById("atable").innerHTML = accountsTable() }
});

const themeBtn = document.getElementById("theme");
function effectiveDark() {
  const t = document.documentElement.dataset.theme;
  return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
}
function syncTheme() { themeBtn.textContent = effectiveDark() ? "Light" : "Dark" }
themeBtn.addEventListener("click", () => {
  document.documentElement.dataset.theme = effectiveDark() ? "light" : "dark";
  try { localStorage.setItem("ldap-lint-theme", document.documentElement.dataset.theme) } catch (_) {}
  syncTheme();
});

const VIEWS = {overview, findings, groups, accounts};
function parseHash() {
  const [view, ...opts] = location.hash.slice(1).split("&");
  const o = Object.fromEntries(opts.map(x => x.split("=")));
  return {view, theme: o.theme, sev: o.sev};
}
function show(name, keepHash) {
  const v = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[v]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === v ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + v) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(parseHash().view, true));
const init = parseHash();
let saved = null;
try { saved = localStorage.getItem("ldap-lint-theme") } catch (_) {}
if (init.theme === "dark" || init.theme === "light") document.documentElement.dataset.theme = init.theme;
else if (saved === "dark" || saved === "light") document.documentElement.dataset.theme = saved;
if (SEVS.includes(init.sev)) state.sev = init.sev;
syncTheme();
show(init.view, true);
</script>
</body>
</html>
"""
