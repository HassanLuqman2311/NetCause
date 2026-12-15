"""Interactive graph workspace (vis-network). Standalone page, also used inside the dashboard iframe."""
import json

TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.45 "Segoe UI",system-ui,sans-serif;color:#1e293b;background:#f4f6f9}
#app{display:flex;flex-direction:column;height:100vh}
#bar{display:flex;gap:6px;align-items:center;flex-wrap:wrap;padding:7px 10px;background:#fff;border-bottom:1px solid #e2e8f0}
#bar .sep{width:1px;height:20px;background:#e2e8f0;margin:0 4px}
#counts{margin-left:auto;color:#64748b;font-size:12px}
button,select,input{font:inherit;padding:4px 9px;border:1px solid #cbd5e1;border-radius:4px;background:#fff;color:#1e293b}
button{cursor:pointer}button:hover{background:#f1f5f9}
button.on{background:#0f1b2d;color:#fff;border-color:#0f1b2d}
#main{flex:1;display:grid;grid-template-columns:268px minmax(0,1fr) 340px;min-height:0}
aside{background:#fff;overflow:auto;padding:10px 12px}
#filters{border-right:1px solid #e2e8f0}#detail{border-left:1px solid #e2e8f0}
details{border-bottom:1px solid #eef2f6;padding:6px 0}
summary{cursor:pointer;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#475569}
.opt{display:flex;align-items:center;gap:7px;padding:2px 0}
.sw{width:10px;height:10px;border-radius:2px;flex:none}
.scroll{max-height:150px;overflow:auto}
input[type=text],input[type=datetime-local]{width:100%}
input[type=range]{width:100%;padding:0}
#stage{position:relative;min-width:0}#net{position:absolute;inset:0;background:#f8fafc}
#empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:#64748b;text-align:center;pointer-events:none}
#legend{position:absolute;left:10px;bottom:10px;background:rgba(255,255,255,.95);border:1px solid #e2e8f0;border-radius:6px;padding:6px 10px;max-width:310px;max-height:60%;overflow:auto;font-size:12px}
#legend h6{margin:8px 0 3px;font-size:11px;text-transform:uppercase;color:#64748b}
.lg{display:flex;align-items:center;gap:6px;padding:1px 0}
.badge{color:#fff;border-radius:3px;padding:1px 7px;font-size:11.5px}
.dh{margin-bottom:6px}
h5{margin:12px 0 4px;font-size:11px;text-transform:uppercase;color:#64748b}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:3px 6px 3px 0;vertical-align:top;border-bottom:1px solid #f1f5f9}
th{color:#64748b;font-weight:500;width:86px}
pre{background:#0f1b2d;color:#e2e8f0;padding:8px;border-radius:4px;white-space:pre-wrap;word-break:break-all;font-size:11.5px;max-height:150px;overflow:auto}
ul{list-style:none;margin:0;padding:0}li.clk{padding:4px 6px;border-radius:4px;cursor:pointer;border-bottom:1px solid #f1f5f9}li.clk:hover{background:#eff6ff}
.note{background:#fff7e0;border:1px solid #f0d58a;padding:6px 8px;border-radius:4px;margin:8px 0;font-size:12px}
.muted{color:#64748b}a{color:#2563eb}
.act{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}
@media(max-width:1100px){body{overflow:auto}#app{height:auto}#main{grid-template-columns:1fr}#stage{height:70vh}aside{max-height:none;border:0}}
</style></head><body>
<div id="app">
<div id="bar">
 <button id="fit" title="Fit visible nodes to the view">Fit</button>
 <button id="zin" title="Zoom in">+</button><button id="zout" title="Zoom out">&minus;</button>
 <span class="sep"></span>
 <label>Layout <select id="layout"><option value="force">Force (clusters)</option><option value="lanes">Lanes by source</option></select></label>
 <button id="relayout" title="Re-run the layout">Re-run layout</button>
 <span class="sep"></span>
 <button id="focus" title="Hide everything except the selected node and its neighbours">Hide unrelated</button>
 <button id="png" title="Save the current view as an image">Save PNG</button>
 <span id="counts"></span>
</div>
<div id="main">
 <aside id="filters">
  <details open><summary>Search</summary><input type="text" id="q" placeholder="IP, account, text, then Enter"></details>
  <details open><summary>Log sources</summary><div id="sources"></div></details>
  <details open><summary>Relationship types</summary><div id="cats"></div></details>
  <details open><summary>Score and size</summary>
   <div>Minimum score: <b id="msv">0</b></div><input type="range" id="minscore" min="0" value="0">
   <div style="margin-top:6px">Show strongest <b id="mrv"></b> relationships</div><input type="range" id="maxrel" min="1" value="1">
  </details>
  <details><summary>Time range (UTC)</summary>
   <div class="muted">From</div><input type="datetime-local" id="tfrom" step="1">
   <div class="muted" style="margin-top:4px">To</div><input type="datetime-local" id="tto" step="1">
   <div class="act"><button id="treset">Reset time range</button></div>
  </details>
  <details><summary>Event types</summary><div class="scroll" id="etypes"></div></details>
  <details open><summary>Display</summary>
   <label class="opt"><input type="checkbox" id="ent" checked> Show IP and account nodes</label>
   <label class="opt"><input type="checkbox" id="lbl" checked> Show event labels</label>
   <label class="opt"><input type="checkbox" id="live"> Live physics (nodes push each other)</label>
  </details>
 </aside>
 <div id="stage"><div id="net"></div><div id="empty"><div><b>No relationships match the current filters.</b><br>Lower the minimum score or re-enable a source or type.</div></div>
  <details id="legend" open><summary>Legend</summary><div id="legbody"></div></details></div>
 <aside id="detail"><div id="dbody"><p class="muted">Click a node or a link to see its details and open the original evidence.</p></div></aside>
</div></div>
<script>
const G = __DATA__, META = __META__;
const SRC = {apache:'#2563eb', auth:'#059669', dns:'#d97706', vpn:'#7c3aed', suricata:'#475569', firewall:'#0891b2'};
const CAT = {
 direct_identifier:{label:'Direct identifier match', color:'#b91c1c', note:'A shared identifier, such as a VPN tunnel address, links the records. Strongest category here, but still a correlation.'},
 multi_field:{label:'Multi-field correlation', color:'#c2410c', note:'More than one attribute matches, for example IP and account.'},
 single_field:{label:'Single-field correlation', color:'#64748b', note:'Only one attribute matches, usually an IP address. Common between unrelated activity.'},
 temporal_association:{label:'Temporal association', color:'#2563eb', note:'Timing only. No shared identifier connects the events, so they may be unrelated.'}
};
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const isEvent = n => n.kind === 'event';
const byId = {}; G.nodes.forEach(n => byId[n.id] = n);
const edgeById = {}; G.edges.forEach(e => edgeById[e.id] = e);
const evNodes = G.nodes.filter(isEvent);
const sources = [...new Set(evNodes.map(n => n.group))].sort();
const etypes = [...new Set(evNodes.map(n => n.details.event_type))].sort();
const corr = G.edges.filter(e => e.kind === 'correlation').sort((a, b) => b.details.score - a.details.score);
const involves = G.edges.filter(e => e.kind === 'involves');
const adj = {}; G.edges.forEach(e => { (adj[e.from] = adj[e.from] || new Set()).add(e.to); (adj[e.to] = adj[e.to] || new Set()).add(e.from); });
const LEVEL = {}; sources.forEach((s, i) => LEVEL[s] = i + 1);
const FONT = {size:11, color:'#1e293b', face:'Segoe UI, system-ui, sans-serif', strokeWidth:3, strokeColor:'#fff'};

function styleNode(n) {
  if (isEvent(n)) { const c = SRC[n.group] || '#64748b';
    return {id:n.id, label:n.label, title:n.details.description, shape:'dot', size:9, borderWidth:1.5, level:LEVEL[n.group], font:FONT,
      color:{background:c, border:'#fff', highlight:{background:c, border:'#0f172a'}, hover:{background:c, border:'#0f172a'}}}; }
  const ip = n.kind === 'ip', c = ip ? '#0f1b2d' : '#0d9488';
  return {id:n.id, label:n.label, title:n.details.type + ': ' + n.details.value, shape:ip ? 'diamond' : 'triangle', size:15, level:0, font:Object.assign({}, FONT, {size:12, bold:true}),
    color:{background:c, border:'#fff', highlight:{background:c, border:'#0f172a'}, hover:{background:c, border:'#0f172a'}}};
}
function styleEdge(e) {
  if (e.kind === 'correlation') { const c = (CAT[e.category] || CAT.single_field).color;
    return {id:e.id, from:e.from, to:e.to, width:1 + Math.min(e.details.score, 100) / 40, dashes:e.category === 'temporal_association' ? [6, 4] : false,
      arrows:{to:{enabled:true, scaleFactor:.5}}, smooth:{enabled:true, type:'continuous'}, color:{color:c, highlight:c, hover:c, opacity:.75}}; }
  return {id:e.id, from:e.from, to:e.to, width:1, dashes:[2, 4], arrows:{to:{enabled:false}}, color:{color:'#cbd5e1', highlight:'#94a3b8', hover:'#94a3b8'}, selectionWidth:0};
}
const nodes = new vis.DataSet(G.nodes.map(styleNode));
const edges = new vis.DataSet(G.edges.map(styleEdge));
const PHYS = {enabled:true, solver:'forceAtlas2Based', forceAtlas2Based:{gravitationalConstant:-70, centralGravity:.01, springLength:120, springConstant:.05, damping:.5, avoidOverlap:.8},
  stabilization:{iterations:250, updateInterval:50}, maxVelocity:40, minVelocity:.6};
const net = new vis.Network(document.getElementById('net'), {nodes, edges}, {physics:PHYS,
  interaction:{hover:true, hideEdgesOnDrag:true, tooltipDelay:250}, edges:{hoverWidth:1.5}, layout:{improvedLayout:G.nodes.length < 300}});

const S = {src:{}, cat:{}, et:{}, minScore:0, maxRel:corr.length, ent:true, labels:true, live:false, from:'', to:'', focus:null, cur:null, autoHide:false};
sources.forEach(s => S.src[s] = true); etypes.forEach(t => S.et[t] = true); Object.keys(CAT).forEach(k => S.cat[k] = true);
const $ = id => document.getElementById(id);

function timeOk(n) { const t = (n.details.timestamp_utc || '').slice(0, 19); return (!S.from || t >= S.from) && (!S.to || t <= S.to); }
function evOk(n) { return S.src[n.group] && S.et[n.details.event_type] && timeOk(n); }
function fitVisible() { const ids = nodes.getIds({filter:n => !n.hidden}); net.fit(ids.length ? {nodes:ids, animation:{duration:300}} : {animation:{duration:300}}); }

function apply() {
  const sel = corr.filter(e => S.cat[e.category] && e.details.score >= S.minScore && evOk(byId[e.from]) && evOk(byId[e.to])).slice(0, S.maxRel);
  const relSet = new Set(sel.map(e => e.id)), evSet = new Set();
  sel.forEach(e => { evSet.add(e.from); evSet.add(e.to); });
  const entVis = new Set(); if (S.ent) involves.forEach(e => { if (evSet.has(e.from)) entVis.add(e.to); });
  let fs = null; if (S.focus) { fs = new Set([S.focus]); (adj[S.focus] || []).forEach(x => fs.add(x)); }
  const nodeVis = n => (isEvent(n) ? evSet.has(n.id) : entVis.has(n.id)) && (!fs || fs.has(n.id));
  nodes.update(G.nodes.map(n => ({id:n.id, hidden:!nodeVis(n)})));
  edges.update(G.edges.map(e => { let v = e.kind === 'correlation' ? relSet.has(e.id) : (S.ent && evSet.has(e.from) && entVis.has(e.to));
    if (fs) v = v && fs.has(e.from) && fs.has(e.to); return {id:e.id, hidden:!v}; }));
  $('counts').textContent = sel.length + ' of ' + corr.length + ' relationships \u00b7 ' + evSet.size + ' events';
  $('empty').style.display = sel.length ? 'none' : 'flex';
  $('focus').classList.toggle('on', !!S.focus); $('focus').textContent = S.focus ? 'Show all' : 'Hide unrelated';
}
function setLabels() { const on = S.labels && !S.autoHide; nodes.update(evNodes.map(n => ({id:n.id, label:on ? n.label : ''}))); }
net.on('zoom', () => { const low = net.getScale() < 0.5; if (low !== S.autoHide) { S.autoHide = low; setLabels(); } });
net.on('stabilizationIterationsDone', () => { if (!S.live) net.setOptions({physics:{enabled:false}}); fitVisible(); });

function setLayout() {
  if ($('layout').value === 'lanes') {
    net.setOptions({physics:{enabled:false}, layout:{hierarchical:{enabled:true, direction:'LR', levelSeparation:240, nodeSpacing:30, treeSpacing:50, blockShifting:false, edgeMinimization:false, parentCentralization:false}}});
    setTimeout(fitVisible, 50);
  } else { net.setOptions({layout:{hierarchical:false}, physics:PHYS}); net.stabilize(250); }
}

/* detail panel */
const kv = (k, v) => (v == null || v === '') ? '' : '<tr><th>' + esc(k) + '</th><td>' + esc(v) + '</td></tr>';
const srcBadge = s => '<span class="badge" style="background:' + (SRC[s] || '#64748b') + '">' + esc(s) + '</span>';
const catBadge = c => '<span class="badge" style="background:' + (CAT[c] || CAT.single_field).color + '">' + esc((CAT[c] || {label:c}).label) + '</span>';
const evUrl = id => '/event/' + id + '?inv=' + encodeURIComponent(META.inv) + (META.run ? '&run=' + META.run : '');
const evLink = id => META.inv ? '<a href="' + evUrl(id) + '" target="_top">Open original evidence</a>' : '';
const ipUrl = ip => '/graph?inv=' + encodeURIComponent(META.inv) + '&run=' + META.run + '&ip=' + encodeURIComponent(ip) + '&min_score=0&max=400';
const evRow = id => { const n = byId[id]; return '<li class="clk" data-node="' + esc(id) + '">' + srcBadge(n.group) + ' ' + esc(n.label) + '<div class="muted">' + esc((n.details.description || '').slice(0, 80)) + '</div></li>'; };
const D = h => { $('dbody').innerHTML = h; };

function showNode(id) {
  const n = byId[id]; if (!n) return; S.cur = id; let h = '';
  if (isEvent(n)) { const d = n.details;
    h += '<div class="dh">' + srcBadge(n.group) + ' <b>' + esc(d.event_type) + '</b></div><div>' + esc(d.description) + '</div>';
    h += '<table>' + kv('Time (UTC)', d.timestamp_utc) + kv('Source IP', d.source_ip) + kv('Account', d.username) + kv('Host', d.host) + kv('Event ID', d.event_id) + kv('Evidence', d.evidence) + '</table>';
    if (d.timezone_assumed) h += '<div class="note">The source log has no timezone. UTC was assumed, so ordering against other sources is uncertain.</div>';
    h += '<h5>Original record</h5><pre>' + esc(d.raw_evidence) + '</pre><div class="act">' + evLink(d.event_id);
    if (META.inv && d.source_ip) h += '<a href="' + ipUrl(d.source_ip) + '" target="_top">Load all relationships for ' + esc(d.source_ip) + '</a>';
    h += '</div>';
    if (META.inv) h += '<a target="_top" href="/reconstruct?inv=' + encodeURIComponent(META.inv)
      + '&seed=' + encodeURIComponent(d.event_id) + (META.run ? '&run=' + encodeURIComponent(META.run) : '') + '">Trace activity</a>';
    const rel = corr.filter(e => e.from === id || e.to === id).slice(0, 25);
    h += '<h5>Related events (' + rel.length + ')</h5><ul>' + (rel.map(e => { const o = e.from === id ? e.to : e.from;
      return '<li class="clk" data-node="' + esc(o) + '">' + catBadge(e.category) + ' <small>score ' + e.details.score + '</small>' + evRow(o).replace('<li class="clk" data-node="' + esc(o) + '">', '<div>').replace('</li>', '</div>') + '</li>'; }).join('') || '<li class="muted">No relationships</li>') + '</ul>';
  } else {
    const evs = [...(adj[id] || [])].map(x => byId[x]).filter(x => x && isEvent(x)).sort((a, b) => a.details.timestamp_utc < b.details.timestamp_utc ? -1 : 1);
    const per = {}; evs.forEach(e => per[e.group] = (per[e.group] || 0) + 1);
    h += '<div class="dh"><b>' + esc(n.details.type) + '</b></div><div class="mono">' + esc(n.details.value) + '</div><table>' + kv('Events in this graph', evs.length)
      + kv('First seen (UTC)', evs.length ? evs[0].details.timestamp_utc : '') + kv('Last seen (UTC)', evs.length ? evs[evs.length - 1].details.timestamp_utc : '') + '</table>';
    h += '<h5>Sources</h5>' + Object.entries(per).map(([s, c]) => srcBadge(s) + ' ' + c).join(' &nbsp; ');
    if (META.inv && n.kind === 'ip') h += '<div class="act"><a href="' + ipUrl(n.details.value) + '" target="_top">Load all relationships for this IP</a></div>';
    h += '<h5>Events (first 15)</h5><ul>' + evs.slice(0, 15).map(e => evRow(e.id)).join('') + '</ul>';
  }
  D(h);
}
function showEdge(id) {
  const e = edgeById[id]; if (!e || e.kind !== 'correlation') { D('<p class="muted">Dotted lines only show which IP or account an event involves.</p>'); return; }
  const a = byId[e.from], b = byId[e.to], d = e.details, c = CAT[e.category] || CAT.single_field;
  let h = '<div class="dh">' + catBadge(e.category) + '</div><div>' + esc(c.note) + '</div>';
  h += '<table>' + kv('Score', d.score) + kv('Time gap', d.time_difference_seconds + ' seconds') + kv('Sources', a.group + ' \u2192 ' + b.group)
    + kv('Matched', Object.keys(d.matched_fields).length ? Object.entries(d.matched_fields).map(([k, v]) => k + ' = ' + v).join('; ') : 'nothing (timing only)') + '</table>';
  h += '<h5>Reason</h5><div>' + esc(d.reason) + '</div><div class="note">' + esc(d.note) + ' A relationship is an association, not proof that one event caused the other.</div>';
  h += '<h5>Events</h5><ul>' + evRow(e.from) + evRow(e.to) + '</ul><div class="act">' + evLink(a.details.event_id) + (META.inv ? evLink(b.details.event_id) : '') + '</div>';
  D(h);
}
let hl = [], selE = null;
function highlight(ids) { hl.forEach(i => nodes.update({id:i, borderWidth:1.5})); hl = ids; ids.forEach(i => nodes.update({id:i, borderWidth:4})); }
function clearEdge() { if (selE) { edges.update({id:selE.id, width:selE.width, label:undefined}); selE = null; } }
function pick(id) {
  if (!nodes.get(id) || nodes.get(id).hidden) { D('<div class="note">That node is hidden by the current filters.</div>'); return; }
  clearEdge(); net.selectNodes([id]); highlight([...(adj[id] || [])]); showNode(id);
  net.focus(id, {scale:Math.max(net.getScale(), .9), animation:{duration:350}});
}
net.on('click', p => {
  clearEdge();
  if (p.nodes.length) { highlight([...(adj[p.nodes[0]] || [])]); showNode(p.nodes[0]); }
  else if (p.edges.length) { const e = edgeById[p.edges[0]]; highlight([]); S.cur = null;
    if (e && e.kind === 'correlation') { selE = {id:e.id, width:edges.get(e.id).width}; edges.update({id:e.id, width:selE.width + 2, label:(CAT[e.category] || {}).label + ' \u00b7 ' + e.details.score, font:{size:11, strokeWidth:3, strokeColor:'#fff'}}); }
    showEdge(p.edges[0]); }
  else { highlight([]); S.cur = null; D('<p class="muted">Click a node or a link to see its details and open the original evidence.</p>'); }
});
$('dbody').addEventListener('click', ev => { const t = ev.target.closest('[data-node]'); if (t) pick(t.dataset.node); });

/* filters */
function opt(box, label, key, state, color, count) {
  const l = document.createElement('label'); l.className = 'opt';
  const c = document.createElement('input'); c.type = 'checkbox'; c.checked = true; c.onchange = () => { state[key] = c.checked; apply(); };
  const sw = document.createElement('span'); sw.className = 'sw'; sw.style.background = color || '#94a3b8';
  l.append(c, sw, ' ' + label + (count != null ? ' (' + count + ')' : '')); box.append(l);
}
sources.forEach(s => opt($('sources'), s, s, S.src, SRC[s], evNodes.filter(n => n.group === s).length));
Object.entries(CAT).forEach(([k, v]) => opt($('cats'), v.label, k, S.cat, v.color, corr.filter(e => e.category === k).length));
etypes.forEach(t => opt($('etypes'), t, t, S.et, null, evNodes.filter(n => n.details.event_type === t).length));
const maxScore = Math.max(10, ...corr.map(e => e.details.score));
$('minscore').max = maxScore; $('minscore').oninput = ev => { S.minScore = +ev.target.value; $('msv').textContent = S.minScore; apply(); };
$('maxrel').min = corr.length > 1 ? 1 : 0; $('maxrel').max = corr.length; $('maxrel').value = corr.length; $('mrv').textContent = corr.length;
$('maxrel').oninput = ev => { S.maxRel = +ev.target.value; $('mrv').textContent = S.maxRel; apply(); };
const stamps = evNodes.map(n => n.details.timestamp_utc.slice(0, 19)).sort();
const tmin = stamps[0] || '', tmax = stamps[stamps.length - 1] || '';
function tIn(v) { return v ? (v.length === 16 ? v + ':00' : v) : ''; }
$('tfrom').value = tmin; $('tto').value = tmax;
$('tfrom').onchange = ev => { S.from = tIn(ev.target.value) === tmin ? '' : tIn(ev.target.value); apply(); };
$('tto').onchange = ev => { S.to = tIn(ev.target.value) === tmax ? '' : tIn(ev.target.value); apply(); };
$('treset').onclick = () => { $('tfrom').value = tmin; $('tto').value = tmax; S.from = S.to = ''; apply(); };
$('ent').onchange = ev => { S.ent = ev.target.checked; apply(); };
$('lbl').onchange = ev => { S.labels = ev.target.checked; setLabels(); };
$('live').onchange = ev => { S.live = ev.target.checked; net.setOptions({physics:{enabled:S.live}}); };
$('q').addEventListener('keydown', ev => {
  if (ev.key !== 'Enter') return; const q = ev.target.value.trim().toLowerCase();
  if (!q) { net.unselectAll(); highlight([]); return; }
  const hits = G.nodes.filter(n => !nodes.get(n.id).hidden && (n.label.toLowerCase().includes(q) || JSON.stringify(n.details || {}).toLowerCase().includes(q)));
  net.selectNodes(hits.map(n => n.id));
  D('<div class="dh"><b>' + hits.length + ' match' + (hits.length === 1 ? '' : 'es') + '</b> for \u201c' + esc(q) + '\u201d (visible nodes only)</div><ul>' + hits.slice(0, 40).map(n => isEvent(n) ? evRow(n.id) : '<li class="clk" data-node="' + esc(n.id) + '">' + esc(n.details.type) + ': ' + esc(n.label) + '</li>').join('') + '</ul>');
  if (hits.length) net.focus(hits[0].id, {scale:1, animation:{duration:300}});
});

// Highlight a directed path between two visible event nodes in the displayed graph.
let originNode = null;
const pathButton = document.createElement('button');
pathButton.textContent = 'Start path';
$('fit').after(pathButton);
pathButton.onclick = () => {
  if (!S.cur || !isEvent(byId[S.cur])) { D('<p>Select an event first.</p>'); return; }
  if (!originNode) { originNode = S.cur; pathButton.textContent = 'Finish path'; return; }
  const parent = new Map([[originNode, null]]), queue = [originNode], outgoing = new Map();
  for (const edge of corr) {
    if (edges.get(edge.id).hidden || nodes.get(edge.from).hidden || nodes.get(edge.to).hidden) continue;
    if (!outgoing.has(edge.from)) outgoing.set(edge.from, []);
    outgoing.get(edge.from).push(edge);
  }
  for (const id of queue) {
    for (const edge of outgoing.get(id) || []) {
      if (!parent.has(edge.to)) { parent.set(edge.to, edge); queue.push(edge.to); }
    }
  }
  if (parent.has(S.cur)) {
    const path = [S.cur], selected = [];
    while (parent.get(path[0])) {
      const edge = parent.get(path[0]);
      selected.push(edge.id); path.unshift(edge.from);
    }
    net.setSelection({nodes:path,edges:selected},{highlightEdges:false});
    highlight(path);
    D('<h5>Shortest visible directed path</h5><ul>' + path.map(evRow).join('') + '</ul>');
  } else D('<p>No directed path in the visible links.</p>');
  originNode = null; pathButton.textContent = 'Start path';
};
/* toolbar */
$('fit').onclick = fitVisible;
$('zin').onclick = () => net.moveTo({scale:net.getScale() * 1.25, animation:{duration:200}});
$('zout').onclick = () => net.moveTo({scale:net.getScale() / 1.25, animation:{duration:200}});
$('layout').onchange = setLayout; $('relayout').onclick = setLayout;
$('focus').onclick = () => { if (S.focus) S.focus = null; else if (S.cur) S.focus = S.cur; else { D('<div class="note">Select a node first, then choose Hide unrelated.</div>'); return; } apply(); fitVisible(); };
$('png').onclick = () => { const src = net.canvas.frame.canvas, c = document.createElement('canvas'); c.width = src.width; c.height = src.height;
  const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height); x.drawImage(src, 0, 0);
  const a = document.createElement('a'); a.href = c.toDataURL('image/png'); a.download = 'netcause_graph.png'; a.click(); };

/* legend */
$('legbody').innerHTML = '<h6>Nodes</h6>'
 + '<div class="lg"><span class="sw" style="border-radius:50%;background:#64748b"></span>Event (colour = log source)</div>'
 + '<div class="lg"><span class="sw" style="background:#0f1b2d;transform:rotate(45deg)"></span>IP address</div>'
 + '<div class="lg"><span class="sw" style="background:#0d9488;clip-path:polygon(50% 0,0 100%,100% 100%)"></span>Account</div>'
 + '<h6>Log sources</h6>' + sources.map(s => '<div class="lg"><span class="sw" style="background:' + (SRC[s] || '#64748b') + '"></span>' + esc(s) + '</div>').join('')
 + '<h6>Relationships, strongest first</h6>' + Object.entries(CAT).map(([k, v]) => '<div class="lg"><span class="sw" style="background:' + v.color + '"></span><span><b>' + esc(v.label) + '</b>' + (k === 'temporal_association' ? ' (dashed)' : '') + '</span></div>').join('')
 + '<div class="muted" style="margin-top:4px">Line thickness follows score. Scores rank links and are not probabilities. Dotted grey lines link an event to its IP or account.</div>';

apply(); setLabels();
</script></body></html>"""


def render_graph_html(graph, title="NetCause relationship graph", meta=None):
    data = json.dumps(graph).replace("</", "<\\/")
    meta_json = json.dumps(meta or {}).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", title).replace("__META__", meta_json).replace("__DATA__", data)
