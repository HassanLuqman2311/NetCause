(function () {
  var panel = document.getElementById('panel');
  if (!panel) return;
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c];
    });
  }
  function row(k, v) { return (v === null || v === undefined || v === '') ? '' : '<tr><th>' + esc(k) + '</th><td>' + esc(v) + '</td></tr>'; }
  function badge(s) { return '<span class="badge b-' + esc(s) + '">' + esc(s) + '</span>'; }
  var CHECK = {match: 'matches a fresh parse of the raw text', mismatch: 'DIFFERS from a fresh parse of the raw text', unparsed: 'could not be re-parsed from the raw record'};

  function render(d) {
    var e = d.event, t = d.temporal, h = '', inv = encodeURIComponent(panel.dataset.inv);
    h += '<div class="ph">' + badge(e.source_type) + ' <b>' + esc(e.event_type) + '</b> <span class="muted">#' + e.id + '</span></div><p>' + esc(e.description) + '</p>';
    h += '<details open><summary>Timestamps</summary><table>'
      + row('Original text', t.original_text ? t.original_text + ' (' + t.format + ')' : 'not found in the raw record')
      + row('Normalized (UTC)', t.normalized_utc)
      + row('Timezone', t.tz_assumed ? 'not in the log, UTC assumed (absolute time uncertain)' : 'stated in the log')
      + row('Raw-record check', CHECK[t.check] || t.check)
      + (t.estimated ? row('Estimated', t.estimated.utc + ' on the clock of ' + t.estimated.reference_host + ' (offset ' + t.estimated.offset_seconds + ' s from ' + t.estimated.pairs + ' matched pairs)') : '')
      + (t.ordering_only ? row('Ordering', 'analysed as ordering-only in this run') : '') + '</table>';
    if (t.estimated) h += '<p class="muted">The estimate is shown beside the original, which is unchanged. It is relative to another host and includes unknown forwarding delay.</p>';
    h += '</details>';
    h += '<details open><summary>Anomalies (' + t.anomalies.length + ')</summary>';
    if (!t.anomalies.length) h += '<p class="muted">None recorded for this event in the selected integrity run.</p>';
    t.anomalies.forEach(function (a) {
      var other = a.event_id === e.id ? a.event2_id : a.event_id;
      h += '<div class="note"><b>' + esc(a.label) + '</b> (' + esc(a.severity) + ')<br>' + esc(a.explanation)
        + (other ? '<br><a href="#" data-open="' + other + '">Open related event #' + other + '</a>' : '') + '</div>';
    });
    h += '</details>';
    if (d.temporal.order_gap !== null && d.temporal.order_gap < 0) h += '<p class="muted">Earlier than the previous parsed record in its file by ' + Math.abs(d.temporal.order_gap).toFixed(1) + ' s.</p>';
    h += '<details><summary>Normalized fields</summary><table>' + row('Source IP', e.source_ip) + row('Destination IP', e.destination_ip)
      + row('Username', e.username) + row('Host', e.host) + '</table></details>';
    h += '<details open><summary>Original record</summary><pre>' + esc(e.raw_evidence) + '</pre></details>';
    h += '<details><summary>Provenance</summary><table>' + row('Event ID', e.id) + row('File', e.filename) + row('Path', e.source_file)
      + row('Line', e.source_line) + row('File SHA-256', e.file_sha256) + '</table></details>';
    h += '<details><summary>Relationships (' + d.links.length + ')</summary>';
    if (!d.links.length) h += '<p class="muted">None in the selected correlation run.</p>';
    else {
      h += '<ul>';
      d.links.forEach(function (l) {
        h += '<li data-open="' + l.other_id + '"><b>' + esc(l.category) + '</b> <small>score ' + l.score + ', gap ' + Math.round(l.time_diff_seconds) + ' s</small><div>'
          + badge(l.source_type) + ' ' + esc((l.description || '').slice(0, 80)) + '</div></li>';
      });
      h += '</ul>';
    }
    h += '</details><p><a href="/event/' + e.id + '?inv=' + inv + '">Open full event page</a></p>';
    panel.innerHTML = h;
  }
  function open(id) {
    panel.innerHTML = '<p class="muted">Loading event ' + id + '...</p>';
    var q = '?inv=' + encodeURIComponent(panel.dataset.inv) + (panel.dataset.run ? '&run=' + panel.dataset.run : '') + (panel.dataset.irun ? '&irun=' + panel.dataset.irun : '');
    fetch('/api/time/event/' + id + q).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(render).catch(function (err) { panel.innerHTML = '<div class="note">Could not load event ' + id + ': ' + esc(err.message) + '</div>'; });
  }
  function select(tr) {
    document.querySelectorAll('tr[data-id].sel').forEach(function (x) { x.classList.remove('sel'); });
    tr.classList.add('sel');
    open(tr.dataset.id);
  }
  document.addEventListener('click', function (ev) {
    var o = ev.target.closest('[data-open]');
    if (o) { ev.preventDefault(); open(o.dataset.open); return; }
    var tr = ev.target.closest('tr[data-id]');
    if (tr && !ev.target.closest('a')) select(tr);
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key !== 'Enter') return;
    var tr = ev.target.closest && ev.target.closest('tr[data-id]');
    if (tr) select(tr);
  });
})();


// Keep click-to-zoom and keyboard navigation. Dragging joins adjacent time buckets.
(() => {
  const bars = Array.from(document.querySelectorAll('.tl-chart .tl-col'));
  let start = -1, end = -1;
  function paint() {
    bars.forEach((b,i) => b.style.outline = start >= 0 && i >= Math.min(start,end) &&
      i <= Math.max(start,end) ? '2px solid #0d9488' : '');
  }
  bars.forEach((bar, i) => {
    bar.draggable = false;
    bar.addEventListener('pointerdown', e => {
      if (e.button === 0 && e.pointerType === 'mouse') start = end = i;
    });
    bar.addEventListener('pointerenter', () => {
      if (start >= 0) { end = i; paint(); }
    });
  });
  window.addEventListener('pointerup', e => {
    if (start >= 0 && start !== end && e.target.closest?.('.tl-chart')) {
      const url = new URL(bars[Math.min(start,end)].href);
      url.searchParams.set('end',new URL(bars[Math.max(start,end)].href).searchParams.get('end'));
      location.assign(url);
    }
    start = end = -1;
    paint();
  });
  window.addEventListener('blur', () => { start = end = -1; paint(); });
})();
