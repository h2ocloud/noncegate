'use strict';
/*
 * NonceGate read-only report. Vanilla JS, no framework, no network access except same-origin GET requests
 * to the existing read-only ledger/approvals endpoints.
 *
 * Safety rules this file keeps (tests/test_web_ui.py checks them):
 *   - Every request is a GET. There is no code path that changes server state.
 *   - Ledger text was written by whoever talked to the model, so it is untrusted. Nothing is ever
 *     parsed as markup: output is built with the DOM API and textContent only.
 *   - The API token lives in this tab's memory, or in sessionStorage if the user asks. It is never
 *     written into a URL, a cookie, or any file.
 */
(() => {
  const TOKEN_KEY = 'noncegate.ui.token';
  const PAGE = 200;
  const REFRESH_MS = 30000;
  const MAX_TEXT = 20000;

  const state = { token: '', events: [], nextBefore: null, selected: null, timer: null, busy: false, loaded: false, approvalsLoaded: false };
  const $ = (id) => document.getElementById(id);

  // ---------------------------------------------------------------- safe text and DOM helpers

  // Controls, zero-width and bidi-override characters can hide or reorder text. Show them as a middle dot.
  const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;
  const LINE_BREAKS = /[\t\n\r\u2028\u2029]/g;
  const safe = (value, keepLines) => {
    let s = value === null || value === undefined ? '' : String(value);
    s = s.replace(HIDDEN, '\u00b7');
    return keepLines ? s : s.replace(LINE_BREAKS, ' ');
  };
  const clip = (s, n) => (s.length > n ? s.slice(0, n - 1) + '\u2026' : s);
  const pretty = (value) => {
    let text;
    try { text = JSON.stringify(value, null, 2); } catch (e) { text = String(value); }
    return clip(safe(text === undefined ? 'null' : text, true), MAX_TEXT);
  };
  const fmtTime = (ts) => (typeof ts === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/.test(ts) ? ts.slice(0, 19).replace('T', ' ') : safe(ts));

  // Element builder. Text always goes in as a text node; attribute names come only from this file.
  const ATTRS = new Set(['class', 'title', 'type', 'role', 'scope', 'colspan', 'aria-label', 'aria-live']);
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'text') el.textContent = String(value);
      else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
      else if (ATTRS.has(key)) el.setAttribute(key, String(value));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const badge = (text, tone) => h('span', { class: 'badge' + (tone ? ' ' + tone : ''), text: safe(text) });

  // ---------------------------------------------------------------- API (GET only)

  class ApiError extends Error {
    constructor(status, message, code) { super(message); this.status = status; this.code = code || ''; }
  }

  async function api(path, params) {
    const url = new URL(path, window.location.origin);
    for (const [key, value] of Object.entries(params || {})) {
      if (value !== '' && value !== null && value !== undefined) url.searchParams.set(key, String(value));
    }
    let res;
    try {
      res = await fetch(url, {
        method: 'GET',
        headers: { Accept: 'application/json', Authorization: 'Bearer ' + state.token },
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      });
    } catch (e) {
      throw new ApiError(0, 'cannot reach the server', 'network');
    }
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (!res.ok) {
      const err = body && body.error ? body.error : {};
      throw new ApiError(res.status, err.message || res.statusText || 'request failed', err.code);
    }
    return body;
  }

  function explain(e) {
    if (e instanceof ApiError) {
      if (e.status === 401) return 'Token missing or rejected (401). Enter the value of GUARDRAIL_API_TOKEN and press Load.';
      if (e.status === 503 && e.code === 'auth_not_configured') return 'The server has no usable API token configured (503), so it refuses every API request.';
      return 'Request failed (' + (e.status || 'network') + '): ' + e.message;
    }
    return 'Unexpected error: ' + (e && e.message ? e.message : String(e));
  }

  function banner(message, info) {
    const el = $('banner');
    el.textContent = message;
    el.className = 'banner' + (info ? ' info' : '');
    el.hidden = false;
  }
  const clearBanner = () => { $('banner').hidden = true; };

  // ---------------------------------------------------------------- classification

  // The same four alert classes the optional Telegram watcher uses.
  function alertTags(ev) {
    const tags = [];
    if (ev.verdict === 'blocked') tags.push('blocked');
    if (ev.verdict === 'tool_blocked') tags.push('tool_blocked');
    const tools = Array.isArray(ev.tool_decisions) ? ev.tool_decisions : [];
    if (tools.some((t) => t && t.decision === 'approval_required')) tags.push('approval_required');
    const kinds = Array.isArray(ev.hit_kinds) ? ev.hit_kinds : [];
    if (kinds.some((k) => typeof k === 'string' && k.startsWith('redact:'))) tags.push('secret_redacted');
    return tags;
  }
  const verdictTone = (v) => (v === 'allowed' ? 'green' : v === 'blocked' || v === 'tool_blocked' || v === 'rejected' ? 'red' : '');

  // ---------------------------------------------------------------- rendering

  function setTile(id, text, tone) {
    const el = $(id);
    el.textContent = text;
    el.className = 'v' + (tone ? ' ' + tone : '');
  }

  function renderTiles() {
    setTile('t-events', String(state.events.length));
    const alerts = state.events.filter((ev) => alertTags(ev).length > 0).length;
    setTile('t-alerts', String(alerts), alerts ? 'bad' : '');
  }

  function renderEvents() {
    const body = $('events').tBodies[0];
    body.replaceChildren();
    const rows = $('f-alerts').checked ? state.events.filter((ev) => alertTags(ev).length > 0) : state.events;
    for (const ev of rows) {
      const kinds = Array.isArray(ev.hit_kinds) ? ev.hit_kinds : [];
      const model = safe(ev.model);
      body.append(h('tr', { class: ev.id === state.selected ? 'sel' : '' },
        h('td', { class: 'num', text: ev.id }),
        h('td', { class: 'nowrap', text: fmtTime(ev.ts), title: safe(ev.ts) }),
        h('td', { text: safe(ev.kind) }),
        h('td', { class: 'wrap', text: clip(model, 48) || '\u2013', title: model }),
        h('td', {}, badge(ev.verdict, verdictTone(ev.verdict))),
        h('td', {}, alertTags(ev).map((t) => badge(t, 'red'))),
        h('td', { class: 'wrap', text: clip(kinds.map((k) => safe(k)).join(', '), 140) }),
        h('td', { class: 'num', text: ev.latency_ms === null || ev.latency_ms === undefined ? '\u2013' : ev.latency_ms }),
        h('td', {}, h('button', { type: 'button', class: 'row', text: 'Replay', 'aria-label': 'Replay event ' + ev.id, onclick: () => openReplay(ev.id) })),
      ));
    }
    $('events-empty').hidden = !state.loaded || rows.length > 0;
    $('older').hidden = state.nextBefore === null;
  }

  function barRow(label, count, max, tone) {
    const bar = h('span', { class: 'bar' + (tone ? ' ' + tone : '') });
    bar.style.width = Math.max(1, Math.round((count / max) * 100)) + '%';
    return h('tr', {}, h('td', { class: 'wrap', text: label }), h('td', { class: 'num', text: count }), h('td', { class: 'barcell' }, bar));
  }

  function renderStats() {
    const rules = new Map();
    const verdicts = new Map();
    for (const ev of state.events) {
      verdicts.set(ev.verdict, (verdicts.get(ev.verdict) || 0) + 1);
      for (const kind of new Set(Array.isArray(ev.hit_kinds) ? ev.hit_kinds : [])) rules.set(kind, (rules.get(kind) || 0) + 1);
    }
    const byCount = (a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]));
    const ruleRows = [...rules.entries()].sort(byCount).slice(0, 30);
    const verdictRows = [...verdicts.entries()].sort(byCount);
    const ruleBody = $('rules').tBodies[0];
    const verdictBody = $('verdicts').tBodies[0];
    ruleBody.replaceChildren();
    verdictBody.replaceChildren();
    if (!ruleRows.length) ruleBody.append(h('tr', {}, h('td', { colspan: 3, class: 'muted', text: 'No rule hits in the loaded events.' })));
    const ruleMax = ruleRows.length ? ruleRows[0][1] : 1;
    for (const [kind, n] of ruleRows) ruleBody.append(barRow(safe(kind), n, ruleMax, 'red'));
    const verdictMax = verdictRows.length ? verdictRows[0][1] : 1;
    for (const [verdict, n] of verdictRows) {
      const tone = verdict === 'blocked' || verdict === 'tool_blocked' || verdict === 'rejected' ? 'red' : verdict === 'allowed' ? '' : 'grey';
      verdictBody.append(barRow(safe(verdict), n, verdictMax, tone));
    }
  }

  function renderApprovals(list) {
    const body = $('approvals').tBodies[0];
    body.replaceChildren();
    for (const a of list) {
      const rules = (Array.isArray(a.rules) ? a.rules : []).map((r) => safe(r && r.id)).filter(Boolean);
      body.append(h('tr', {},
        h('td', { class: 'num', text: a.id }),
        h('td', { class: 'wrap', text: clip(safe(a.tool_name), 60) }),
        h('td', { class: 'wrap', text: clip(safe(a.preview), 200) }),
        h('td', { class: 'wrap', text: rules.join(', ') }),
        h('td', { class: 'nowrap', text: fmtTime(a.created_at) }),
        h('td', { class: 'nowrap', text: fmtTime(a.expires_at) }),
        h('td', {}, a.event_id ? h('button', { type: 'button', class: 'row', text: 'Replay #' + a.event_id, onclick: () => openReplay(a.event_id) }) : null),
      ));
    }
    $('approvals-empty').hidden = !state.approvalsLoaded || list.length > 0;
    setTile('t-pending', String(list.length), list.length ? 'bad' : '');
  }

  function renderChain(result) {
    if (result.ok) {
      setTile('t-chain', 'VERIFIED', 'ok');
      $('chain-detail').textContent = 'Hash chain intact: ' + result.checked + ' event(s) re-computed and matched.';
    } else {
      setTile('t-chain', 'BROKEN', 'bad');
      $('chain-detail').textContent = 'Chain broken at event #' + result.first_bad_id + ': ' + safe(result.reason) + ' (' + result.checked + ' event(s) verified before the break).';
    }
  }

  function renderReplay(rep) {
    const box = $('replay');
    const ev = rep.event || {};
    const head = Object.entries(ev).map(([k, v]) => h('tr', {}, h('th', { scope: 'row', text: k }), h('td', { class: 'wrap', text: safe(v) })));
    const steps = (Array.isArray(rep.steps) ? rep.steps : []).map((s) => h('li', {},
      h('strong', { text: safe(s.phase) }), s.at ? ' \u00b7 ' + fmtTime(s.at) : '',
      h('pre', { text: pretty(s.detail) }),
    ));
    const parts = [h('div', { class: 'scroll' }, h('table', {}, h('tbody', {}, head))), h('h3', { text: 'Steps' }), h('ol', {}, steps)];
    if (rep.reevaluation) parts.push(h('h3', { text: 'Re-judged with today\u2019s rules' }), h('pre', { text: pretty(rep.reevaluation) }));
    if ('request' in rep) {
      parts.push(h('details', {}, h('summary', { text: 'Stored request (secret-masked)' }), h('pre', { text: pretty(rep.request) })));
      parts.push(h('details', {}, h('summary', { text: 'Delivered response (secret-masked)' }), h('pre', { text: pretty(rep.response) })));
    }
    box.replaceChildren(...parts);
  }

  // ---------------------------------------------------------------- loading

  async function loadEvents(append) {
    const params = { limit: PAGE };
    const verdict = $('f-verdict').value;
    const rule = $('f-rule').value.trim();
    const since = $('f-since').value;
    if (verdict) params.verdict = verdict;
    if (rule) params.rule = rule;
    if (since) params.since = since;
    if (append && state.nextBefore !== null) params.before_id = state.nextBefore;
    const page = await api('/v1/ledger', params);
    const data = Array.isArray(page.data) ? page.data : [];
    state.events = append ? state.events.concat(data) : data;
    state.nextBefore = typeof page.next_before_id === 'number' ? page.next_before_id : null;
    state.loaded = true;
    renderTiles();
    renderEvents();
    renderStats();
  }

  async function loadApprovals() {
    const res = await api('/v1/approvals', { status: 'pending', limit: 100 });
    state.approvalsLoaded = true;
    renderApprovals(Array.isArray(res.data) ? res.data : []);
  }

  async function verifyChain() {
    renderChain(await api('/v1/ledger/verify'));
  }

  async function openReplay(id) {
    const text = String(id).trim();
    const box = $('replay');
    if (!/^\d{1,12}$/.test(text)) {
      box.replaceChildren(h('p', { class: 'muted', text: 'Enter a numeric event id.' }));
      return;
    }
    state.selected = Number(text);
    $('r-id').value = text;
    renderEvents();
    box.replaceChildren(h('p', { class: 'muted', text: 'Loading\u2026' }));
    try {
      const rep = await api('/v1/ledger/' + text + '/replay', $('r-reeval').checked ? { reevaluate: 'true' } : {});
      renderReplay(rep);
      $('replay-card').scrollIntoView({ block: 'nearest' });
    } catch (e) {
      box.replaceChildren(h('p', { class: 'muted', text: explain(e) }));
    }
  }

  async function refreshAll(opts) {
    if (state.busy) return;
    if (!state.token) { banner('Enter the API token and press Load. Nothing is requested until you do.', true); return; }
    state.busy = true;
    clearBanner();
    try {
      const jobs = [loadEvents(false), loadApprovals()];
      if (!opts || opts.verify !== false) jobs.push(verifyChain());
      const results = await Promise.allSettled(jobs);
      const failed = results.find((r) => r.status === 'rejected');
      if (failed) banner(explain(failed.reason));
    } finally {
      state.busy = false;
    }
  }

  // ---------------------------------------------------------------- token and wiring

  function setToken(value, keep) {
    state.token = value;
    try {
      if (keep && value) sessionStorage.setItem(TOKEN_KEY, value);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch (e) { /* sessionStorage can be unavailable (private mode); the in-memory token still works */ }
  }

  function forget() {
    setToken('', false);
    state.events = [];
    state.nextBefore = null;
    state.selected = null;
    state.loaded = false;
    state.approvalsLoaded = false;
    $('token').value = '';
    $('keep').checked = false;
    $('auto').checked = false;
    stopTimer();
    renderTiles();
    renderEvents();
    renderStats();
    renderApprovals([]);
    setTile('t-pending', '\u2013');
    setTile('t-chain', '\u2013');
    $('chain-detail').textContent = 'Not loaded yet.';
    $('replay').replaceChildren(h('p', { class: 'muted', text: 'Pick an event above, or enter an id.' }));
    banner('Token forgotten. Nothing is loaded.', true);
  }

  function stopTimer() {
    if (state.timer !== null) { clearInterval(state.timer); state.timer = null; }
  }

  function connect() {
    const typed = $('token').value.trim();
    if (typed) {
      setToken(typed, $('keep').checked);
      $('token').value = '';
      $('token').placeholder = 'token held in this tab';
    }
    refreshAll();
  }

  function init() {
    $('connect').addEventListener('click', connect);
    $('token').addEventListener('keydown', (e) => { if (e.key === 'Enter') connect(); });
    $('forget').addEventListener('click', forget);
    $('refresh').addEventListener('click', () => refreshAll({ verify: false }));
    $('reverify').addEventListener('click', async () => {
      try { clearBanner(); await verifyChain(); } catch (e) { banner(explain(e)); }
    });
    $('older').addEventListener('click', async () => {
      try { await loadEvents(true); } catch (e) { banner(explain(e)); }
    });
    for (const id of ['f-verdict', 'f-since']) $(id).addEventListener('change', () => refreshAll({ verify: false }));
    $('f-rule').addEventListener('keydown', (e) => { if (e.key === 'Enter') refreshAll({ verify: false }); });
    $('f-rule').addEventListener('change', () => refreshAll({ verify: false }));
    $('f-alerts').addEventListener('change', renderEvents);
    $('auto').addEventListener('change', () => {
      stopTimer();
      if ($('auto').checked) state.timer = setInterval(() => refreshAll({ verify: false }), REFRESH_MS);
    });
    $('r-load').addEventListener('click', () => openReplay($('r-id').value));
    $('r-id').addEventListener('keydown', (e) => { if (e.key === 'Enter') openReplay($('r-id').value); });

    let remembered = '';
    try { remembered = sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { remembered = ''; }
    if (remembered) {
      state.token = remembered;
      $('keep').checked = true;
      $('token').placeholder = 'token held in this tab';
      refreshAll();
    } else {
      renderEvents();
      renderStats();
      banner('Enter the API token and press Load. Nothing is requested until you do.', true);
    }
  }

  init();
})();
