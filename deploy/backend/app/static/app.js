/* 상관 검색 UI — 프레임워크 없이 동작. 모든 로그 데이터는 textContent 로만 렌더링(XSS 방지). */
'use strict';

// Nginx(https://<host>/soc/) 경유 시 /soc-api → FastAPI /api/v1 (Dashboards 의 /api/v1/* 와 충돌 방지), 직접 접속(:8000/ui) 시 /api/v1
const VIA_PROXY = location.pathname.startsWith('/soc/');
const API = VIA_PROXY ? '/soc-api' : '/api/v1';
const $ = (s, el = document) => el.querySelector(s);
const COLORS = ['var(--q0)', 'var(--q1)', 'var(--q2)', 'var(--q3)', 'var(--q4)', 'var(--q5)'];
// 설계서 10.1 인덱스 명명 (2026-12-07 재색인 이후). 상관키는 ECS 표준(source.ip 등)으로 통일 — WAF 도 source.ip
const INDEX_OPTIONS = ['fw-*', 'security-waf-*', 'system-linux-*', 'system-windows-*', 'app-*', 'unknown-syslog-*',
  'fw-*,security-*,system-*', 'system-metrics-icmp-*', 'system-metrics-snmp-*', 'siem-alerts-*'];
const WAF_BLOCK = 'siem.action:(block OR waf_block)';   // 벤더 공통 정규화 동작값 (siem.action)

/* ---------- 템플릿 ---------- */
const TEMPLATES = [
  {
    name: '웹 공격 IP의 SSH 침투 (WAF 차단 → SSH 실패 → SSH 성공)',
    mode: 'sequence', window_minutes: 60,
    queries: [
      { label: 'WAF 차단', index: 'security-waf-*', query: WAF_BLOCK, join_field: 'source.ip' },
      { label: 'SSH 로그인 실패', index: 'system-linux-*', query: 'event.category:authentication AND event.outcome:failure', join_field: 'source.ip' },
      { label: 'SSH 로그인 성공', index: 'system-linux-*', query: 'event.category:authentication AND event.outcome:success', join_field: 'source.ip' },
    ],
  },
  {
    name: '방화벽 허용 트래픽 중 WAF 공격 (FW allow ∧ WAF block, 30분 내)',
    mode: 'all', window_minutes: 30,
    queries: [
      { label: '방화벽 허용', index: 'fw-*', query: 'siem.action:allow', join_field: 'source.ip' },
      { label: 'WAF 차단', index: 'security-waf-*', query: WAF_BLOCK, join_field: 'source.ip' },
    ],
  },
  {
    name: 'SSH 로그인 성공 계정의 애플리케이션 행위 (계정 기준)',
    mode: 'all', normalize: 'lower',
    queries: [
      { label: 'SSH 로그인 성공', index: 'system-linux-*', query: 'event.outcome:success', join_field: 'user.name' },
      { label: '앱 감사로그', index: 'app-*', query: '', join_field: 'user.name' },
    ],
  },
  {
    name: '여러 소스에서 동시에 보이는 IP (3개 중 2개 이상)',
    mode: 'any', min_match: 2,
    queries: [
      { label: '방화벽', index: 'fw-*', query: 'event.category:network', join_field: 'source.ip' },
      { label: 'WAF', index: 'security-waf-*', query: '', join_field: 'source.ip' },
      { label: 'SSH 인증', index: 'system-linux-*', query: 'event.category:authentication', join_field: 'source.ip' },
    ],
  },
  {
    name: 'WAF 차단됐지만 방화벽 허용 기록 없음 (NOT)',
    mode: 'all',
    queries: [
      { label: 'WAF 차단', index: 'security-waf-*', query: WAF_BLOCK, join_field: 'source.ip' },
      { label: '방화벽 허용', index: 'fw-*', query: 'siem.action:allow', join_field: 'source.ip', exclude: true },
    ],
  },
  {
    name: 'Ping 장애 장비의 Syslog (장비 IP 기준)',
    mode: 'all',
    queries: [
      { label: 'Ping 손실', index: 'system-metrics-icmp-*', query: 'ping.percent_packet_loss:>0', join_field: 'tag.device_ip' },
      { label: '장비 Syslog', index: 'fw-*,security-*,system-*', query: '', join_field: 'log.source.ip' },
    ],
  },
];

const MODE_HINT = {
  all: '모든 포함 쿼리에 같은 키가 나타나야 합니다. 시간창을 넣으면 기준 이벤트 ±N분 안에 모두 발생한 경우만 남깁니다.',
  any: '포함 쿼리 중 지정한 개수 이상에 나타난 키를 찾습니다.',
  sequence: '포함 쿼리가 위에서 아래 순서대로 발생한 키를 찾습니다. 시간창은 첫 이벤트부터 마지막까지 허용 시간(기본 60분)입니다.',
};

/* ---------- 상태 ---------- */
const state = {
  apiKey: safeGet('apiKey') || '',
  token: sessGet('accessToken') || '',
  user: JSON.parse(sessGet('user') || 'null'),
  get key() { return this.token || this.apiKey; },
  queries: [],
  savedId: null,
  lastReq: null,
  lastRes: null,
  fieldCache: {},
  seq: 0,
};

function safeGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
function sessGet(k) { try { return sessionStorage.getItem(k); } catch { return null; } }
function sessSet(k, v) { try { v == null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, v); } catch { /* ignore */ } }
function safeSet(k, v) { try { localStorage.setItem(k, v); } catch { /* ignore */ } }

/* ---------- DOM 헬퍼 ---------- */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const svgNS = 'http://www.w3.org/2000/svg';
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  for (const c of kids) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
function toast(msg, ms = 2500) {
  const t = $('#toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => { t.hidden = true; }, ms);
}
function fmtTime(v) {
  if (!v) return '-';
  const d = new Date(v);
  if (isNaN(d)) return String(v);
  const p = (n, l = 2) => String(n).padStart(l, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
const fmtNum = n => (n ?? 0).toLocaleString('ko-KR');

/* ---------- API ---------- */
function authHeaders() {
  if (state.token) return { Authorization: 'Bearer ' + state.token };
  return state.apiKey ? { 'X-API-Key': state.apiKey } : {};
}
let _refreshing = null;
async function refreshToken() {
  const rt = sessGet('refreshToken');
  if (!rt) return false;
  _refreshing = _refreshing || fetch(API + '/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token: rt }) }).then(async r => {
      if (!r.ok) return false;
      setSession(await r.json()); return true;
    }).catch(() => false).finally(() => setTimeout(() => { _refreshing = null; }, 0));
  return _refreshing;
}
async function api(path, body, method, _retry) {
  if (!state.key) { openKeyDialog(); throw new Error('로그인 또는 API 키 설정이 필요합니다.'); }
  const res = await fetch(API + path, {
    method: method || (body !== undefined ? 'POST' : 'GET'),
    headers: { ...authHeaders(), 'Content-Type': 'application/json',
      ...(!state.token && safeGet('actor') ? { 'X-Actor': safeGet('actor') } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) {
    if (res.status === 401 && state.token && !_retry && await refreshToken()) return api(path, body, method, true);
    if (res.status === 401) { updateKeyState(false); openKeyDialog(); }
    let d = data?.detail;
    if (Array.isArray(d)) d = d.map(e => `${(e.loc || []).slice(1).join('.')}: ${e.msg}`).join('\n');
    throw new Error(d || `HTTP ${res.status}`);
  }
  return data;
}

/* ---------- 시간 ---------- */
function timeRange() {
  const p = $('#timePreset').value;
  if (p !== 'custom') return { time_from: p, time_to: 'now' };
  const f = $('#timeFrom').value, t = $('#timeTo').value;
  return { time_from: f ? new Date(f).toISOString() : 'now-24h', time_to: t ? new Date(t).toISOString() : 'now' };
}

/* ---------- 키 ---------- */
function setSession(r) {
  state.token = r.access_token; sessSet('accessToken', r.access_token); sessSet('refreshToken', r.refresh_token);
  if (r.user) { state.user = r.user; sessSet('user', JSON.stringify(r.user)); }
  updateKeyState();
}
function clearSession() {
  state.token = ''; state.user = null; ['accessToken', 'refreshToken', 'user'].forEach(k => sessSet(k, null));
}
function openKeyDialog() {
  $('#keyInput').value = state.apiKey || '';
  $('#loginWho').textContent = state.user ? `현재: ${state.user.display} (${state.user.username}, ${state.user.role})`
    : (state.apiKey ? '현재: API 키 접속' : '로그인되어 있지 않습니다.');
  if (!$('#keyDlg').open) $('#keyDlg').showModal();
  setTimeout(() => (state.user ? $('#keyInput') : $('#loginUser')).focus(), 50);
}
function updateKeyState(ok) {
  const el = $('#keyState');
  if (ok === false) { el.textContent = '인증 오류'; return; }
  el.textContent = state.user ? `${state.user.display} · ${state.user.role.replace('siem_', '')}` : (state.apiKey ? 'API 키' : '로그인');
  const a = $('#incActor'); if (a) a.closest('label').hidden = !!state.user;   // 로그인 시 작업자 = 본인 (선택 불필요)
}
async function doLogin() {
  const u = $('#loginUser').value.trim(), p = $('#loginPw').value;
  if (!u || !p) { toast('아이디·비밀번호를 입력하세요'); return; }
  try {
    const r = await fetch(API + '/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
    setSession(d); $('#loginPw').value = ''; $('#keyDlg').close();
    toast(`${d.user.display} 로그인${d.user.must_change_pw ? ' — 비밀번호를 변경하세요 (관리 > 내 계정)' : ''}`, 4000);
    if (d.user.must_change_pw) { ADM.view = 'me'; switchTab('adm'); return; }   // 초기 비밀번호: 변경 전에는 본인 계정만 허용
    state.fieldCache = {}; loadSavedList(); if (location.hash.length > 1) applyHash();
  } catch (e) { toast('로그인 실패: ' + e.message, 4000); }
}
async function doLogout() {
  if (state.token) { try { await fetch(API + '/auth/logout', { method: 'POST', headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ refresh_token: sessGet('refreshToken') || 'x'.repeat(20) }) }); } catch { /* ignore */ } }
  clearSession(); state.apiKey = ''; safeSet('apiKey', ''); updateKeyState(); toast('로그아웃'); openKeyDialog();
}

/* ---------- 필드 자동완성 ---------- */
async function fieldsFor(index) {
  if (state.fieldCache[index]) return state.fieldCache[index];
  try {
    const f = await api(`/search/fields?index=${encodeURIComponent(index)}`);
    state.fieldCache[index] = f;
  } catch { state.fieldCache[index] = []; }
  return state.fieldCache[index];
}
async function fillDatalist(dl, index) {
  const fields = await fieldsFor(index);
  const names = [...new Set(fields.filter(f => f.aggregatable).map(f => f.name))];
  dl.replaceChildren(...names.map(n => h('option', { value: n })));
}

/* ---------- 쿼리 카드 ---------- */
function newQuery(q = {}) {
  state.seq += 1;
  return { id: `q${state.seq}`, label: q.label || `쿼리 ${state.queries.length + 1}`, index: q.index || 'logs-*',
    query: q.query || '', join_field: q.join_field || 'source.ip', exclude: !!q.exclude };
}

function renderQueries() {
  const wrap = $('#queries');
  wrap.replaceChildren(...state.queries.map((q, i) => {
    const dlId = `dl-${q.id}`;
    const dl = h('datalist', { id: dlId });
    const idxList = h('datalist', { id: `idx-${q.id}` }, INDEX_OPTIONS.map(v => h('option', { value: v })));
    const card = h('div', { class: 'qcard' + (q.exclude ? ' excluded' : ''), style: `--qc:${COLORS[i % 6]}` },
      h('div', { class: 'qhead' },
        h('span', { class: 'qnum' }, i + 1),
        h('input', { class: 'label', value: q.label, maxlength: 60, oninput: e => { q.label = e.target.value; } }),
        state.queries.length > 2 ? h('button', { class: 'icon-btn', title: '삭제', onclick: () => {
          state.queries.splice(i, 1); renderQueries();
        } }, '✕') : null),
      h('div', { class: 'qrow' }, h('span', null, '인덱스'),
        h('input', { value: q.index, list: `idx-${q.id}`, class: 'mono', onchange: e => {
          q.index = e.target.value.trim(); fillDatalist(dl, q.index);
        } }), idxList),
      h('div', { class: 'qrow' }, h('span', null, '검색 조건'),
        h('textarea', { rows: 2, placeholder: 'Lucene 문법 (비우면 전체) 예: event.outcome:failure AND user.name:root',
          oninput: e => { q.query = e.target.value; } }, q.query)),
      h('div', { class: 'qrow' }, h('span', null, '상관 키'),
        h('input', { value: q.join_field, list: dlId, class: 'mono', placeholder: 'source.ip',
          onfocus: () => fillDatalist(dl, q.index), oninput: e => { q.join_field = e.target.value.trim(); } }), dl),
      h('div', { class: 'qfoot' },
        h('label', { class: 'chk', title: '이 쿼리에 나타난 키는 결과에서 제외' },
          h('input', { type: 'checkbox', checked: q.exclude, onchange: e => { q.exclude = e.target.checked; renderQueries(); } }),
          ' 제외 조건 (NOT)'),
        h('span', { class: 'hint mono' }, q.id)));
    return card;
  }));
  $('#addQueryBtn').disabled = state.queries.length >= 6;
  updateRuleBtn();
}

function setMode(mode) {
  $('#mode').value = mode;
  $('#minMatchWrap').hidden = mode !== 'any';
  $('#modeHint').textContent = MODE_HINT[mode];
  updateRuleBtn();
}

function updateRuleBtn() {
  const inc = state.queries.filter(q => !q.exclude);
  const same = inc.length >= 2 && inc.every(q => q.join_field === inc[0].join_field);
  const ok = $('#mode').value === 'sequence' && same && inc.length === state.queries.length;
  $('#toRuleBtn').hidden = $('#mode').value !== 'sequence';
  $('#toRuleBtn').disabled = !ok;
  $('#toRuleBtn').title = ok ? '순서 패턴을 상관분석 룰(자동 탐지)로 등록'
    : '룰 등록은 제외 조건 없이 모든 쿼리의 상관 키 필드가 같을 때 가능합니다';
}

function loadDefinition(def) {
  state.seq = 0; state.queries = [];
  for (const q of def.queries) state.queries.push(newQuery(q));
  setMode(def.mode || 'all');
  $('#minMatch').value = def.min_match || 2;
  $('#windowMin').value = def.window_minutes || '';
  $('#normLower').checked = def.normalize === 'lower';
  $('#maxKeys').value = def.max_keys || 2000;
  renderQueries();
  $('#corrResult').replaceChildren(); $('#timeline').replaceChildren();
}

function buildRequest() {
  const tr = timeRange();
  const w = parseInt($('#windowMin').value, 10);
  return {
    queries: state.queries.map(q => ({ id: q.id, label: q.label || q.id, index: q.index, query: q.query || null,
      join_field: q.join_field, exclude: q.exclude })),
    ...tr,
    mode: $('#mode').value,
    min_match: parseInt($('#minMatch').value, 10) || 2,
    window_minutes: Number.isFinite(w) && w > 0 ? w : null,
    normalize: $('#normLower').checked ? 'lower' : 'none',
    max_keys: parseInt($('#maxKeys').value, 10) || 2000,
    limit: 500,
  };
}

/* ---------- 상관검색 실행 ---------- */
async function runCorrelate() {
  const req = buildRequest();
  const out = $('#corrResult');
  $('#timeline').replaceChildren();
  out.replaceChildren(h('div', { class: 'loading' }, '검색 중…'));
  $('#runBtn').disabled = true;
  try {
    const res = await api('/correlate/search', req);
    state.lastReq = req; state.lastRes = res;
    renderCorrResult(res, req);
  } catch (e) {
    out.replaceChildren(h('div', { class: 'err' }, e.message));
  } finally { $('#runBtn').disabled = false; }
}

function colorOf(qid, req) {
  const i = req.queries.findIndex(q => q.id === qid);
  return COLORS[(i < 0 ? 0 : i) % 6];
}

function renderCorrResult(res, req) {
  const out = $('#corrResult');
  const stats = h('div', { class: 'stats' },
    h('div', { class: 'stat' }, h('div', { class: 'k' }, '일치 키'), h('div', { class: 'v' }, fmtNum(res.matched_keys)),
      h('div', { class: 's' }, `후보 ${fmtNum(res.candidates)} · 제외 ${fmtNum(res.excluded_keys)} · ${res.took_ms}ms`)),
    res.stats.map(st => h('div', { class: 'stat', style: `--qc:${colorOf(st.id, req)}` },
      h('div', { class: 'k' }, `${st.exclude ? '[제외] ' : ''}${st.label}`),
      h('div', { class: 'v' }, fmtNum(st.total_hits), h('span', { class: 's' }, ' 건')),
      h('div', { class: 's' }, `고유 키 ${fmtNum(st.distinct_keys)}${st.truncated ? ' (일부)' : ''}`,
        st.join_field_types.length ? ` · ${st.join_field_types.join('/')}` : ' · 필드 없음'))));
  const warns = res.warnings.map(w => h('div', { class: 'warn' }, '⚠ ' + w));
  const inc = req.queries.filter(q => !q.exclude);

  if (!res.rows.length) {
    out.replaceChildren(stats, ...warns, h('div', { class: 'card empty' },
      '일치하는 키가 없습니다. 기간을 늘리거나, 각 쿼리의 상관 키 필드와 검색 조건을 확인하세요.'));
    return;
  }
  const thead = h('tr', null, h('th', null, '상관 키'),
    inc.map(q => h('th', null, h('span', { class: 'cnt' }, h('span', { class: 'dot', style: `--qc:${colorOf(q.id, req)}` }), q.label))),
    h('th', null, '합계'), h('th', null, '최초'), h('th', null, '최종'),
    req.mode === 'sequence' ? h('th', null, '순서 체인') : null, h('th', null, ''));
  const tbody = h('tbody');
  for (const r of res.rows) {
    const tr = h('tr', null,
      h('td', { class: 'key' }, r.key),
      inc.map(q => {
        const d = r.queries[q.id];
        if (!d) return h('td', { class: 'miss' }, '—');
        const dim = !r.matched.includes(q.id);
        return h('td', { class: 'num', title: `${fmtTime(d.first)} ~ ${fmtTime(d.last)}`, style: dim ? 'opacity:.45' : null },
          h('span', { class: 'cnt' }, h('span', { class: 'dot', style: `--qc:${colorOf(q.id, req)}` }), fmtNum(d.count)));
      }),
      h('td', { class: 'num' }, fmtNum(r.total)),
      h('td', { class: 'mono' }, fmtTime(r.first_seen)),
      h('td', { class: 'mono' }, fmtTime(r.last_seen)),
      req.mode === 'sequence' ? h('td', { class: 'chain' },
        (r.chain || []).map((c, i) => [i ? ' → ' : '', `${c.label} ${fmtTime(c.at).slice(11)}`])) : null,
      h('td', null,
        h('button', { class: 'btn small', onclick: e => { e.stopPropagation(); selectRow(tr); showTimeline(r.key); } }, '타임라인'), ' ',
        h('button', { class: 'btn small ghost', onclick: e => { e.stopPropagation(); pivotTo(r.key); } }, '피벗')));
    tr.addEventListener('click', () => { selectRow(tr); showTimeline(r.key); });
    tr.style.cursor = 'pointer';
    tbody.append(tr);
  }
  out.replaceChildren(stats, ...warns,
    h('div', { class: 'section-title' }, h('h2', null, `상관 결과 ${fmtNum(res.rows.length)}건`),
      h('span', { class: 'hint' }, '행을 클릭하면 해당 키의 통합 타임라인을 봅니다'),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn small ghost', onclick: () => exportCsv(res, req) }, 'CSV')),
    h('div', { class: 'tbl-wrap' }, h('table', null, h('thead', null, thead), tbody)));
}

function selectRow(tr) {
  tr.parentElement.querySelectorAll('tr.sel').forEach(x => x.classList.remove('sel'));
  tr.classList.add('sel');
}

function exportCsv(res, req) {
  const inc = req.queries.filter(q => !q.exclude);
  const esc = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [['key', ...inc.map(q => q.label), 'total', 'first_seen', 'last_seen'].map(esc).join(',')];
  for (const r of res.rows) {
    lines.push([r.key, ...inc.map(q => r.queries[q.id]?.count ?? 0), r.total, r.first_seen, r.last_seen].map(esc).join(','));
  }
  const blob = new Blob(['﻿' + lines.join('\n')], { type: 'text/csv' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `correlation-${Date.now()}.csv` });
  document.body.append(a); a.click(); a.remove();
}

/* ---------- 타임라인 ---------- */
async function showTimeline(key) {
  const req = state.lastReq;
  const box = $('#timeline');
  box.replaceChildren(h('div', { class: 'loading' }, `${key} 타임라인 불러오는 중…`));
  try {
    const res = await api('/correlate/timeline', {
      queries: req.queries, key, time_from: req.time_from, time_to: req.time_to,
      normalize: req.normalize, size_per_query: 200,
    });
    renderTimeline(res, req);
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (e) { box.replaceChildren(h('div', { class: 'err' }, e.message)); }
}

function renderTimeline(res, req) {
  const box = $('#timeline');
  const legend = h('div', { class: 'legend' }, req.queries.map(q => {
    const t = res.totals[q.id];
    return h('span', null, h('span', { class: 'dot', style: `--qc:${colorOf(q.id, req)}` }),
      `${q.exclude ? '[제외] ' : ''}${q.label} ${t ? (t.error ? '오류' : fmtNum(t.total) + '건') : '해당없음'}`);
  }));
  box.replaceChildren(
    h('div', { class: 'section-title' }, h('h2', null, '통합 타임라인: '), h('code', null, res.key),
      h('button', { class: 'btn small ghost', onclick: () => pivotTo(res.key) }, '이 값으로 피벗')),
    legend,
    swimlane(res.events, req),
    eventList(res.events, req, res.key));
}

function swimlane(events, req) {
  const W = 1200, laneH = 30, padL = 150, padR = 20, padT = 10, padB = 26;
  const H = padT + req.queries.length * laneH + padB;
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', style: `height:${H}px` });
  const times = events.map(e => new Date(e.time).getTime()).filter(Number.isFinite);
  if (!times.length) { svg.append(s('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle' }, '이벤트 없음')); return svg; }
  let t0 = Math.min(...times), t1 = Math.max(...times);
  if (t1 - t0 < 60000) { t0 -= 30000; t1 += 30000; }
  const x = t => padL + ((t - t0) / (t1 - t0)) * (W - padL - padR);
  for (let i = 0; i <= 4; i++) {
    const t = t0 + (t1 - t0) * i / 4, xx = x(t);
    svg.append(s('line', { x1: xx, x2: xx, y1: padT, y2: H - padB, class: 'grid' }));
    svg.append(s('text', { x: xx, y: H - 8, 'text-anchor': i === 0 ? 'start' : i === 4 ? 'end' : 'middle' }, fmtTime(t).slice(5)));
  }
  req.queries.forEach((q, i) => {
    const y = padT + i * laneH + laneH / 2;
    svg.append(s('text', { x: 8, y: y + 4 }, (q.exclude ? '[제외] ' : '') + q.label.slice(0, 18)));
    svg.append(s('line', { x1: padL, x2: W - padR, y1: y, y2: y, class: 'grid' }));
    for (const e of events.filter(e => e.query_id === q.id)) {
      const t = new Date(e.time).getTime();
      if (!Number.isFinite(t)) continue;
      const c = s('circle', { cx: x(t), cy: y, r: 5, fill: colorOf(q.id, req), 'fill-opacity': 0.75 });
      c.append(s('title', null, `${fmtTime(e.time)}  ${e.summary}`));
      svg.append(c);
    }
  });
  return svg;
}

function eventList(events, req, hl) {
  const list = h('div', { class: 'events' });
  if (!events.length) { list.append(h('div', { class: 'empty' }, '이벤트 없음')); return list; }
  for (const e of events) {
    const body = h('div', { class: 'ev-body', hidden: true });
    const head = h('div', { class: 'ev-head', onclick: () => {
      body.hidden = !body.hidden;
      if (!body.hidden && !body.firstChild) body.append(jsonView(e.source, hl));
    } },
      h('span', { class: 'ev-time' }, fmtTime(e.time)),
      req ? h('span', { class: 'qtag', style: `color:${colorOf(e.query_id, req)}` },
        h('span', { class: 'dot', style: `--qc:${colorOf(e.query_id, req)}` }), e.label)
        : h('span', { class: 'qtag' }, (e.matched_fields || []).join(', ')),
      h('span', { class: 'ev-sum' }, h('span', { class: 'idx' }, e.index), e.summary));
    list.append(h('div', { class: 'ev' }, head, body));
  }
  return list;
}

/* JSON 뷰: 값 클릭 → 피벗 */
function jsonView(obj, hl) {
  const pre = h('div', { class: 'json' });
  const hls = (Array.isArray(hl) ? hl : [hl || '']).map(x => String(x).toLowerCase()).filter(Boolean);
  const walk = (v, indent, keyName) => {
    const pad = '  '.repeat(indent);
    const line = h('div');
    line.append(pad);
    if (keyName != null) line.append(h('span', { class: 'jk' }, `${keyName}: `));
    if (v && typeof v === 'object') {
      const isArr = Array.isArray(v);
      line.append(isArr ? '[' : '{'); pre.append(line);
      for (const [k, vv] of Object.entries(v)) walk(vv, indent + 1, isArr ? null : k);
      pre.append(h('div', null, pad + (isArr ? ']' : '}')));
      return;
    }
    const txt = typeof v === 'string' ? JSON.stringify(v) : String(v);
    const hit = hls.some(x => String(v).toLowerCase().includes(x));
    line.append(h('span', { class: 'jv' + (hit ? ' hit' : ''), title: '클릭하여 이 값으로 피벗',
      onclick: () => pivotTo(String(v)) }, txt));
    pre.append(line);
  };
  walk(obj, 0, null);
  return pre;
}

/* ---------- 룰 등록 ---------- */
async function toRule() {
  const req = buildRequest();
  const inc = req.queries;
  const name = prompt('상관분석 룰 이름', inc.map(q => q.label).join(' → '));
  if (!name) return;
  const rule = {
    name, description: '상관검색 UI에서 등록한 순서 패턴 룰', enabled: true, severity: 'high', tags: ['ui'],
    type: 'sequence', index: inc[0].index, group_by: [inc[0].join_field],
    interval_seconds: 60, suppress_minutes: 60,
    sequence: { within_minutes: req.window_minutes || 60,
      steps: inc.map(q => ({ name: q.label.slice(0, 60), query: q.query, index: q.index })) },
  };
  try {
    const r = await api('/correlation/rules', rule);
    toast(`룰 등록 완료 (${r.id}) — 엔진이 ${rule.interval_seconds}초마다 평가합니다`, 4000);
  } catch (e) { toast('룰 등록 실패: ' + e.message, 5000); }
}

/* ---------- 저장된 검색 ---------- */
async function loadSavedList(selectId) {
  const sel = $('#savedSel');
  try {
    const list = await api('/correlate/saved');
    sel.replaceChildren(h('option', { value: '' }, '— 선택 —'),
      ...list.map(x => h('option', { value: x.id }, x.name)));
    state.savedList = list;
    if (selectId) sel.value = selectId;
  } catch { /* 키 없을 때 무시 */ }
  $('#deleteSavedBtn').disabled = !sel.value;
}

async function saveSearch() {
  const req = buildRequest();
  const cur = state.savedList?.find(x => x.id === state.savedId);
  const name = prompt('저장할 이름', cur?.name || state.queries.map(q => q.label).join(' + '));
  if (!name) return;
  const body = { name, request: req };
  try {
    let r;
    if (cur && cur.name === name && confirm(`'${name}'을(를) 덮어쓸까요?`)) r = await api(`/correlate/saved/${cur.id}`, body, 'PUT');
    else r = await api('/correlate/saved', body);
    state.savedId = r.id;
    await loadSavedList(r.id);
    toast('저장했습니다');
  } catch (e) { toast('저장 실패: ' + e.message, 5000); }
}

/* ---------- 피벗 ---------- */
/* 결과 값 클릭 등으로 들어온 값은 따옴표로 감싸 값 그대로 검색 (공백·AND·= 가 있어도 연산자로 해석하지 않음) */
const pivotQuote = v => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
function pivotTo(value) {
  switchTab('pivot');
  $('#pivotValue').value = pivotQuote(value);
  runPivot();
}

async function runPivot() {
  const query = $('#pivotValue').value.trim();
  if (!query) return;
  const out = $('#pivotResult');
  out.replaceChildren(h('div', { class: 'loading' }, '검색 중…'));
  try {
    const res = await api('/correlate/pivot', { query, index: $('#pivotIndex').value.trim(), ...timeRange(), size: 200 });
    renderPivot(res);
  } catch (e) { out.replaceChildren(h('div', { class: 'err' }, e.message)); }
}

function bars(items, onClick) {
  const max = Math.max(1, ...items.map(i => i.count));
  return h('div', { class: 'bars' }, items.map(i => h('div', { class: 'row' },
    h('span', { class: 'lbl', title: i.key, style: onClick ? 'cursor:pointer' : null, onclick: onClick ? () => onClick(i.key) : null }, i.key),
    h('div', null, h('div', { class: 'bar', style: `width:${(i.count / max * 100).toFixed(1)}%` })),
    h('span', { class: 'num' }, fmtNum(i.count)))));
}

function histogram(items) {
  const W = 1200, H = 120, pad = 22;
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', style: `height:${H}px` });
  if (!items.length) return svg;
  const max = Math.max(1, ...items.map(i => i.count));
  const bw = (W - pad * 2) / items.length;
  items.forEach((it, i) => {
    const bh = (it.count / max) * (H - pad * 2);
    const r = s('rect', { x: pad + i * bw + 1, y: H - pad - bh, width: Math.max(1, bw - 2), height: bh, fill: 'var(--accent)', rx: 2 });
    r.append(s('title', null, `${fmtTime(it.time)}  ${fmtNum(it.count)}건`));
    svg.append(r);
  });
  svg.append(s('text', { x: pad, y: H - 6 }, fmtTime(items[0].time).slice(5)));
  svg.append(s('text', { x: W - pad, y: H - 6, 'text-anchor': 'end' }, fmtTime(items[items.length - 1].time).slice(5)));
  svg.append(s('text', { x: pad, y: 14 }, `최대 ${fmtNum(max)}`));
  return svg;
}

function renderPivot(res) {
  const out = $('#pivotResult');
  const conds = res.by_term || [];
  const multi = conds.length > 1;
  out.replaceChildren(
    ...(res.warnings || []).map(w => h('div', { class: 'pv-warn' }, '⚠ ' + w)),
    h('div', { class: 'stats' },
      h('div', { class: 'stat' }, h('div', { class: 'k' }, multi ? `검색식 (조건 ${conds.length}개)` : '검색식'),
        h('div', { class: 'v mono', style: 'font-size:14px;word-break:break-all' }, res.normalized || res.value)),
      h('div', { class: 'stat' }, h('div', { class: 'k' }, '일치 문서'), h('div', { class: 'v' }, fmtNum(res.total)),
        h('div', { class: 's' }, `${res.took_ms}ms`)),
      h('div', { class: 'stat' }, h('div', { class: 'k' }, '인덱스 수'), h('div', { class: 'v' }, res.by_index.length))),
    histogram(res.histogram),
    h('div', { class: 'pv-grid' },
      multi ? h('div', { class: 'card', style: 'grid-column:1/-1' }, h('h3', { class: 'hint' }, '조건별 일치 문서 (검색 결과 안에서 · 클릭 시 그 조건만으로 검색)'),
        bars(conds, v => { $('#pivotValue').value = v; runPivot(); })) : null,
      h('div', { class: 'card' }, h('h3', { class: 'hint' }, '인덱스별'), bars(res.by_index)),
      h('div', { class: 'card' }, h('h3', { class: 'hint' }, '데이터셋별 (event.dataset)'), bars(res.by_dataset)),
      h('div', { class: 'card', style: 'grid-column:1/-1' }, h('h3', { class: 'hint' }, '값이 나타난 필드 (표본 기준)'),
        h('div', { class: 'chips' }, res.matched_fields.map(([f, c]) => h('span', { class: 'chip' }, `${f} · ${c}`))))),
    h('div', { class: 'section-title' }, h('h2', null, `이벤트 (최신 ${fmtNum(res.hits.length)}건)`),
      h('span', { class: 'hint' }, '행 클릭 → 원문, 값 클릭 → 재피벗')),
    eventList(res.hits.map(x => ({ ...x, label: x.index,
      matched_fields: multi ? [`[${(x.matched_terms || []).join(' · ')}]`, ...(x.matched_fields || [])] : x.matched_fields })), null, res.highlights || []));
}

/* ---------- 대시보드 (백엔드 /api/v1/dashboards 위젯 렌더러) ---------- */
const DEFAULT_W = { count: 3, metric: 3, terms: 4, timeseries: 8, table: 12 };
const SERIES_COLORS = ['#2f5bea', '#d9480f', '#2b8a3e', '#9c36b5', '#0b7285', '#c2255c'];

/* 설계서 13장 관제 화면 12종 (OpenSearch Dashboards, Nginx 443) 바로가기 */
const OSD_WS = '/w/__OSD_WS__';
const OSD_SCREENS = [['siem-d01-main', '01 통합 보안관제 메인'], ['siem-d02-live', '02 실시간 로그 모니터링'],
  ['siem-d03-events', '03 보안 이벤트 현황'], ['siem-d04-devices', '04 장비별 로그 수집 현황'],
  ['siem-d05-severity', '05 위험도별 이벤트 현황'], ['siem-d06-geo', '06 공격 IP 및 국가별 현황'],
  ['siem-d07-fw', '07 방화벽 · IPS · 웹방화벽 이벤트 분석'], ['siem-d08-server', '08 서버 보안 이벤트 분석'],
  ['siem-d09-login', '09 사용자 로그인 분석'], ['siem-d10-mitre', '10 MITRE ATT&CK 기반 공격 현황'],
  ['siem-d11-detail', '11 탐지 이벤트 상세 분석'], ['siem-d12-health', '12 장애 및 로그 수집 상태']];
// OSD 워크스페이스 모드(workspace.enabled) — 대시보드는 '보안관제' 워크스페이스 경로로 열어야 함 (밖에서는 Application Not Found)
// 같은 출처(Nginx 443)라 iframe 으로 SOC 안에 표시 (Nginx X-Frame-Options SAMEORIGIN 허용)
function osdUrl(id, embed) {
  const t = timeRange();
  const g = `_g=(refreshInterval:(pause:!f,value:60000),time:(from:'${t.time_from}',to:'${t.time_to}'))`;
  // 내장(embed)은 관제 화면 이동 표를 뺀 '<id>-soc' 대시보드 (gen_dash.py 가 함께 생성) — SOC 이동 버튼과 중복 방지
  return `${location.origin}${OSD_WS}/app/dashboards#/view/${id}${embed ? '-soc?embed=true&' : '?'}${g}`;
}
function renderOsdLinks() {
  $('#osdLinks').replaceChildren(h('b', {}, '관제 화면 (OpenSearch Dashboards) '),
    h('span', { class: 'hint' }, '설계서 13장 12종 · 클릭하면 이 화면 안에 표시'), h('div', { class: 'osd-grid' },
      OSD_SCREENS.map(([id, t]) => h('a', { class: 'btn small ghost', href: osdUrl(id, false), 'data-osd': id,
        onclick: e => { if (e.ctrlKey || e.metaKey || e.shiftKey || e.button) return; e.preventDefault(); openOsd(id); } }, t))));
}
function openOsd(id) {
  const scr = OSD_SCREENS.find(s => s[0] === id);
  if (!scr) return;
  state.osdId = id;
  $('#osdTitle').textContent = scr[1];
  $('#osdNewWin').href = osdUrl(id, false);
  $('#osdFrame').src = osdUrl(id, true);
  $('#osdView').hidden = false; $('#dashGrid').hidden = true;
  document.querySelectorAll('#osdLinks [data-osd]').forEach(a => a.classList.toggle('active', a.dataset.osd === id));
  history.replaceState(null, '', `#tab=dash&osd=${id}`);
}
function closeOsd() {
  state.osdId = null; $('#osdFrame').src = 'about:blank';
  $('#osdView').hidden = true; $('#dashGrid').hidden = false;
  document.querySelectorAll('#osdLinks [data-osd]').forEach(a => a.classList.remove('active'));
  history.replaceState(null, '', '#tab=dash');
}

async function loadDashList() {
  try {
    const list = await api('/dashboards');
    state.dashList = list;
    const sel = $('#dashSel');
    const cur = sel.value || safeGet('dashId') || '';
    sel.replaceChildren(h('option', { value: '' }, '— 선택 —'), ...list.map(d => h('option', { value: d.id }, d.name)));
    if (list.some(d => d.id === cur)) sel.value = cur; else if (list.length) sel.value = list[0].id;
    if (sel.value) loadDashboard();
    else $('#dashGrid').replaceChildren(h('div', { class: 'card empty', style: 'grid-column:1/-1' },
      '대시보드가 없습니다. POST /api/v1/dashboards 로 위젯을 정의하세요 (dashboards/api-ssh-dashboard.sh 참고).'));
  } catch (e) { $('#dashGrid').replaceChildren(h('div', { class: 'err' }, e.message)); }
}

async function loadDashboard() {
  const id = $('#dashSel').value;
  clearInterval(state.dashTimer);
  if (!id) return;
  safeSet('dashId', id);
  const def = state.dashList.find(d => d.id === id);
  const tr = timeRange();
  $('#dashMeta').textContent = '불러오는 중…';
  try {
    const res = await api(`/dashboards/${id}/data?time_from=${encodeURIComponent(tr.time_from)}&time_to=${encodeURIComponent(tr.time_to)}`);
    renderDashboard(def, res);
    $('#dashMeta').textContent = `${fmtTime(new Date())} 기준` + (def.refresh_seconds ? ` · ${def.refresh_seconds}초마다 자동 갱신` : '');
    if (def.refresh_seconds) state.dashTimer = setInterval(() => { if (!$('#tab-dash').hidden) loadDashboard(); }, def.refresh_seconds * 1000);
  } catch (e) { $('#dashGrid').replaceChildren(h('div', { class: 'err' }, e.message)); $('#dashMeta').textContent = ''; }
}

function renderDashboard(def, res) {
  $('#dashGrid').replaceChildren(...def.widgets.map(w => {
    const d = res.widgets[w.id] || {};
    const span = Math.min(12, Math.max(1, w.layout?.w || DEFAULT_W[w.type] || 6));
    const box = h('div', { class: 'widget', style: `grid-column: span ${span}` },
      h('h3', null, h('span', null, w.title), d.interval ? h('span', null, `간격 ${d.interval}`) : null));
    if (d.error) { box.append(h('div', { class: 'err' }, d.error)); return box; }
    const color = w.options?.color;
    switch (w.type) {
      case 'count':
      case 'metric': {
        const v = d.value;
        const txt = v == null ? '-' : (Number.isInteger(v) ? fmtNum(v) : Number(v).toFixed(2));
        box.append(h('div', { class: 'big', style: color ? `color:${color}` : null }, txt, w.options?.unit ? h('small', null, ' ' + w.options.unit) : null));
        break;
      }
      case 'terms':
        box.append(d.buckets?.length ? bars(d.buckets.map(b => ({ key: String(b.key), count: b.count })), v => pivotTo(v))
          : h('div', { class: 'empty' }, '데이터 없음'));
        break;
      case 'timeseries':
        box.append(lineChart(d.series || [], w.options?.colors || {}));
        break;
      case 'table': {
        const cols = w.columns || [];
        const get = (o, p) => p.split('.').reduce((a, k) => (a == null ? a : a[k]), o) ?? o[p];
        box.append(h('div', { class: 'wtable' }, h('table', null,
          h('thead', null, h('tr', null, h('th', null, '시각'), cols.map(c => h('th', null, c)))),
          h('tbody', null, (d.rows || []).map(r => h('tr', null,
            h('td', { class: 'mono' }, fmtTime(get(r, w.time_field || '@timestamp'))),
            cols.map(c => { const v = get(r, c); return h('td', { title: v == null ? '' : String(v) }, v == null ? '' : String(v)); })))))));
        break;
      }
    }
    return box;
  }));
}

function lineChart(series, colorMap) {
  const W = 900, H = 260, L = 44, R = 12, T = 12, B = 26;
  const svg = s('svg', { class: 'chart line', viewBox: `0 0 ${W} ${H + 24}`, style: 'border:0' });
  const all = series.flatMap(x => x.points);
  if (!all.length) { svg.append(s('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle' }, '데이터 없음')); return svg; }
  const ts = [...new Set(all.map(p => new Date(p.t).getTime()))].sort((a, b) => a - b);
  const t0 = ts[0], t1 = ts[ts.length - 1] === t0 ? t0 + 1 : ts[ts.length - 1];
  const vmax = Math.max(1, ...all.map(p => p.v || 0));
  const nice = Math.pow(10, Math.floor(Math.log10(vmax))); const ymax = Math.ceil(vmax / nice) * nice;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L - R);
  const y = v => T + (1 - v / ymax) * (H - T - B);
  for (let i = 0; i <= 4; i++) {
    const v = ymax * i / 4;
    svg.append(s('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), class: 'grid' }));
    svg.append(s('text', { x: L - 6, y: y(v) + 4, 'text-anchor': 'end' }, fmtNum(Math.round(v))));
  }
  for (let i = 0; i <= 5; i++) {
    const t = t0 + (t1 - t0) * i / 5;
    svg.append(s('text', { x: x(t), y: H - 6, 'text-anchor': i === 0 ? 'start' : i === 5 ? 'end' : 'middle' }, fmtTime(t).slice(5, 16)));
  }
  let lx = L;
  series.forEach((sr, i) => {
    const c = colorMap[sr.name] || SERIES_COLORS[i % SERIES_COLORS.length];
    const pts = sr.points.map(p => [x(new Date(p.t).getTime()), y(p.v || 0), p]);
    svg.append(s('path', { d: pts.map((p, j) => `${j ? 'L' : 'M'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(''),
      fill: 'none', stroke: c, 'stroke-width': 2, 'stroke-linejoin': 'round' }));
    for (const [px, py, p] of pts) {
      if (!p.v) continue;
      const dot = s('circle', { cx: px, cy: py, r: 2.5, fill: c });
      dot.append(s('title', null, `${sr.name}  ${fmtTime(p.t)}  ${fmtNum(p.v)}건`));
      svg.append(dot);
    }
    svg.append(s('rect', { x: lx, y: H + 8, width: 10, height: 10, rx: 2, fill: c }));
    const label = s('text', { x: lx + 14, y: H + 17 }, String(sr.name));
    svg.append(label);
    lx += 24 + String(sr.name).length * 8;
  });
  return svg;
}

/* ---------- 탭 ---------- */
function switchTab(name) {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  for (const t of ['corr', 'pivot', 'dash', 'dev', 'det', 'inc', 'adm']) $('#tab-' + t).hidden = name !== t;
  safeSet('tab', name);
  if (name === 'dash' && !$('#osdLinks').childElementCount) renderOsdLinks();
  if (name === 'dash' && !state.dashList && state.key) loadDashList();
  if (name === 'dev' && state.key && typeof loadDevices === 'function' && !DEV.loaded) { DEV.loaded = true; loadDevices(); }
  if (name === 'det' && state.key && typeof loadMitre === 'function' && !MT.loaded) { MT.loaded = true; loadMitre(); }
  if (name === 'inc' && state.key && typeof loadIncidents === 'function' && !INC.loaded) { INC.loaded = true; loadIncidents(); }
  if (name === 'adm' && state.key && typeof loadAdmin === 'function') loadAdmin();
}

/* ---------- 딥링크: OSD 대시보드 등에서 #pivot=값 / #template=번호[&run=0] / &time=now-24h 로 진입 ---------- */
function applyHash(tabOnly = false) {
  const p = new URLSearchParams(location.hash.slice(1));
  const tab = p.get('tab') || (p.get('pivot') ? 'pivot' : (p.get('template') !== null ? 'corr' : null));
  if (['corr', 'pivot', 'dash', 'dev', 'det', 'inc', 'adm'].includes(tab)) switchTab(tab);
  if (tab === 'inc' && p.get('inc') && !tabOnly && typeof openIncident === 'function') openIncident(p.get('inc'));
  if (tab === 'dash' && p.get('osd') && p.get('osd') !== state.osdId) openOsd(p.get('osd'));
  if (tab === 'pivot') { if (p.get('pivot')) $('#pivotValue').value = p.get('pivot'); $('#pivotValue').focus(); }
  if (tabOnly) return;                     // API 키 입력 전: 탭만 맞춰 두고, 키 저장 후 다시 호출
  const t = p.get('time');
  if (t && [...$('#timePreset').options].some(o => o.value === t)) { $('#timePreset').value = t; $('#customTime').hidden = true; }
  if (p.get('pivot')) { runPivot(); return; }
  const i = p.get('template');
  if (i !== null && TEMPLATES[+i]) {
    $('#templateSel').value = String(+i);
    loadDefinition(TEMPLATES[+i]); state.savedId = null;
    if (p.get('run') !== '0') runCorrelate();
  }
}

/* ---------- 초기화 ---------- */
function init() {
  document.querySelectorAll('.tab').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));
  $('#osdClose').addEventListener('click', closeOsd);
  $('#osdReload').addEventListener('click', () => state.osdId && openOsd(state.osdId));
  $('#timePreset').addEventListener('change', () => { if (state.osdId && $('#timePreset').value !== 'custom') openOsd(state.osdId); });
  $('#timePreset').addEventListener('change', e => { $('#customTime').hidden = e.target.value !== 'custom'; });
  $('#keyBtn').addEventListener('click', openKeyDialog);
  $('#keySave').addEventListener('click', () => {
    clearSession(); state.apiKey = $('#keyInput').value.trim(); safeSet('apiKey', state.apiKey); updateKeyState();
    $('#keyDlg').close(); state.fieldCache = {}; loadSavedList();
    if (location.hash.length > 1) applyHash();
  });
  $('#loginBtn').addEventListener('click', doLogin);
  $('#loginPw').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); doLogin(); } });
  $('#logoutBtn').addEventListener('click', doLogout);
  $('#mode').addEventListener('change', e => setMode(e.target.value));
  $('#addQueryBtn').addEventListener('click', () => { state.queries.push(newQuery()); renderQueries(); });
  $('#runBtn').addEventListener('click', runCorrelate);
  $('#toRuleBtn').addEventListener('click', toRule);
  $('#saveBtn').addEventListener('click', saveSearch);
  $('#pivotBtn').addEventListener('click', () => runPivot());
  $('#pivotValue').addEventListener('keydown', e => { if (e.key === 'Enter') runPivot(); });

  const tsel = $('#templateSel');
  TEMPLATES.forEach((t, i) => tsel.append(h('option', { value: i }, t.name)));
  tsel.addEventListener('change', () => { if (tsel.value !== '') { loadDefinition(TEMPLATES[tsel.value]); state.savedId = null; } });

  $('#savedSel').addEventListener('change', e => {
    const x = state.savedList?.find(v => v.id === e.target.value);
    $('#deleteSavedBtn').disabled = !x;
    if (!x) return;
    state.savedId = x.id;
    loadDefinition(x.request);
    toast(`'${x.name}' 불러옴`);
  });
  $('#deleteSavedBtn').addEventListener('click', async () => {
    const id = $('#savedSel').value;
    const x = state.savedList?.find(v => v.id === id);
    if (!x || !confirm(`'${x.name}'을(를) 삭제할까요?`)) return;
    try { await api(`/correlate/saved/${id}`, undefined, 'DELETE'); state.savedId = null; await loadSavedList(); toast('삭제했습니다'); }
    catch (e) { toast(e.message, 4000); }
  });

  loadDefinition(TEMPLATES[0]);
  tsel.value = '0';
  updateKeyState();
  if (!state.key) openKeyDialog(); else loadSavedList();
  $('#dashSel').addEventListener('change', loadDashboard);
  $('#dashRefresh').addEventListener('click', loadDashboard);
  $('#timePreset').addEventListener('change', () => { if (!$('#tab-dash').hidden) loadDashboard(); });
  const t0 = safeGet('tab');
  switchTab(['pivot', 'dash', 'dev', 'det', 'inc'].includes(t0) ? t0 : 'corr');
  if (location.hash.length > 1) applyHash(!state.key);
  window.addEventListener('hashchange', () => applyHash(!state.key));
}

document.addEventListener('DOMContentLoaded', init);
