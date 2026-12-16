/* 탐지 · MITRE ATT&CK 화면 — 매트릭스(커버리지·경보 히트맵) / 탐지 룰(DET-001~025) / 경보
 * 의존: app.js 의 h(), $, api(), toast(), fmtTime(), fmtNum(), timeRange(), state
 */
const MT = { loaded: false, view: 'matrix', matrix: null, rules: [], sel: null, onlyCovered: false, q: '', alertSev: '' };
const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
const SEV_KO = { critical: '심각', high: '높음', medium: '중간', low: '낮음' };
const ST_KO = { open: '미처리', acknowledged: '확인', closed: '종결', false_positive: '오탐' };

function sevBadge(s) { return h('span', { class: `sev sev-${s || 'low'}` }, SEV_KO[s] || s || '-'); }
// MITRE Detection Strategy(DET####) 링크 — SOC 자체 룰 번호(DET-0xx)와는 무관한 MITRE 공식 ID
function stratLink(st) {
  return h('a', { href: st.url, target: '_blank', rel: 'noopener', class: 'tid strat', title: `MITRE Detection Strategy\n${st.name}` }, st.id);
}
function stratsOf(techs) {
  const m = MT.matrix?.detection_strategies || {}, seen = new Set(), out = [];
  for (const t of techs) for (const st of (m[t] || [])) if (!seen.has(st.id)) { seen.add(st.id); out.push(st); }
  return out;
}
async function copyText(t) {
  try { await navigator.clipboard.writeText(t); toast('복사했습니다'); } catch { toast('복사 실패 — 직접 선택해 복사하세요', 4000); }
}
function techLink(id) {
  return h('a', { href: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, target: '_blank', rel: 'noopener',
    class: 'tid', title: 'attack.mitre.org' }, id);
}

async function loadMitre() {
  const box = $('#mtBody');
  box.replaceChildren(h('p', { class: 'hint' }, '불러오는 중…'));
  try {
    const tf = timeRange().time_from;
    const [m, rules] = await Promise.all([api(`/mitre/matrix?time_from=${encodeURIComponent(tf)}`), api('/correlation/rules')]);
    MT.matrix = m; MT.rules = rules;
    renderMtSummary();
    renderMtView();
  } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}

function renderMtSummary() {
  const m = MT.matrix, s = m.summary;
  const det = MT.rules.filter(r => r.meta?.builtin_library);
  const active = det.filter(r => r.enabled && r.meta?.data_ready !== false).length;
  $('#mtSummary').replaceChildren(
    h('span', { class: 'chip', title: m.source }, `${m.name} v${m.version}`),
    h('span', { class: 'chip' }, `기법 ${fmtNum(s.techniques)}개 중 탐지 커버 ${s.covered}개`),
    h('span', { class: 'chip ok' }, `DET 룰 ${det.length}개 (활성 ${active})`),
    h('span', { class: 'chip' + (s.alerts ? ' warn' : '') }, `기간 내 경보 ${fmtNum(s.alerts)}건`),
  );
}

function renderMtView() {
  document.querySelectorAll('#mtViews .btn').forEach(b => b.classList.toggle('primary', b.dataset.v === MT.view));
  $('#mtMatrixOpts').hidden = MT.view !== 'matrix';
  if (MT.view === 'matrix') renderMatrix();
  else if (MT.view === 'rules') renderDetRules();
  else loadDetAlerts();
}

/* ───────── 매트릭스 ───────── */
function heat(c) {
  if (c.alerts) return 'alert';
  if (c.active_rules) return 'on';
  if (c.rules) return 'off';
  return '';
}

function renderMatrix() {
  const m = MT.matrix, q = MT.q.trim().toLowerCase();
  const cols = m.tactics.map(t => {
    const cells = t.techniques.filter(c => (!MT.onlyCovered || c.rules) &&
      (!q || c.id.toLowerCase().includes(q) || c.name.toLowerCase().includes(q) || (c.ko || '').includes(q)));
    return h('div', { class: 'mt-col' },
      h('div', { class: 'mt-th', title: t.desc_ko || '', onclick: () => showTactic(t) },
        h('div', { class: 'mt-tid' }, t.id),
        h('div', { class: 'mt-tname' }, t.name),
        h('div', { class: 'mt-tko' }, t.ko || ''),
        h('div', { class: 'mt-cov' }, `${t.covered}/${t.total}`, t.alerts ? h('b', { class: 'mt-al' }, ` · 경보 ${t.alerts}`) : '')),
      cells.map(c => h('div', {
        class: `mt-cell ${heat(c)}${MT.sel === c.id ? ' sel' : ''}`,
        title: `${c.id} ${c.name}${c.ko ? '\n' + c.ko : ''}${c.rules ? `\n탐지 룰 ${c.rules}개` : ''}${c.alerts ? `\n경보 ${c.alerts}건` : ''}`,
        onclick: () => showTechnique(c.id),
      },
        h('span', { class: 'mt-cid' }, c.id),
        h('span', { class: 'mt-cname' }, c.name),
        c.rules ? h('span', { class: 'mt-badge' }, c.rules) : '',
        c.alerts ? h('span', { class: 'mt-badge red' }, c.alerts) : '')));
  });
  $('#mtBody').replaceChildren(
    h('div', { class: 'mt-legend' },
      h('span', { class: 'mt-cell on lg' }, '탐지 룰 활성'), h('span', { class: 'mt-cell off lg' }, '룰 있음(비활성·데이터 대기)'),
      h('span', { class: 'mt-cell alert lg' }, '기간 내 경보 발생'), h('span', { class: 'mt-cell lg' }, '미적용'),
      h('span', { class: 'hint' }, m.note_ko)),
    h('div', { class: 'mt-wrap' }, h('div', { class: 'mt-grid' }, cols)));
}

function showTactic(t) {
  $('#mtDetail').hidden = false;
  $('#mtDetail').replaceChildren(
    h('div', { class: 'dev-head' }, h('h3', {}, `${t.id} ${t.name}`), h('button', { class: 'icon-btn', onclick: () => { $('#mtDetail').hidden = true; } }, '×')),
    h('p', {}, h('b', {}, t.ko || ''), ' — ', t.desc_ko || ''),
    h('p', { class: 'hint' }, `탐지 커버 ${t.covered} / ${t.total} 기법 · 기간 내 경보 ${t.alerts}건`),
    h('a', { href: t.url, target: '_blank', rel: 'noopener' }, 'attack.mitre.org 에서 보기 ↗'));
}

async function showTechnique(id) {
  MT.sel = id;
  if (MT.view === 'matrix') renderMatrix();
  const box = $('#mtDetail');
  box.hidden = false;
  box.replaceChildren(h('p', { class: 'hint' }, '불러오는 중…'));
  try {
    const d = await api(`/mitre/techniques/${encodeURIComponent(id)}?time_from=${encodeURIComponent(timeRange().time_from)}`);
    const covSubs = new Set(d.rules.flatMap(r => r.techniques));
    box.replaceChildren(
      h('div', { class: 'dev-head' },
        h('h3', {}, techLink(d.id), ' ', d.name),
        h('button', { class: 'icon-btn', onclick: () => { box.hidden = true; MT.sel = null; if (MT.view === 'matrix') renderMatrix(); } }, '×')),
      h('div', { class: 'chips' }, (d.tactics_detail || []).map(t => h('span', { class: 'chip' }, `${t.id} ${t.name}${t.ko ? ' · ' + t.ko : ''}`))),
      d.ko ? h('p', { class: 'mt-ko' }, d.ko) : h('p', { class: 'hint' }, '한글 요약 없음 (공식 영문 설명 참고)'),
      h('p', { class: 'hint' }, d.desc_en || ''),
      h('h4', {}, `탐지 룰 (${d.rules.length})`),
      d.rules.length ? h('table', { class: 'mini' }, h('tbody', {}, d.rules.map(r => h('tr', {},
        h('td', {}, h('b', {}, r.code)), h('td', {}, r.name), h('td', {}, sevBadge(r.severity)),
        h('td', {}, r.enabled ? (r.data_ready ? h('span', { class: 'chip ok' }, '활성') : h('span', { class: 'chip warn' }, '데이터 대기'))
          : h('span', { class: 'chip' }, '비활성')),
        h('td', { class: 'hint' }, r.data_note || ''))))) : h('p', { class: 'hint' }, '이 기법을 탐지하는 룰이 없습니다 (커버리지 공백).'),
      h('h4', {}, `MITRE 탐지 전략 (${(d.detection_strategies || []).length})`),
      (d.detection_strategies || []).length ? h('ul', { class: 'mt-subs' }, d.detection_strategies.map(st => h('li', {}, stratLink(st), ' ', st.name)))
        : h('p', { class: 'hint' }, '공식 Detection Strategy 없음'),
      d.alerts ? h('div', { id: 'mtTechAlerts' }, h('h4', {}, `기간 내 경보 (${d.alerts})`), h('p', { class: 'hint' }, '경보 불러오는 중…'))
        : h('p', { class: 'hint' }, '기간 내 경보 없음'),
      (d.subtechniques || []).length ? [h('h4', {}, `하위 기법 (${d.subtechniques.length})`),
        h('ul', { class: 'mt-subs' }, d.subtechniques.map(s => h('li', { class: covSubs.has(s.id) ? 'cov' : '' },
          techLink(s.id), ' ', s.name, s.ko ? h('span', { class: 'hint' }, ` — ${s.ko}`) : '', covSubs.has(s.id) ? ' ✔' : '')))] : '',
      h('p', { class: 'hint' }, `ATT&CK v${d.version} · `, h('a', { href: d.url, target: '_blank', rel: 'noopener' }, '공식 페이지 ↗')));
    box.classList.toggle('wide', !!d.alerts);
    if (d.alerts) loadTechAlerts(d.id);
  } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}

async function loadTechAlerts(tid) {
  const sec = $('#mtTechAlerts');
  if (!sec) return;
  try {
    const { time_from, time_to } = timeRange();
    const res = await api(`/correlation/alerts?technique=${encodeURIComponent(tid)}&time_from=${encodeURIComponent(time_from)}&time_to=${encodeURIComponent(time_to)}&size=50`);
    if (MT.sel !== tid) return;   // 그 사이 다른 기법 선택
    sec.replaceChildren(
      h('h4', {}, `기간 내 경보 (${fmtNum(res.total)})`),
      h('p', { class: 'hint' }, '경보를 클릭하면 경보 내용과 관련 로그를 표시합니다', res.total > 50 ? ' · 최근 50건' : ''),
      h('table', { class: 'mini det-tbl al-tbl' }, h('tbody', {}, res.alerts.flatMap(a => alertRow(a, true)))));
  } catch (e) { sec.replaceChildren(h('h4', {}, '기간 내 경보'), h('p', { class: 'err' }, e.message)); }
}

/* 경보 행 + 펼침 상세(경보 내용·근거 이벤트·관련 로그). compact: 기법 상세 패널용 */
function alertIds(a) {
  const te = a.threat?.technique || {}, sub = te.subtechnique || {};
  return [...(sub.id || []), ...(te.id || []).filter(t => !(sub.id || []).some(x => x.startsWith(t + '.')))];
}
function alertRow(a, compact) {
  const ncol = compact ? 3 : 6;
  const det = h('tr', { class: 'al-detail', hidden: true }, h('td', { colspan: ncol }));
  const toggle = e => {
    if (e.target.closest('select,a,button,option')) return;
    det.hidden = !det.hidden;
    tr.classList.toggle('open', !det.hidden);
    if (!det.hidden && !det.dataset.loaded) { det.dataset.loaded = '1'; showAlertDetail(a, det.firstChild); }
  };
  const tr = compact
    ? h('tr', { class: 'al-row', onclick: toggle, title: '클릭: 경보 내용·관련 로그' },
        h('td', { class: 'mono' }, fmtTime(a['@timestamp'])),
        h('td', {}, sevBadge(a.rule?.severity)),
        h('td', {}, h('b', {}, a.rule?.code || ''), ' ', a.rule?.name || '', h('div', { class: 'hint' }, a.message || ''),
          h('span', { class: 'chip' }, ST_KO[a.status || 'open'] || a.status)))
    : h('tr', { class: 'al-row', onclick: toggle, title: '클릭: 경보 내용·관련 로그' },
        h('td', { class: 'mono' }, h('span', { class: 'al-caret' }, '▸ '), fmtTime(a['@timestamp'])),
        h('td', {}, sevBadge(a.rule?.severity)),
        h('td', {}, h('b', {}, a.rule?.code || ''), ' ', a.rule?.name || ''),
        h('td', {}, a.message || ''),
        h('td', {}, alertIds(a).map(t => [techLink(t), ' ']), h('div', { class: 'hint' }, (a.threat?.tactic?.name || []).join(', '))),
        h('td', {}, h('select', { onchange: e => setAlertStatus(a, e.target.value) },
          Object.entries(ST_KO).map(([k, v]) => h('option', { value: k, selected: (a.status || 'open') === k }, v)))));
  return [tr, det];
}

function logSummary(src) {
  const g = (o, p) => p.split('.').reduce((x, k) => (x && typeof x === 'object' ? x[k] : undefined), o);
  const sip = g(src, 'source.ip'), dip = g(src, 'destination.ip');
  const sp = g(src, 'source.port'), dp = g(src, 'destination.port');
  const parts = [
    g(src, 'device.name') || g(src, 'observer.name') || g(src, 'host.name'),
    g(src, 'event.code') || g(src, 'event.action'),
    sip || dip ? `${sip || '-'}${sp != null ? ':' + sp : ''} → ${dip || '-'}${dp != null ? ':' + dp : ''}` : null,
    g(src, 'user.name') ? `user=${g(src, 'user.name')}` : null,
    g(src, 'siem.action') || null,
    String(g(src, 'message') || '').slice(0, 160),
  ];
  return parts.filter(Boolean).join(' · ');
}
function toEvents(list) {
  return list.map(x => ({ time: x.source?.['@timestamp'], index: x.index, source: x.source,
    summary: logSummary(x.source || {}), matched_fields: [x.source?.siem?.log_type || x.source?.event?.dataset || ''] }));
}

async function showAlertDetail(a, cell) {
  cell.replaceChildren(h('p', { class: 'hint' }, '관련 로그 불러오는 중…'));
  try {
    const d = await api(`/correlation/alerts/${encodeURIComponent(a.id)}/logs`);
    const al = d.alert, m = al.match || {}, gf = al.group?.fields || {}, rel = d.related || {};
    const hl = Object.values(gf).map(String);
    cell.replaceChildren(h('div', { class: 'al-box' },
      h('div', { class: 'chips' },
        sevBadge(al.rule?.severity),
        h('span', { class: 'chip' }, `${al.rule?.code || ''} ${al.rule?.name || ''}`.trim()),
        h('span', { class: 'chip' }, `상태 ${ST_KO[al.status || 'open'] || al.status}`),
        m.count != null ? h('span', { class: 'chip' }, `매치 ${fmtNum(m.count)}건${m.distinct_count != null ? ` · 고유 ${fmtNum(m.distinct_count)}` : ''}`) : '',
        m.first_seen ? h('span', { class: 'chip' }, `탐지 구간 ${fmtTime(m.first_seen)} ~ ${fmtTime(m.last_seen)}`) : ''),
      h('p', {}, al.message || ''),
      Object.keys(gf).length ? h('div', { class: 'chips' }, h('span', { class: 'hint' }, '그룹 키 (클릭 → 피벗 검색)'),
        Object.entries(gf).map(([k, v]) => h('a', { class: 'chip accent', href: '#', onclick: e => { e.preventDefault(); pivotTo(String(v)); } }, `${k}=${v}`))) : '',
      (al.match?.steps || []).length ? h('ol', { class: 'mt-subs' }, al.match.steps.map(st => h('li', {}, `${st.name} · ${fmtTime(st.at)}`))) : '',
      h('h4', {}, `근거 이벤트 (${d.evidence.length})`),
      d.evidence.length ? eventList(toEvents(d.evidence), null, hl)
        : h('p', { class: 'hint' }, '근거 이벤트 없음 (보존 기간 경과로 삭제되었거나 외부 경보)'),
      h('h4', {}, `관련 로그 (${rel.available ? `${fmtNum(rel.logs.length)} / 전체 ${fmtNum(rel.total)}건` : '-'})`),
      rel.available ? [
        h('p', { class: 'hint' }, rel.note ? `${rel.note} · ` : '', `룰 검색 조건 + 그룹 키 + 탐지 구간으로 재검색 · 인덱스 ${rel.index} · 행 클릭: 원본 JSON (값 클릭 → 피벗)`),
        eventList(toEvents(rel.logs), null, hl)]
        : h('p', { class: 'hint' }, rel.reason || '관련 로그 없음'),
      h('details', {}, h('summary', { class: 'hint' }, '경보 원본 JSON'), jsonView(al, hl))));
  } catch (e) { cell.replaceChildren(h('p', { class: 'err' }, e.message)); }
}

/* ───────── 탐지 룰 ───────── */
function renderDetRules() {
  const rules = [...MT.rules].sort((a, b) => (a.meta?.code || 'zz' + a.name).localeCompare(b.meta?.code || 'zz' + b.name));
  const rows = rules.map(r => {
    const m = r.meta || {}, st = r.state || {};
    const techs = (r.threat?.techniques || []).map(t => t.id);
    const tacs = (r.threat?.tactics || []).map(t => t.id);
    return h('tr', { class: r.enabled ? '' : 'muted' },
      h('td', {}, h('b', {}, m.code || '-')),
      h('td', {}, h('div', {}, r.name), h('div', { class: 'hint' }, r.description || '')),
      h('td', {}, sevBadge(r.severity)),
      h('td', { class: 'mono' }, tacs.join(' ')),
      h('td', {}, techs.map(t => [techLink(t), ' '])),
      h('td', {}, stratsOf(techs).map(st => [stratLink(st), ' '])),
      h('td', {}, m.engine || r.type, h('div', { class: 'hint' }, r.type)),
      h('td', {}, m.data_ready === false ? h('span', { class: 'chip warn', title: m.data_note || '' }, '데이터 대기')
        : h('span', { class: 'chip ok', title: m.data_note || '' }, m.status || 'test'),
        m.data_note ? h('div', { class: 'hint' }, m.data_note) : ''),
      h('td', {}, h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: r.enabled, onchange: e => toggleRule(r, e.target.checked) }), '사용')),
      h('td', { class: 'hint' }, st.last_run_at ? `${fmtTime(st.last_run_at)} · ${st.last_status || ''}` : '-',
        st.last_status === 'error' ? h('div', { class: 'err' }, st.last_error || '') :
          h('div', {}, `매치 ${st.last_match_count ?? 0} / 경보 ${st.last_alert_count ?? 0}`)),
      h('td', {},
        h('button', { class: 'btn small', onclick: () => showRuleSearch(r) }, '검색문'),
        h('button', { class: 'btn small', onclick: () => testRule(r) }, '시험'),
        h('button', { class: 'btn small', onclick: () => runRule(r) }, '실행'),
        m.builtin_library ? h('button', { class: 'btn small ghost', title: '내장 정의로 복원', onclick: () => resetRule(r) }, '복원') : ''));
  });
  $('#mtBody').replaceChildren(
    h('p', { class: 'hint' }, '설계서 11.5 탐지 시나리오(DET-001~025)를 상관분석 엔진에 등록했습니다. 임계치는 초기값([가정])이며 2주 기준선 측정 후 조정합니다. ',
      '데이터 대기 룰은 필요한 로그(GeoIP·TI·DNS·VPN 등) 수집 후 활성화하세요.'),
    h('p', { class: 'hint note-id' }, h('b', {}, 'ID 구분: '), 'DET-0xx 는 SOC 자체 탐지 룰 번호이고, ', h('b', {}, 'MITRE 탐지 전략'),
      ' 열의 DET#### 는 MITRE ATT&CK 공식 Detection Strategy ID 입니다 (번호가 비슷해도 서로 무관 — 예: DET-021 신규 계정 생성 ↔ DET0447·DET0003, MITRE DET0021 은 T1489 Service Stop). ',
      MT.matrix?.detection_strategies_note || ''),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['SOC 룰 ID', '이름 / 설명', '위험도', '전술', '기법', 'MITRE 탐지 전략', '엔진', '상태', '사용', '최근 실행', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, rows))),
    h('div', { id: 'mtTest' }));
}

async function showRuleSearch(r) {
  const box = $('#mtTest');
  box.replaceChildren(h('p', { class: 'hint' }, `${r.meta?.code || r.name} 검색문 불러오는 중…`));
  try {
    const q = await api(`/correlation/rules/${r.id}/search`);
    const strat = q.detection_strategies || [];
    box.replaceChildren(h('div', { class: 'card rule-search' },
      h('div', { class: 'dev-head' }, h('h4', {}, `${r.meta?.code || ''} ${r.name} — 검색문`),
        h('button', { class: 'icon-btn', onclick: () => box.replaceChildren() }, '×')),
      h('table', { class: 'mini' }, h('tbody', {},
        h('tr', {}, h('th', {}, '대상 인덱스'), h('td', { class: 'mono' }, q.index)),
        h('tr', {}, h('th', {}, '집계 기준'), h('td', { class: 'mono' }, (q.group_by || []).join(' + ') || '-')),
        h('tr', {}, h('th', {}, '실행 주기'), h('td', {}, `${r.interval_seconds}초마다 · 판정 구간 ${r.window_minutes}분 · 같은 키 재경보 억제 ${r.suppress_minutes}분`)),
        h('tr', {}, h('th', {}, 'MITRE 기법 → 탐지 전략'), h('td', {}, strat.length ? strat.map(x => h('div', {}, techLink(x.technique), ' → ',
          x.strategies.length ? x.strategies.map(st => [stratLink(st), ' ', h('span', { class: 'hint' }, st.name), ' ']) : h('span', { class: 'hint' }, '공식 전략 없음'))) : '-')))),
      q.note ? h('p', { class: 'hint' }, q.note) : '',
      (q.searches || []).map(s => h('div', { class: 'rs-step' },
        h('div', { class: 'rs-head' }, h('b', {}, s.label), h('span', { class: 'spacer' }),
          h('button', { class: 'btn small', onclick: () => copyText(s.devtools) }, 'Dev Tools 형식 복사')),
        s.query_string ? h('div', {}, h('span', { class: 'hint' }, '조건 (query_string): '), h('code', { class: 'mono' }, s.query_string)) : '',
        h('pre', { class: 'codebox' }, s.devtools))),
      h('p', { class: 'hint' }, '시간 범위는 상대 표현(now-N분)입니다. OpenSearch Dashboards › Dev Tools 에 붙여 넣으면 그대로 실행됩니다 (근거 이벤트 수집용 top_hits 는 생략).')));
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}

async function toggleRule(r, on) {
  try { await api(`/correlation/rules/${r.id}/enabled?enabled=${on}`, undefined, 'PATCH'); r.enabled = on; toast(`${r.meta?.code || r.name} ${on ? '사용' : '중지'}`); renderMtSummary(); }
  catch (e) { toast(e.message, 4000); }
}
async function testRule(r) {
  const box = $('#mtTest');
  box.replaceChildren(h('p', { class: 'hint' }, `${r.meta?.code || r.name} 시험 실행 중… (최근 60분, 경보 미생성)`));
  try {
    const res = await api(`/correlation/rules/${r.id}/test?lookback_minutes=60`, {});
    box.replaceChildren(h('div', { class: 'card' },
      h('h4', {}, `${r.meta?.code || ''} ${r.name} — 매치 ${res.matches.length}건 (${res.took_ms}ms, ${res.lookback_minutes}분)`),
      res.matches.length ? h('table', { class: 'mini' }, h('tbody', {}, res.matches.slice(0, 50).map(m => h('tr', {},
        h('td', { class: 'mono' }, Object.entries(m.group_fields).map(([k, v]) => `${k}=${v}`).join(', ')),
        h('td', {}, m.distinct_count != null ? `고유 ${m.distinct_count}` : m.sum_value != null ? `합계 ${fmtNum(m.sum_value)}` : `${m.count}건`),
        h('td', { class: 'hint' }, m.detail?.summary || ''),
        h('td', { class: 'hint' }, `${fmtTime(m.first_seen)} ~ ${fmtTime(m.last_seen)}`))))) : h('p', { class: 'hint' }, '조건을 만족하는 이벤트가 없습니다.')));
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}
async function runRule(r) {
  try { const st = await api(`/correlation/rules/${r.id}/run`, {}); toast(`${r.meta?.code || r.name}: 매치 ${st.last_match_count ?? 0}, 경보 ${st.last_alert_count ?? 0}`, 4000); r.state = st; renderDetRules(); }
  catch (e) { toast(e.message, 4000); }
}
async function resetRule(r) {
  if (!confirm(`${r.meta?.code} 를 내장 기본 정의로 복원할까요? (임계치 등 수정 내용이 사라집니다)`)) return;
  try { await api(`/correlation/library/${encodeURIComponent(r.id)}/reset`, {}); toast('복원했습니다'); await loadMitre(); }
  catch (e) { toast(e.message, 4000); }
}

/* ───────── 경보 ───────── */
async function loadDetAlerts() {
  const box = $('#mtBody');
  box.replaceChildren(h('p', { class: 'hint' }, '불러오는 중…'));
  try {
    const { time_from, time_to } = timeRange();
    const st = $('#mtAlertStatus')?.value || '';
    const sv = MT.alertSev;
    const res = await api(`/correlation/alerts?time_from=${encodeURIComponent(time_from)}&time_to=${encodeURIComponent(time_to)}&size=200${st ? '&status=' + st : ''}${sv ? '&severity=' + sv : ''}`);
    const sum = res.summary || {};
    const all = Object.values(sum.by_severity || {}).reduce((x, y) => x + y, 0);
    const pick = k => { MT.alertSev = MT.alertSev === k ? '' : k; loadDetAlerts(); };
    box.replaceChildren(
      h('div', { class: 'toolbar' },
        h('label', {}, '상태', h('select', { id: 'mtAlertStatus', onchange: loadDetAlerts },
          h('option', { value: '' }, '전체'), Object.entries(ST_KO).map(([k, v]) => h('option', { value: k, selected: k === st }, v)))),
        h('span', { class: 'chips', title: '위험도를 클릭하면 해당 위험도 경보만 표시 (다시 클릭하면 해제)' },
          h('button', { class: 'sev sev-btn sev-all' + (sv ? '' : ' on'), onclick: () => pick('') }, `전체 ${fmtNum(all)}`),
          Object.entries(sum.by_severity || {}).sort((a, b) => (SEV_ORDER[b[0]] || 0) - (SEV_ORDER[a[0]] || 0))
            .map(([k, v]) => h('button', { class: `sev sev-${k} sev-btn${sv === k ? ' on' : sv ? ' dim' : ''}`, onclick: () => pick(k) },
              `${SEV_KO[k] || k} ${fmtNum(v)}`)),
          sv && !(sum.by_severity || {})[sv] ? h('button', { class: `sev sev-${sv} sev-btn on`, onclick: () => pick(sv) }, `${SEV_KO[sv] || sv} 0`) : ''),
        h('span', { class: 'hint' }, `${sv ? `위험도 '${SEV_KO[sv] || sv}' ` : ''}총 ${fmtNum(res.total)}건 (최대 200건 표시) · 행 클릭: 경보 내용·관련 로그`)),
      h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl al-tbl' },
        h('thead', {}, h('tr', {}, ['시각', '위험도', '룰', '내용', 'MITRE', '상태'].map(t => h('th', {}, t)))),
        h('tbody', {}, res.alerts.length ? res.alerts.flatMap(a => alertRow(a, false))
          : h('tr', {}, h('td', { colspan: 6, class: 'hint' }, '조건에 맞는 경보가 없습니다'))))));
  } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}
async function setAlertStatus(a, status) {
  try { await api(`/correlation/alerts/${a.id}`, { status }, 'PATCH'); toast(`상태: ${ST_KO[status]}`); }
  catch (e) { toast(e.message, 4000); }
}

function initMitre() {
  document.querySelectorAll('#mtViews .btn').forEach(b => b.addEventListener('click', () => { MT.view = b.dataset.v; renderMtView(); }));
  $('#mtReload').addEventListener('click', loadMitre);
  $('#mtOnlyCov').addEventListener('change', e => { MT.onlyCovered = e.target.checked; renderMatrix(); });
  $('#mtSearch').addEventListener('input', e => { MT.q = e.target.value; renderMatrix(); });
  $('#timePreset').addEventListener('change', () => { if (!$('#tab-det').hidden) loadMitre(); });
}
document.addEventListener('DOMContentLoaded', initMitre);
