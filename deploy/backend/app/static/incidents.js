/* 사고 대응 화면 — 설계서 14장 (사고 티켓 · 상태 전이 · 담당자 · 알림 채널 · 억제 규칙 · 일일 보고)
 * 의존: app.js 의 h(), $, api(), toast(), fmtTime(), fmtNum(), state, safeGet/safeSet
 */
const INC = { loaded: false, view: 'list', list: [], analysts: [], sel: null, detail: null, filter: { open: true, prio: '', q: '' } };
const ST_LABEL = { NEW: '신규', ASSIGNED: '할당', INVESTIGATING: '분석 중', FALSE_POSITIVE: '오탐', CONTAINMENT: '격리',
  ERADICATION: '제거', RECOVERY: '복구', RESOLVED: '조치 완료', CLOSED: '종결' };
const FIELD_LABEL = { note: '분석 메모 / 조치 내역', assignee_id: '담당자', root_cause: '근본 원인', resolution: '결과 요약 (조치 결과)', approver: '승인자' };

function prioBadge(p) { return h('span', { class: `prio prio-${(p || 'P4').toLowerCase()}` }, p || '-'); }
function incBadge(s) { return h('span', { class: `ist ist-${(s || '').toLowerCase()}` }, ST_LABEL[s] || s); }
function dueText(due, done) {
  if (done || !due) return h('span', { class: 'hint' }, '-');
  const m = Math.round((new Date(due) - Date.now()) / 60000);
  if (m < 0) return h('span', { class: 'due over' }, `${-m}분 초과`);
  return h('span', { class: 'due' }, m >= 120 ? `${Math.round(m / 60)}시간 남음` : `${m}분 남음`);
}

async function loadIncidents() {
  try {
    INC.analysts = await api('/soc/analysts');
    renderActorSel();
    renderIncView();
  } catch (e) { $('#incBody').replaceChildren(h('p', { class: 'err' }, e.message)); }
}

function renderActorSel() {
  const sel = $('#incActor'), cur = safeGet('actor') || '';
  sel.replaceChildren(h('option', { value: '' }, '— 작업자 선택 —'),
    INC.analysts.filter(a => a.active).map(a => h('option', { value: a.username, selected: a.username === cur }, `${a.display} (${a.role})`)));
}

function renderIncView() {
  document.querySelectorAll('#incViews .btn').forEach(b => b.classList.toggle('primary', b.dataset.v === INC.view));
  $('#incDetail').hidden = INC.view !== 'list' || !INC.sel;
  Promise.resolve(({ list: renderIncList, analysts: renderAnalysts, channels: renderChannels, sup: renderSuppressions, report: renderDaily })[INC.view]())
    .catch(e => $('#incBody').replaceChildren(h('p', { class: 'err' }, e.message)));
}

/* ───────── 사고 목록 ───────── */
async function renderIncList() {
  const f = INC.filter;
  const qs = new URLSearchParams({ limit: 300 });
  if (f.open) qs.set('open_only', 'true');
  if (f.prio) qs.set('priority', f.prio);
  if (f.q) qs.set('q', f.q);
  const box = $('#incBody');
  try {
    const res = await api('/incidents?' + qs);
    INC.list = res.incidents;
    const s = res.summary;
    box.replaceChildren(
      h('div', { class: 'toolbar' },
        h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: f.open, onchange: e => { f.open = e.target.checked; renderIncList(); } }), '진행 중만'),
        h('select', { onchange: e => { f.prio = e.target.value; renderIncList(); } },
          h('option', { value: '' }, '우선순위 전체'), ['P1', 'P2', 'P3', 'P4'].map(p => h('option', { value: p, selected: f.prio === p }, p))),
        h('input', { type: 'search', placeholder: '번호·제목·엔티티(ip:1.2.3.4)', value: f.q,
          onkeydown: e => { if (e.key === 'Enter') { f.q = e.target.value.trim(); renderIncList(); } } }),
        h('span', { class: 'chips' },
          ['P1', 'P2', 'P3', 'P4'].map(p => h('span', { class: `prio prio-${p.toLowerCase()}` }, `${p} ${s.by_priority_open[p] || 0}`)),
          h('span', { class: 'chip' + (s.ack_overdue ? ' warn' : '') }, `확인 기한 초과 ${s.ack_overdue}`),
          h('span', { class: 'chip' + (s.resolve_overdue ? ' warn' : '') }, `조치 기한 초과 ${s.resolve_overdue}`))),
      h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl inc-tbl' },
        h('thead', {}, h('tr', {}, ['번호', '우선', '제목', '상태', '담당', '경보', 'MITRE', '최종 탐지', '확인 기한', '조치 기한'].map(t => h('th', {}, t)))),
        h('tbody', {}, INC.list.map(i => h('tr', { class: INC.sel === i.incident_no ? 'sel' : '', onclick: () => openIncident(i.incident_no) },
          h('td', { class: 'mono' }, i.incident_no), h('td', {}, prioBadge(i.priority), h('div', { class: 'hint' }, i.priority_score)),
          h('td', {}, i.title, i.escalation_level ? h('span', { class: 'chip warn' }, `에스컬레이션 ${i.escalation_level}`) : ''),
          h('td', {}, incBadge(i.status)), h('td', {}, i.assignee || h('span', { class: 'hint' }, '미할당')),
          h('td', {}, i.alert_count), h('td', { class: 'mono' }, (i.techniques || []).slice(0, 4).join(' ')),
          h('td', { class: 'mono' }, fmtTime(i.last_seen)),
          h('td', {}, dueText(i.ack_due, i.acknowledged_at)), h('td', {}, dueText(i.resolve_due, i.resolved_at))))))),
      INC.list.length ? '' : h('p', { class: 'hint' }, '해당 사고가 없습니다.'));
  } catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}

async function openIncident(no) {
  INC.sel = no;
  if (INC.view !== 'list') { INC.view = 'list'; renderIncView(); }
  document.querySelectorAll('.inc-tbl tbody tr').forEach(tr => tr.classList.toggle('sel', tr.firstChild?.textContent === no));
  const box = $('#incDetail');
  box.hidden = false;
  box.replaceChildren(h('p', { class: 'hint' }, '불러오는 중…'));
  try { INC.detail = await api(`/incidents/${encodeURIComponent(no)}`); renderIncDetail(); }
  catch (e) { box.replaceChildren(h('p', { class: 'err' }, e.message)); }
}

function renderIncDetail() {
  const d = INC.detail, box = $('#incDetail');
  const selAlerts = new Set();
  box.replaceChildren(
    h('div', { class: 'dev-head' }, h('h3', {}, d.incident_no, ' ', prioBadge(d.priority), ' ', incBadge(d.status)),
      h('button', { class: 'icon-btn', onclick: () => { box.hidden = true; INC.sel = null; } }, '×')),
    h('p', { class: 'inc-title' }, d.title),
    h('table', { class: 'mini kv' }, h('tbody', {},
      [['점수', `${d.priority_score} (${d.severity || '-'})`], ['담당', d.assignee || '미할당'],
       ['확인 기한', [fmtTime(d.ack_due), ' ', dueText(d.ack_due, d.acknowledged_at)]],
       ['조치 기한', [fmtTime(d.resolve_due), ' ', dueText(d.resolve_due, d.resolved_at)]],
       ['최초 / 최종', `${fmtTime(d.first_seen)} / ${fmtTime(d.last_seen)}`],
       ['MITRE', [(d.techniques || []).map(t => [techLinkInc(t), ' ']), h('div', { class: 'hint' }, (d.tactics || []).join(' '))]],
       ['엔티티', h('span', { class: 'chips' }, (d.entities || []).map(e => h('span', { class: 'chip', title: '피벗 검색', style: 'cursor:pointer',
         onclick: () => { if (typeof pivotTo === 'function') pivotTo(e.split(':').slice(1).join(':')); } }, e)))],
       d.root_cause ? ['근본 원인', d.root_cause] : null, d.resolution ? ['조치 결과', d.resolution] : null,
       d.approver ? ['승인자', d.approver] : null].filter(Boolean).map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', {}, v))))),
    h('h4', {}, '상태 전이'),
    h('div', { class: 'chips' }, d.transitions.length ? d.transitions.map(t => h('button', { class: 'btn small', onclick: () => transForm(t) }, `→ ${ST_LABEL[t]}`))
      : h('span', { class: 'hint' }, '가능한 전이 없음')),
    h('div', { id: 'incForm' }),
    h('div', { class: 'inc-actions' },
      h('select', { id: 'incAssignSel' }, h('option', { value: '' }, '담당자 변경…'),
        INC.analysts.filter(a => a.active).map(a => h('option', { value: a.id }, `${a.display} (${a.role}, 진행 ${a.open_incidents}${a.working_now ? '' : ', 비근무'})`))),
      h('button', { class: 'btn small', onclick: doAssign }, '지정'),
      h('button', { class: 'btn small ghost', onclick: () => openReport(d.incident_no) }, '보고서'),
      h('button', { class: 'btn small ghost', onclick: async () => { try { const r = await api(`/incidents/${d.incident_no}/notify`, {}); toast(`알림 ${r.length}건: ${r.map(x => x.channel + ' ' + x.status).join(', ') || '대상 채널 없음'}`, 4000); } catch (e) { toast(e.message, 4000); } } }, '알림 재발송')),
    h('div', { class: 'inc-note' },
      h('textarea', { id: 'incNote', rows: 2, placeholder: '분석 메모 추가' }),
      h('button', { class: 'btn small', onclick: doNote }, '메모 기록')),
    h('h4', {}, `관련 경보 (${d.alerts.length})`),
    h('table', { class: 'mini' }, h('tbody', {}, d.alerts.map(a => h('tr', {},
      h('td', {}, h('input', { type: 'checkbox', onchange: e => e.target.checked ? selAlerts.add(a.id) : selAlerts.delete(a.id) })),
      h('td', {}, prioBadge(a.priority)), h('td', {}, h('b', {}, a.rule_code || ''), ' ', a.rule_name,
        h('div', { class: 'hint' }, a.message || ''),
        h('div', { class: 'hint' }, `점수 ${a.priority_score} = 위험도 ${a.score_factors?.severity_score} × 자산 ${a.score_factors?.asset_weight} × 상황 ${a.score_factors?.context_weight}`
          + ((a.score_factors?.context || []).length ? ` (${a.score_factors.context.join(', ')})` : ''))),
      h('td', {}, a.occurrence_count > 1 ? `×${a.occurrence_count}` : ''))))),
    h('div', { class: 'inc-actions' },
      h('button', { class: 'btn small ghost', onclick: () => doSplit([...selAlerts]) }, '선택 경보 분리'),
      h('input', { id: 'incMergeNo', placeholder: '병합할 사고 번호 (INC-…)', style: 'width:190px' }),
      h('button', { class: 'btn small ghost', onclick: doMerge }, '이 사고로 병합')),
    h('h4', {}, '타임라인'),
    h('ul', { class: 'inc-tl' }, d.timeline.map(t => h('li', { class: `tl-${t.type}` },
      h('span', { class: 'mono hint' }, fmtTime(t.at)), ' ', h('b', {}, t.title), t.detail ? h('div', { class: 'hint' }, t.detail) : ''))));
}

function techLinkInc(id) {
  return h('a', { href: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`, target: '_blank', rel: 'noopener', class: 'tid' }, id);
}

function transForm(to) {
  const d = INC.detail, req = d.required[to] || [];
  const fields = [...new Set(['note', ...req])];
  const inp = {};
  const rows = fields.map(f => {
    let el;
    if (f === 'assignee_id') el = h('select', {}, INC.analysts.filter(a => a.active).map(a => h('option', { value: a.id }, a.display)));
    else if (f === 'approver') el = h('input', { value: (INC.analysts.find(a => a.username === safeGet('actor')) || {}).display || '' });
    else el = h('textarea', { rows: 2 });
    inp[f] = el;
    return h('label', { class: 'inc-field' }, `${FIELD_LABEL[f] || f}${req.includes(f) ? ' *' : ''}`, el);
  });
  let sup = null;
  if (to === 'FALSE_POSITIVE') {
    const ents = (d.entities || []);
    sup = { on: h('input', { type: 'checkbox' }), field: h('select', {}, ents.map(e => {
      const [k, ...v] = e.split(':'); const fld = { ip: 'source.ip', host: 'host.name', user: 'user.name', device: 'device.name' }[k] || k;
      return h('option', { value: `${fld}|${v.join(':')}` }, `${fld} = ${v.join(':')}`);
    })), days: h('input', { type: 'number', value: 30, min: 1 }) };
    rows.push(h('div', { class: 'inc-field' }, h('label', { class: 'chk' }, sup.on, '억제 규칙 등록 (동일 룰·값 재경보 방지)'), sup.field,
      h('label', {}, '만료(일)', sup.days)));
  }
  $('#incForm').replaceChildren(h('div', { class: 'card inc-form' }, h('b', {}, `${ST_LABEL[d.status]} → ${ST_LABEL[to]}`), rows,
    h('div', {}, h('button', { class: 'btn primary small', onclick: async () => {
      const body = { to };
      for (const [k, el] of Object.entries(inp)) { const v = el.value.trim(); if (v) body[k] = k === 'assignee_id' ? +v : v; }
      if (sup?.on.checked && sup.field.value) { const [field, value] = sup.field.value.split('|'); body.suppress = { field, value, expires_days: +sup.days.value || 30 }; }
      try { INC.detail = await api(`/incidents/${d.incident_no}/transition`, body); toast(`${ST_LABEL[to]} 처리`); renderIncDetail(); renderIncList(); }
      catch (e) { toast(e.message, 5000); }
    } }, '적용'), ' ', h('button', { class: 'btn small ghost', onclick: () => $('#incForm').replaceChildren() }, '취소'))));
}

async function doAssign() {
  const v = $('#incAssignSel').value; if (!v) return;
  try { INC.detail = await api(`/incidents/${INC.detail.incident_no}/assign`, { analyst_id: +v }); toast('담당자 지정'); renderIncDetail(); renderIncList(); }
  catch (e) { toast(e.message, 4000); }
}
async function doNote() {
  const v = $('#incNote').value.trim(); if (!v) return;
  try { INC.detail = await api(`/incidents/${INC.detail.incident_no}/notes`, { note: v }); renderIncDetail(); }
  catch (e) { toast(e.message, 4000); }
}
async function doSplit(ids) {
  if (!ids.length) { toast('분리할 경보를 선택하세요'); return; }
  try { const r = await api(`/incidents/${INC.detail.incident_no}/split`, { alert_ids: ids }); toast(`${r.incident_no} 로 분리`); renderIncList(); openIncident(r.incident_no); }
  catch (e) { toast(e.message, 4000); }
}
async function doMerge() {
  const v = $('#incMergeNo').value.trim(); if (!v) return;
  if (!confirm(`${v} 를 ${INC.detail.incident_no} 로 병합할까요? (${v} 는 종결)`)) return;
  try { INC.detail = await api(`/incidents/${INC.detail.incident_no}/merge`, { from_incident: v }); toast('병합'); renderIncDetail(); renderIncList(); }
  catch (e) { toast(e.message, 4000); }
}
async function openReport(no) {
  try {
    const r = await fetch(`${API}/incidents/${encodeURIComponent(no)}/report`, { headers: authHeaders() });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const url = URL.createObjectURL(new Blob([await r.text()], { type: 'text/html' }));
    window.open(url, '_blank', 'noopener');
  } catch (e) { toast(e.message, 4000); }
}

/* ───────── 담당자 ───────── */
async function renderAnalysts() {
  INC.analysts = await api('/soc/analysts');
  const f = { username: h('input', { placeholder: 'username (영문)' }), display: h('input', { placeholder: '표시 이름' }),
    role: h('select', {}, ['analyst', 'lead', 'manager'].map(r => h('option', { value: r }, r))),
    skills: h('input', { placeholder: 'network,server,web' }) };
  $('#incBody').replaceChildren(
    h('p', { class: 'hint' }, '자동 할당: 근무 중(근무조 또는 근무 플래그) analyst 중 전문분야 일치 → 진행 티켓 적은 순. 확인 기한 초과 시 lead → manager 로 에스컬레이션.'),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['이름', '계정', '역할', '전문분야', '근무', '진행 티켓', '활성'].map(t => h('th', {}, t)))),
      h('tbody', {}, INC.analysts.map(a => h('tr', {},
        h('td', {}, a.display), h('td', { class: 'mono' }, a.username), h('td', {}, a.role), h('td', {}, (a.skills || []).join(', ')),
        h('td', {}, h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: a.on_duty, onchange: async e => {
          try { await api(`/soc/analysts/${a.id}?on_duty=${e.target.checked}`, undefined, 'PATCH'); renderAnalysts(); } catch (er) { toast(er.message); } } }),
          a.working_now ? '근무 중' : '비근무')),
        h('td', {}, a.open_incidents),
        h('td', {}, h('input', { type: 'checkbox', checked: a.active, onchange: async e => {
          try { await api(`/soc/analysts/${a.id}?active=${e.target.checked}`, undefined, 'PATCH'); renderAnalysts(); } catch (er) { toast(er.message); } } }))))))),
    h('div', { class: 'card inc-form' }, h('b', {}, '담당자 추가'), f.username, f.display, f.role, f.skills,
      h('button', { class: 'btn small primary', onclick: async () => {
        try { await api('/soc/analysts', { username: f.username.value.trim(), display: f.display.value.trim(), role: f.role.value,
          skills: f.skills.value.split(',').map(x => x.trim()).filter(Boolean) }); toast('추가'); renderAnalysts(); renderActorSel(); }
        catch (e) { toast(e.message, 4000); } } }, '추가')));
}

/* ───────── 알림 채널 ───────── */
async function renderChannels() {
  const [chs, logs] = await Promise.all([api('/soc/channels'), api('/soc/notifications?limit=30')]);
  const f = { name: h('input', { placeholder: '이름' }), type: h('select', {}, ['webhook', 'slack', 'teams', 'email'].map(t => h('option', { value: t }, t))),
    target: h('input', { placeholder: 'Webhook URL 또는 수신자 이메일', style: 'width:340px' }),
    min: h('select', {}, ['P1', 'P2', 'P3', 'P4'].map(p => h('option', { value: p, selected: p === 'P2' }, `${p} 이상`))) };
  $('#incBody').replaceChildren(
    h('p', { class: 'hint' }, '설계서 14.2: 탐지 엔진 → SOC API 단일 진입점, 우선순위별 채널 선택 (P1: 메신저+메일, P2: 메신저, P3~4: 대시보드). Webhook URL·헤더는 조회 시 마스킹됩니다.'),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['이름', '유형', '대상', '발송 기준', '성공/실패', '사용', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, chs.map(c => h('tr', {},
        h('td', {}, c.name), h('td', {}, c.type), h('td', { class: 'mono' }, c.target, Object.keys(c.headers || {}).length ? h('div', { class: 'hint' }, `헤더: ${Object.keys(c.headers).join(', ')}`) : ''),
        h('td', {}, `${c.min_priority} 이상`), h('td', {}, `${c.sent} / ${c.failed}`),
        h('td', {}, h('input', { type: 'checkbox', checked: c.enabled, onchange: async e => { try { await api(`/soc/channels/${c.id}?enabled=${e.target.checked}`, undefined, 'PATCH'); } catch (er) { toast(er.message); } } })),
        h('td', {}, h('button', { class: 'btn small', onclick: async () => { try { const r = await api(`/soc/channels/${c.id}/test`, {}); toast(`시험 발송: ${r.status}${r.error ? ' — ' + r.error : ''}`, 5000); renderChannels(); } catch (e) { toast(e.message, 4000); } } }, '시험'),
          h('button', { class: 'btn small ghost', onclick: async () => { if (!confirm(`${c.name} 채널을 삭제할까요?`)) return; await api(`/soc/channels/${c.id}`, undefined, 'DELETE'); renderChannels(); } }, '삭제'))))))),
    h('div', { class: 'card inc-form' }, h('b', {}, '채널 추가'), f.name, f.type, f.target, f.min,
      h('button', { class: 'btn small primary', onclick: async () => {
        try { await api('/soc/channels', { name: f.name.value.trim(), type: f.type.value, target: f.target.value.trim(), min_priority: f.min.value }); toast('추가'); renderChannels(); }
        catch (e) { toast(e.message, 4000); } } }, '추가')),
    h('h4', {}, '최근 발송 기록'),
    h('table', { class: 'mini' }, h('tbody', {}, logs.map(n => h('tr', {},
      h('td', { class: 'mono' }, fmtTime(n.sent_at)), h('td', {}, n.channel || '-'), h('td', {}, n.kind), h('td', { class: 'mono' }, n.incident_no || ''),
      h('td', {}, n.status === 'sent' ? h('span', { class: 'chip ok' }, 'sent') : h('span', { class: 'chip warn' }, 'failed')),
      h('td', { class: 'hint' }, n.error || (n.http_status ? `HTTP ${n.http_status}` : '')))))),
    h('h4', {}, 'Slack 메시지 미리보기 (내부 수신함 최근 5건)'),
    h('div', { id: 'slackPrev' }, h('p', { class: 'hint' }, '불러오는 중…')));
  try {
    const sink = await api('/soc/sink?limit=5');
    $('#slackPrev').replaceChildren(...(sink.length ? sink.map(s => slackCard(s.payload, s.received_at))
      : [h('p', { class: 'hint' }, '수신 기록이 없습니다.')]));
  } catch (e) { $('#slackPrev').replaceChildren(h('p', { class: 'err' }, e.message)); }
}

/* Slack Block Kit 간이 렌더러 (header / section text·fields / context / actions / divider) */
function slackMd(t) {
  const out = h('span', {});
  String(t || '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').split('\n').forEach((line, i) => {
    if (i) out.append(h('br'));
    line.split(/(\*[^*]+\*)/).forEach(p => out.append(p.startsWith('*') && p.endsWith('*') && p.length > 2 ? h('b', {}, p.slice(1, -1)) : p));
  });
  return out;
}
const SLACK_EMOJI = { ':red_circle:': '🔴', ':large_orange_circle:': '🟠', ':large_yellow_circle:': '🟡', ':large_blue_circle:': '🔵', ':warning:': '⚠️' };
const emo = t => String(t || '').replace(/:[a-z_]+:/g, m => SLACK_EMOJI[m] || m);
function slackCard(p, at) {
  const blocks = p.blocks || [{ type: 'section', text: { type: 'mrkdwn', text: p.text || JSON.stringify(p) } }];
  return h('div', { class: 'slack-card' },
    h('div', { class: 'slack-meta' }, h('b', {}, 'SIEM SOC'), h('span', { class: 'hint' }, ' 앱 · ' + fmtTime(at))),
    ...blocks.map(b => {
      if (b.type === 'header') return h('div', { class: 'slack-h' }, emo(b.text.text));
      if (b.type === 'section') return h('div', { class: 'slack-sec' }, b.text ? slackMd(emo(b.text.text)) : '',
        b.fields ? h('div', { class: 'slack-fields' }, b.fields.map(f => h('div', {}, slackMd(f.text)))) : '');
      if (b.type === 'context') return h('div', { class: 'slack-ctx' }, b.elements.map(e => slackMd(e.text)));
      if (b.type === 'actions') return h('div', { class: 'slack-act' }, b.elements.map(e =>
        h('a', { class: 'btn small' + (e.style === 'primary' ? ' primary' : ''), href: e.url, target: '_blank', rel: 'noopener' }, e.text.text)));
      if (b.type === 'divider') return h('hr');
      return '';
    }));
}

/* ───────── 억제 규칙 ───────── */
async function renderSuppressions() {
  const rows = await api('/soc/suppressions');
  const f = { rule: h('input', { placeholder: '룰 ID (비우면 전체, 예: DET-017)' }), field: h('input', { placeholder: '필드 (source.ip)' }),
    value: h('input', { placeholder: '값 / CIDR / 와일드카드' }), reason: h('input', { placeholder: '사유', style: 'width:220px' }),
    days: h('input', { type: 'number', value: 30, min: 1 }) };
  $('#incBody').replaceChildren(
    h('p', { class: 'hint' }, '억제 규칙에 걸린 경보는 저장·사고 생성·알림 없이 히트 수만 올라갑니다 (설계서 14.1). 오탐 종결 시 사고 화면에서 바로 등록할 수 있습니다.'),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['룰', '필드 = 값', '사유', '등록', '만료', '히트', '사용', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.map(s => h('tr', {},
        h('td', {}, s.rule_id || '(전체)'), h('td', { class: 'mono' }, `${s.field} = ${s.value}`), h('td', {}, s.reason || ''),
        h('td', { class: 'hint' }, `${s.created_by || ''} ${fmtTime(s.created_at)}`), h('td', { class: 'mono' }, s.expires_at ? fmtTime(s.expires_at) : '무기한'),
        h('td', {}, `${s.hit_count}${s.last_hit ? ' (' + fmtTime(s.last_hit) + ')' : ''}`),
        h('td', {}, h('input', { type: 'checkbox', checked: s.enabled, onchange: async e => { try { await api(`/soc/suppressions/${s.id}?enabled=${e.target.checked}`, undefined, 'PATCH'); } catch (er) { toast(er.message); } } })),
        h('td', {}, h('button', { class: 'btn small ghost', onclick: async () => { if (!confirm('삭제할까요?')) return; await api(`/soc/suppressions/${s.id}`, undefined, 'DELETE'); renderSuppressions(); } }, '삭제'))))))),
    h('div', { class: 'card inc-form' }, h('b', {}, '억제 규칙 추가'), f.rule, f.field, f.value, f.reason, h('label', {}, '만료(일)', f.days),
      h('button', { class: 'btn small primary', onclick: async () => {
        try { await api('/soc/suppressions', { rule_id: f.rule.value.trim() || null, field: f.field.value.trim(), value: f.value.value.trim(),
          reason: f.reason.value.trim() || null, expires_days: +f.days.value || 30 }); toast('추가'); renderSuppressions(); }
        catch (e) { toast(e.message, 4000); } } }, '추가')));
}

/* ───────── 일일 보고 ───────── */
async function renderDaily() {
  const box = $('#incBody');
  const dayIn = h('input', { type: 'date' });
  const show = async () => {
    try {
      const r = await api('/reports/daily' + (dayIn.value ? `?day=${dayIn.value}` : ''));
      out.replaceChildren(h('pre', { class: 'card daily' }, r.text));
    } catch (e) { out.replaceChildren(h('p', { class: 'err' }, e.message)); }
  };
  const out = h('div');
  box.replaceChildren(
    h('div', { class: 'toolbar' }, h('label', {}, '기준일', dayIn), h('button', { class: 'btn', onclick: show }, '조회'),
      h('button', { class: 'btn ghost', onclick: async () => { try { const r = await api('/reports/daily/send' + (dayIn.value ? `?day=${dayIn.value}` : ''), {}); toast(`발송 ${r.sent.length}건: ${r.sent.map(x => x.channel + ' ' + x.status).join(', ') || '활성 채널 없음'}`, 5000); } catch (e) { toast(e.message, 4000); } } }, '지금 발송'),
      h('span', { class: 'hint' }, '매일 09:00(KST) 전일 보고를 활성 채널로 자동 발송합니다.')),
    out);
  show();
}

function initIncidents() {
  document.querySelectorAll('#incViews .btn').forEach(b => b.addEventListener('click', () => { INC.view = b.dataset.v; renderIncView(); }));
  $('#incReload').addEventListener('click', () => { renderIncView(); if (INC.sel && INC.view === 'list') openIncident(INC.sel); });
  $('#incActor').addEventListener('change', e => { safeSet('actor', e.target.value); toast(e.target.value ? `작업자: ${e.target.value}` : '작업자 해제'); });
}
document.addEventListener('DOMContentLoaded', initIncidents);
