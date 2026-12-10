/* 관리 탭 (⑤ RBAC·감사 — 설계서 15.2, 15.5~15.7)
 * 의존: app.js 의 h(), $, api(), toast(), fmtTime(), state
 */
const ADM = { view: 'users' };
const ROLES_KO = { siem_admin: '관리자', siem_secmgr: '보안관리자', siem_analyst: '관제 담당자', siem_operator: '운영자',
  siem_viewer: '조회 사용자', siem_auditor: '감사자' };

function loadAdmin() {
  document.querySelectorAll('#admViews button').forEach(b => b.classList.toggle('primary', b.dataset.v === ADM.view));
  const fn = { users: admUsers, keys: admKeys, roles: admRoles, audit: admAudit, logins: admLogins, review: admReview, me: admMe }[ADM.view];
  Promise.resolve(fn()).catch(e => $('#admBody').replaceChildren(h('p', { class: 'err' }, e.message)));
}

const roleSel = (cur) => h('select', {}, Object.entries(ROLES_KO).map(([v, t]) => h('option', { value: v, selected: v === cur }, `${t} (${v})`)));

async function admUsers() {
  const rows = await api('/auth/users');
  const f = { u: h('input', { placeholder: '아이디' }), d: h('input', { placeholder: '이름' }), r: roleSel('siem_analyst'),
    src: h('select', {}, ['local', 'ldap'].map(v => h('option', { value: v }, v))),
    pw: h('input', { type: 'password', placeholder: '초기 비밀번호 (local)', autocomplete: 'new-password' }),
    dept: h('input', { placeholder: '부서 (운영자 DLS)' }), link: h('input', { type: 'checkbox' }) };
  $('#admBody').replaceChildren(
    h('p', { class: 'hint' }, 'local 계정 비밀번호 정책: 12자 이상, 영문 대/소문자·숫자·특수문자 중 3종 이상. 5회 연속 실패 시 15분 잠금. 초기 비밀번호는 첫 로그인 후 변경 요구.'),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['아이디', '이름', '역할', '인증', '부서', '상태', '최근 로그인', '최근 실패', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.map(u => {
        const sel = roleSel(u.role);
        sel.onchange = async () => { try { await api(`/auth/users/${u.username}`, { role: sel.value }, 'PATCH'); toast('역할 변경'); } catch (e) { toast(e.message, 4000); admUsers(); } };
        const locked = u.locked_until && new Date(u.locked_until) > new Date();
        return h('tr', {},
          h('td', { class: 'mono' }, u.username), h('td', {}, u.display), h('td', {}, sel), h('td', {}, u.auth_source),
          h('td', {}, u.department || ''),
          h('td', {}, !u.active ? h('span', { class: 'chip warn' }, '비활성') : locked ? h('span', { class: 'chip warn' }, '잠김') :
            u.must_change_pw ? h('span', { class: 'chip' }, '비번 변경 필요') : h('span', { class: 'chip ok' }, '정상')),
          h('td', { class: 'mono' }, u.last_login ? fmtTime(u.last_login) : '-'), h('td', { class: 'mono' }, u.last_failure ? fmtTime(u.last_failure) : ''),
          h('td', {},
            locked ? h('button', { class: 'btn small', onclick: async () => { await api(`/auth/users/${u.username}`, { unlock: true }, 'PATCH'); admUsers(); } }, '잠금 해제') : '',
            u.auth_source === 'local' ? h('button', { class: 'btn small ghost', onclick: async () => {
              const np = prompt(`${u.username} 새 비밀번호 (다음 로그인 시 변경 요구)`); if (!np) return;
              try { await api(`/auth/users/${u.username}/password`, { new_password: np }); toast('재설정 완료'); } catch (e) { toast(e.message, 4000); } } }, '비번 재설정') : '',
            h('button', { class: 'btn small ghost', onclick: async () => {
              try { await api(`/auth/users/${u.username}`, { active: !u.active }, 'PATCH'); admUsers(); } catch (e) { toast(e.message, 4000); } } }, u.active ? '비활성화' : '활성화')));
      })))),
    h('div', { class: 'card inc-form' }, h('b', {}, '사용자 추가'), f.u, f.d, f.r, f.src, f.pw, f.dept,
      h('label', { title: 'SOC 담당자 목록에도 등록 (티켓 자동 할당 대상)' }, f.link, '담당자 등록'),
      h('button', { class: 'btn small primary', onclick: async () => {
        try {
          await api('/auth/users', { username: f.u.value.trim(), display: f.d.value.trim() || f.u.value.trim(), role: f.r.value,
            auth_source: f.src.value, password: f.pw.value || null, department: f.dept.value.trim() || null, link_analyst: f.link.checked });
          toast('추가'); admUsers();
        } catch (e) { toast(e.message, 5000); } } }, '추가')));
}

async function admKeys() {
  const [rows, rr] = await Promise.all([api('/auth/apikeys'), api('/auth/roles')]);
  const f = { n: h('input', { placeholder: '이름 (예: fortisoar-ingest)' }),
    sc: h('select', { multiple: true, size: 6 }, rr.scopes.map(s => h('option', { value: s, selected: s === 'alert:ingest' }, s))),
    ip: h('input', { placeholder: '허용 IP/CIDR (쉼표)', style: 'width:200px' }), d: h('input', { type: 'number', value: 365, min: 1, max: 1095 }) };
  const out = h('div', {});
  $('#admBody').replaceChildren(
    h('p', { class: 'hint' }, 'DB 에는 sha256 해시만 저장됩니다. 원문 키는 발급 직후 한 번만 표시됩니다 (설계서 15.5).'),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['이름', '접두', 'scope', '허용 IP', '만료', '최근 사용', '상태', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.map(k => h('tr', {},
        h('td', {}, k.name), h('td', { class: 'mono' }, k.key_prefix + '…'), h('td', { class: 'mono' }, (k.scopes || []).join(', ')),
        h('td', { class: 'mono' }, (k.allowed_ips || []).join(', ') || '제한 없음'), h('td', { class: 'mono' }, k.expires_at ? fmtTime(k.expires_at) : '무기한'),
        h('td', { class: 'mono' }, k.last_used ? fmtTime(k.last_used) : '-'),
        h('td', {}, k.active ? h('span', { class: 'chip ok' }, '활성') : h('span', { class: 'chip warn' }, '폐기')),
        h('td', {}, k.active ? h('button', { class: 'btn small ghost', onclick: async () => {
          if (!confirm(`${k.name} 키를 폐기할까요?`)) return; await api(`/auth/apikeys/${k.id}`, undefined, 'DELETE'); admKeys(); } }, '폐기') : '')))))),
    h('div', { class: 'card inc-form' }, h('b', {}, 'API Key 발급'), f.n, f.sc, f.ip, h('label', {}, '유효(일)', f.d),
      h('button', { class: 'btn small primary', onclick: async () => {
        try {
          const r = await api('/auth/apikeys', { name: f.n.value.trim(), scopes: [...f.sc.selectedOptions].map(o => o.value),
            allowed_ips: f.ip.value.split(',').map(x => x.trim()).filter(Boolean), expires_days: +f.d.value || null });
          out.replaceChildren(h('div', { class: 'card warn-card' }, h('b', {}, '발급된 키 (지금 한 번만 표시)'),
            h('input', { class: 'mono', value: r.api_key, readonly: true, style: 'width:100%', onclick: e => e.target.select() })));
        } catch (e) { toast(e.message, 5000); } } }, '발급')), out);
}

async function admRoles() {
  const r = await api('/auth/roles');
  $('#admBody').replaceChildren(
    h('p', { class: 'hint' }, 'SOC 포털 권한 (설계서 15.2). OpenSearch/Dashboards 역할(siem_*)은 Security 플러그인에 별도 정의되어 AD 그룹 SG-SIEM-* 와 매핑됩니다.'),
    h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['역할', '설명', '권한'].map(t => h('th', {}, t)))),
      h('tbody', {}, r.roles.map(x => h('tr', {}, h('td', { class: 'mono' }, `${x.name}`, h('div', { class: 'hint' }, ROLES_KO[x.name] || '')),
        h('td', {}, x.description), h('td', { class: 'mono' }, x.permissions.join(', '))))))),
    h('h4', {}, '경로 → 권한 (첫 일치, 미등록 경로는 관리자 전용)'),
    h('table', { class: 'mini' }, h('tbody', {}, r.routes.map(x => h('tr', {}, h('td', { class: 'mono' }, x.method), h('td', { class: 'mono' }, x.path), h('td', { class: 'mono' }, x.permission))))));
}

async function admAudit() {
  const q = { a: h('input', { placeholder: '작업자' }), p: h('input', { placeholder: '경로 포함' }), f: h('input', { type: 'checkbox' }) };
  const box = h('div', {});
  const load = async () => {
    const qs = new URLSearchParams({ limit: 200 });
    if (q.a.value.trim()) qs.set('actor', q.a.value.trim());
    if (q.p.value.trim()) qs.set('path', q.p.value.trim());
    if (q.f.checked) qs.set('failed', 'true');
    const rows = await api('/audit?' + qs);
    box.replaceChildren(h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
      h('thead', {}, h('tr', {}, ['시각', '작업자', '유형', '역할', 'IP', '요청', '권한', '결과', 'ms', '요청 요약'].map(t => h('th', {}, t)))),
      h('tbody', {}, rows.map(r => h('tr', {},
        h('td', { class: 'mono' }, fmtTime(r.at)), h('td', {}, r.actor), h('td', { class: 'hint' }, r.actor_kind), h('td', { class: 'hint' }, r.role || ''),
        h('td', { class: 'mono' }, r.ip || ''), h('td', { class: 'mono' }, `${r.method} ${r.path.replace('/api/v1', '')}`), h('td', { class: 'mono' }, r.permission || ''),
        h('td', {}, r.status < 400 ? h('span', { class: 'chip ok' }, r.status) : h('span', { class: 'chip warn' }, r.status)),
        h('td', { class: 'mono' }, r.duration_ms ?? ''), h('td', { class: 'mono hint' }, r.body ? JSON.stringify(r.body).slice(0, 160) : '')))))));
  };
  $('#admBody').replaceChildren(h('div', { class: 'toolbar' }, q.a, q.p, h('label', {}, q.f, '실패만'),
    h('button', { class: 'btn small', onclick: load }, '조회'), h('span', { class: 'hint' }, ' PostgreSQL audit_logs (append-only) + OpenSearch siem-audit-api-*')), box);
  await load();
}

async function admLogins() {
  const rows = await api('/auth/login-history?limit=200');
  $('#admBody').replaceChildren(h('div', { class: 'tbl-wrap' }, h('table', { class: 'det-tbl' },
    h('thead', {}, h('tr', {}, ['시각', '계정', '결과', '사유', 'IP', 'User-Agent'].map(t => h('th', {}, t)))),
    h('tbody', {}, rows.map(r => h('tr', {}, h('td', { class: 'mono' }, fmtTime(r.at)), h('td', {}, r.username),
      h('td', {}, ['failure', 'locked'].includes(r.result) ? h('span', { class: 'chip warn' }, r.result) : h('span', { class: 'chip ok' }, r.result)),
      h('td', { class: 'hint' }, r.reason || ''), h('td', { class: 'mono' }, r.ip || ''), h('td', { class: 'hint' }, (r.user_agent || '').slice(0, 80))))))));
}

async function admReview() {
  const r = await api('/auth/review');
  const list = (title, rows, cols) => [h('h4', {}, `${title} (${rows.length})`), rows.length
    ? h('table', { class: 'mini' }, h('tbody', {}, rows.map(x => h('tr', {}, cols.map(c => h('td', { class: 'mono' }, String(x[c] ?? '-')))))))
    : h('p', { class: 'hint' }, '해당 없음')];
  $('#admBody').replaceChildren(h('p', { class: 'hint' }, r.note),
    ...list('역할별 인원', r.by_role, ['role', 'active', 'total']),
    ...list(`미사용 ${r.unused_days}일 이상 계정`, r.unused_accounts, ['username', 'role', 'last_login']),
    ...list('잠긴 계정', r.locked, ['username', 'locked_until']),
    ...list('비밀번호 90일 경과', r.password_over_90d, ['username', 'password_changed_at']),
    ...list('점검 필요 API Key (만료 30일 이내·미사용)', r.api_keys_attention, ['name', 'expires_at', 'last_used']));
}

async function admMe() {
  const me = await api('/auth/me');
  const f = { o: h('input', { type: 'password', placeholder: '현재 비밀번호', autocomplete: 'current-password' }),
    n: h('input', { type: 'password', placeholder: '새 비밀번호', autocomplete: 'new-password' }) };
  $('#admBody').replaceChildren(
    h('div', { class: 'card' }, h('b', {}, `${me.display || me.name} `), h('span', { class: 'mono' }, `${me.name} · ${me.kind} · ${me.role || '-'}`),
      h('p', { class: 'mono hint' }, '권한: ' + me.permissions.join(', '))),
    me.kind === 'user' ? h('div', { class: 'card inc-form' }, h('b', {}, '비밀번호 변경'), f.o, f.n,
      h('button', { class: 'btn small primary', onclick: async () => {
        try { await api('/auth/password', { old_password: f.o.value, new_password: f.n.value }); toast('변경 완료'); f.o.value = f.n.value = '';
          if (state.user) { state.user.must_change_pw = false; sessSet('user', JSON.stringify(state.user)); } }
        catch (e) { toast(e.message, 5000); } } }, '변경')) : h('p', { class: 'hint' }, 'API 키 접속은 비밀번호 변경 대상이 아닙니다.'));
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('#admViews button').forEach(b => b.addEventListener('click', () => { ADM.view = b.dataset.v; loadAdmin(); }));
});
