/* 수집 장비 화면 — 장비 등록 · 수집 방식(Syslog/ICMP/SNMP) · Syslog 파싱 설정 · 파싱 미리보기.
   app.js 의 h()/api()/toast()/$ 사용. 모든 데이터는 textContent 로만 렌더링. */
'use strict';

const DEV = { list: [], health: {}, editing: null, lastPreview: null, parsers: [] };
const VER = { verified: ['공식 문서 확인', 'verified'], partial: ['일부 확인 필요', 'partial'], unverified: ['형식 미확인', 'unverified'] };
const RAW_KEY = { paloalto: 'pan', fortigate: 'fgt', checkpoint: 'checkpoint', 'juniper-srx': 'srx', windows: 'win',
  'ahnlab-trusguard': 'kv', 'piolink-webfront': 'kv', 'generic-kv': 'kv' };
const CRIT = [['critical', 'Critical (핵심)'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']];
const vbadge = v => { const [t, c] = VER[v] || [v, 'unverified']; return h('span', { class: 'vbadge ' + c }, t); };
const parserById = id => DEV.parsers.find(p => p.id === id);

const TARGETS = [
  ['source.ip', '출발지 IP'], ['source.port', '출발지 포트'], ['destination.ip', '목적지 IP'],
  ['destination.port', '목적지 포트'], ['user.name', '사용자'], ['event.action', '동작 (action)'],
  ['event.outcome', '결과 (success/failure)'], ['event.category', '분류'], ['event.severity_name', '심각도'],
  ['network.protocol', '프로토콜'], ['network.application', '애플리케이션'], ['rule.name', '정책/룰 이름'],
  ['url.original', 'URL'], ['threat.name', '위협명'], ['host.name', '호스트명'],
  ['source.nat.ip', '출발지 NAT IP'], ['destination.nat.ip', '목적지 NAT IP'],
];
const TARGET_LABEL = Object.fromEntries(TARGETS);
const PARSER_TYPES = [
  ['auto', '자동 (공통 파서만)'], ['kv', 'key=value'], ['csv', 'CSV (구분자)'], ['json', 'JSON'], ['regex', '정규식'],
];
const PARSER_HELP = {
  auto: 'syslog 헤더, sshd 로그인, "srcip=" 가 있는 key=value 방화벽 로그는 별도 설정 없이 자동 파싱됩니다.',
  kv: 'key=value 쌍으로 된 로그 (Palo Alto 사용자 지정 형식, FortiGate, SonicWall 등).',
  csv: '구분자로 나뉜 로그. 컬럼 이름을 순서대로 입력합니다 (Palo Alto 기본 CSV 등).',
  json: 'JSON 본문. 중첩 필드는 점으로 지정합니다 (예: src.ip).',
  regex: '이름 있는 그룹 (?P<이름>...) 으로 값을 뽑습니다 (Cisco ASA 등 자유 형식).',
};
// 자동 추천: 원본 키 이름 → 표준 필드
const SUGGEST = [
  [/^(src|srcip|src_ip|source_ip|sourceip|src_addr|client_ip|clientip|ip)$/i, 'source.ip'],
  [/^(sport|srcport|src_port|source_port|spt)$/i, 'source.port'],
  [/^(dst|dstip|dst_ip|destination_ip|dest_ip|dst_addr|server_ip)$/i, 'destination.ip'],
  [/^(dport|dstport|dst_port|destination_port|dpt)$/i, 'destination.port'],
  [/^(user|srcuser|src_user|username|user_name|login|account|suser)$/i, 'user.name'],
  [/^(action|act|disposition|result_action)$/i, 'event.action'],
  [/^(proto|protocol)$/i, 'network.protocol'],
  [/^(app|application|service)$/i, 'network.application'],
  [/^(rule|policy|policyname|rule_name|policyid|acl)$/i, 'rule.name'],
  [/^(url|uri|request|misc)$/i, 'url.original'],
  [/^(threat|threatid|attack|signature|sig)$/i, 'threat.name'],
  [/^(severity|level|sev|pri)$/i, 'event.severity_name'],
  [/^(natsrc|nat_src|transip)$/i, 'source.nat.ip'],
  [/^(natdst|nat_dst)$/i, 'destination.nat.ip'],
];

const PAN_CSV_COLS = 'future1,receive_time,serial,type,subtype,future2,generated_time,src,dst,natsrc,natdst,rule,srcuser,dstuser,app,vsys,from,to,inbound_if,outbound_if,logset,future3,sessionid,repeatcnt,sport,dport,natsport,natdport,flags,proto,action,bytes,bytes_sent,bytes_received,packets,start,elapsed,category,future4,seqno,actionflags,srcloc,dstloc,future5,pkts_sent,pkts_received,session_end_reason';
const m = (...pairs) => pairs.map(([target, source]) => ({ target, source }));
const PRESETS = {
  'pan-kv': {
    label: 'Palo Alto — 사용자 지정 key=value (권장)', vendor: 'paloalto', device_type: 'firewall',
    parser: { type: 'kv', input: 'message', match: 'type=', raw_target: 'pan', event_category: 'network',
      mapping: m(['source.ip', 'srcip'], ['source.port', 'srcport'], ['destination.ip', 'dstip'], ['destination.port', 'dstport'],
        ['event.action', 'action'], ['user.name', 'user'], ['rule.name', 'rule'], ['network.application', 'app'],
        ['network.protocol', 'proto'], ['threat.name', 'threat'], ['event.severity_name', 'severity'], ['url.original', 'url']),
      success_values: ['allow'], failure_values: ['deny', 'drop', 'reset-both', 'reset-client', 'reset-server', 'block-url'] },
    sample: '<14>Nov 17 14:05:45 PA-3220 paloalto: type=TRAFFIC subtype=end srcip=203.0.113.80 srcport=51000 dstip=10.10.10.10 dstport=443 proto=tcp action=allow app=ssl rule="Allow Web" srczone=untrust dstzone=dmz user="corp\\kim" bytes=5230\n<12>Nov 17 14:05:46 PA-3220 paloalto: type=THREAT subtype=vulnerability srcip=203.0.113.80 srcport=51001 dstip=10.10.10.10 dstport=443 proto=tcp action=reset-both app=web-browsing rule="Allow Web" threat="SQL Injection Attempt(31337)" severity=critical',
  },
  'pan-csv': {
    label: 'Palo Alto — 기본 CSV (TRAFFIC 로그)', vendor: 'paloalto', device_type: 'firewall',
    parser: { type: 'csv', input: 'after_host', match: ',TRAFFIC,', csv_delimiter: ',', csv_columns: PAN_CSV_COLS.split(','),
      raw_target: 'pan', event_category: 'network',
      mapping: m(['source.ip', 'src'], ['destination.ip', 'dst'], ['source.port', 'sport'], ['destination.port', 'dport'],
        ['rule.name', 'rule'], ['user.name', 'srcuser'], ['network.application', 'app'], ['network.protocol', 'proto'],
        ['event.action', 'action'], ['source.nat.ip', 'natsrc'], ['destination.nat.ip', 'natdst']),
      success_values: ['allow'], failure_values: ['deny', 'drop', 'reset-both', 'reset-client', 'reset-server'] },
    sample: '<14>Nov 17 14:05:57 PA-3220 1,2026/11/17 14:05:57,013201001234,TRAFFIC,end,2561,2026/11/17 14:05:57,203.0.113.90,10.10.10.10,0.0.0.0,0.0.0.0,"Allow Web",corp\\lee,,ssl,vsys1,untrust,dmz,ethernet1/1,ethernet1/2,to-log-platform,,12345,1,51000,443,0,0,0x400000,tcp,allow,5230,1200,4030,20,2026/11/17 14:05:40,17,any,,7001,0x0,KR,10.0.0.0-10.255.255.255,,10,10,tcp-fin',
  },
  'forti': {
    label: 'FortiGate — key=value', vendor: 'fortinet', device_type: 'firewall',
    parser: { type: 'kv', input: 'message', match: 'srcip=', raw_target: 'forti', event_category: 'network',
      mapping: m(['source.ip', 'srcip'], ['source.port', 'srcport'], ['destination.ip', 'dstip'], ['destination.port', 'dstport'],
        ['event.action', 'action'], ['user.name', 'user'], ['rule.name', 'policyid'], ['network.application', 'app']),
      success_values: ['accept', 'pass'], failure_values: ['deny', 'block', 'dropped'] },
    sample: '<189>Nov 17 14:06:01 FGT60F date=2026-11-17 time=14:06:01 devname="FGT60F" type="traffic" subtype="forward" srcip=192.0.2.200 srcport=50123 dstip=10.10.10.10 dstport=3389 proto=6 action="deny" policyid=7 app="RDP"',
  },
  'asa': {
    label: 'Cisco ASA — 정규식 (106023 Deny)', vendor: 'cisco', device_type: 'firewall',
    parser: { type: 'regex', input: 'after_host', match: '%ASA-', raw_target: 'asa', event_category: 'network',
      regex: '%ASA-(?P<level>\\d)-(?P<msgid>\\d+): (?P<action>Deny|Built|Teardown) (?P<proto>\\w+) src \\w+:(?P<src>[\\d.]+)/(?P<sport>\\d+) dst \\w+:(?P<dst>[\\d.]+)/(?P<dport>\\d+)(?: by access-group "(?P<acl>[^"]+)")?',
      mapping: m(['source.ip', 'src'], ['source.port', 'sport'], ['destination.ip', 'dst'], ['destination.port', 'dport'],
        ['event.action', 'action'], ['network.protocol', 'proto'], ['rule.name', 'acl']),
      success_values: ['Built'], failure_values: ['Deny'] },
    sample: '<164>Nov 17 14:06:10 asa01 %ASA-4-106023: Deny tcp src outside:192.0.2.55/4444 dst inside:10.10.10.20/3389 by access-group "OUTSIDE_IN"',
  },
  'json': {
    label: 'JSON 애플리케이션 로그', vendor: '', device_type: 'server',
    parser: { type: 'json', input: 'message', raw_target: 'app', event_category: '',
      mapping: m(['source.ip', 'client.ip'], ['user.name', 'user'], ['event.action', 'action'], ['url.original', 'path']),
      success_values: [], failure_values: [] },
    sample: '<14>Nov 17 14:06:20 web01 myapp: {"client":{"ip":"198.51.100.9"},"user":"alice","action":"login","path":"/admin","status":200}',
  },
};

/* ---------- 목록 ---------- */
async function loadDevices() {
  const box = $('#devList');
  box.replaceChildren(h('div', { class: 'loading' }, '불러오는 중…'));
  try {
    const [list, health, svc, parsers] = await Promise.all([api('/collect/devices'), api('/collect/health').catch(() => []),
      api('/collect/services').catch(() => ({})), api('/collect/parsers').catch(() => [])]);
    DEV.list = list;
    DEV.parsers = parsers;
    if (!$('#devLib').hidden) renderLibrary();
    DEV.health = Object.fromEntries(health.map(x => [x.id, x]));
    $('#devSvc').replaceChildren(...Object.entries(svc).map(([k, v]) =>
      h('span', { class: 'chip ' + (v === 'active' ? 'ok' : 'bad') }, `${k} ${v === 'active' ? '●' : '○ ' + v}`)));
    renderDeviceList();
  } catch (e) { box.replaceChildren(h('div', { class: 'err' }, e.message)); }
}

const ST = { ok: ['정상', 'ok'], up: ['정상', 'ok'], silent: ['미수신', 'bad'], down: ['응답없음', 'bad'], degraded: ['손실', 'warn'],
  stale: ['지연', 'warn'], no_data: ['데이터 없음', 'warn'], disabled: ['사용 안 함', 'off'] };
function stBadge(x, extra) {
  if (!x) return h('span', { class: 'st off' }, '-');
  const [t, c] = ST[x.status] || [x.status, 'off'];
  return h('span', { class: 'st ' + c, title: x.last_seen ? '최종: ' + fmtTime(x.last_seen) : '' }, '● ', t, extra ? ' ' + extra : '');
}

function renderDeviceList() {
  const q = ($('#devSearch').value || '').trim().toLowerCase();
  const rows = DEV.list.filter(d => !q || [d.name, d.ip, d.vendor, d.site, d.device_type].some(v => (v || '').toLowerCase().includes(q)));
  const box = $('#devList');
  if (!rows.length) {
    box.replaceChildren(h('div', { class: 'empty' }, DEV.list.length ? '검색 결과가 없습니다.' : '등록된 장비가 없습니다. "＋ 장비 등록"으로 추가하세요.'));
    return;
  }
  box.replaceChildren(h('div', { class: 'tbl-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['이름', 'IP', '벤더', '유형', '사이트', '중요도', '수집', '파서', 'Syslog', 'Ping', 'SNMP', ''].map(t => h('th', {}, t)))),
    h('tbody', {}, rows.map(d => {
      const hl = DEV.health[d.id] || {};
      const pt = d.parser?.type || 'auto';
      return h('tr', { class: DEV.editing?.id === d.id ? 'sel' : '' },
        h('td', { class: 'key' }, d.name, d.enabled === false ? h('span', { class: 'chip' }, '비활성') : null),
        h('td', { class: 'mono' }, d.ip), h('td', {}, d.vendor || '-'), h('td', {}, d.device_type || '-'), h('td', {}, d.site || '-'),
        h('td', {}, h('span', { class: 'crit-' + (d.asset?.criticality || 'medium') }, d.asset?.criticality || 'medium')),
        h('td', {}, d.collect_method === 'agent' ? '에이전트' : 'Syslog'),
        h('td', {}, d.parser_id
          ? h('span', { class: 'chip accent', title: parserById(d.parser_id)?.name || d.parser_id }, d.parser_id,
              parserById(d.parser_id)?.verification === 'unverified' ? ' ⚠' : '')
          : h('span', { class: 'chip' + (pt === 'auto' ? '' : ' warn') }, '사용자 지정: ' + (PARSER_TYPES.find(p => p[0] === pt) || [, pt])[1])),
        h('td', {}, stBadge(hl.syslog)),
        h('td', {}, stBadge(hl.icmp, hl.icmp?.rtt_ms != null ? `${hl.icmp.rtt_ms.toFixed(1)}ms` : '')),
        h('td', {}, stBadge(hl.snmp)),
        h('td', { class: 'num' }, h('button', { class: 'btn small', onclick: () => openEditor(d) }, '설정')));
    })))));
}

/* ---------- 편집기 ---------- */
function blankDevice() {
  return { name: '', ip: '', vendor: '', site: '', device_type: '', description: '', enabled: true,
    collect_method: 'syslog', parser_id: '',
    asset: { product: '', os_version: '', criticality: 'medium', owner_dept: '', hostname: '', timezone: 'Asia/Seoul' },
    syslog: { enabled: true, silent_minutes: 60 }, icmp: { enabled: true, interval_seconds: 30, count: 3, timeout_seconds: 2 },
    snmp: null, parser: { type: 'auto', input: 'message', match: '', kv_split: '=', kv_field_split: ' ', csv_delimiter: ',',
      csv_columns: [], regex: '', mapping: [], event_category: '', success_values: [], failure_values: [], raw_target: 'parsed' } };
}

function openEditor(d) {
  const base = blankDevice();
  const dev = d ? structuredClone(d) : base;
  dev.parser = { ...base.parser, ...(dev.parser || {}) };
  dev.icmp = dev.icmp || { ...base.icmp, enabled: false };
  dev.asset = { ...base.asset, ...(dev.asset || {}) };
  for (const k of ['product', 'os_version', 'owner_dept', 'hostname']) dev.asset[k] = dev.asset[k] || '';
  dev.parser_id = dev.parser_id || '';
  dev.collect_method = dev.collect_method || 'syslog';
  DEV.editing = dev; DEV.lastPreview = null;
  renderDeviceList();
  renderEditor();
  $('#devEditor').hidden = false;
  $('#devEditor').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function closeEditor() { DEV.editing = null; $('#devEditor').hidden = true; renderDeviceList(); }

/* 입력 요소 헬퍼 — obj[key] 와 양방향 */
function inp(obj, key, attrs = {}, conv) {
  return h('input', { ...attrs, value: obj[key] ?? '', oninput: e => { obj[key] = conv ? conv(e.target.value) : e.target.value; } });
}
function num(obj, key, attrs = {}) { return inp(obj, key, { type: 'number', ...attrs }, v => v === '' ? null : Number(v)); }
function chk(obj, key, label, onchange) {
  return h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: !!obj[key],
    onchange: e => { obj[key] = e.target.checked; onchange?.(); } }), label);
}
function sel(obj, key, opts, onchange) {
  const el = h('select', { onchange: e => { obj[key] = e.target.value; onchange?.(); } },
    opts.map(([v, t]) => h('option', { value: v }, t)));
  el.value = obj[key] ?? opts[0][0];
  return el;
}
const frow = (label, ...ctl) => h('div', { class: 'frow' }, h('span', {}, label), h('div', { class: 'fctl' }, ...ctl));
const fsec = (title, ...kids) => h('section', { class: 'fsec' }, h('h3', {}, title), ...kids);

function renderEditor() {
  const d = DEV.editing, p = d.parser;
  const isNew = !d.id;
  $('#devEditorTitle').textContent = isNew ? '새 장비 등록' : `장비 설정 — ${d.name}`;

  // 기본 정보
  const basic = fsec('① 기본 정보',
    frow('이름 *', inp(d, 'name', { placeholder: 'pa-3220 (영문·숫자·._-)', pattern: '[A-Za-z0-9._\\-]{1,64}' })),
    frow('IP *', inp(d, 'ip', { placeholder: 'syslog 를 보내는 IP', class: 'mono' })),
    frow('벤더', inp(d, 'vendor', { placeholder: 'paloalto', list: 'vendorList' })),
    frow('유형', inp(d, 'device_type', { placeholder: 'firewall', list: 'typeList' })),
    frow('사이트', inp(d, 'site', { placeholder: 'idc-1' })),
    frow('설명', inp(d, 'description', {})),
    frow('', chk(d, 'enabled', '수집 사용')));

  // 자산 정보 (PostgreSQL assets 동기화 · 경보 우선순위)
  const a = d.asset;
  const asset = fsec('⑤ 자산 정보',
    frow('중요도', sel(a, 'criticality', CRIT), h('span', { class: 'hint' }, '경보 위험도 상향·우선순위에 사용')),
    frow('제품/모델', inp(a, 'product', { placeholder: 'PA-3220 / FG-100F / Windows Server' })),
    frow('OS 버전', inp(a, 'os_version', { placeholder: 'PAN-OS 11.1.4 / FortiOS 7.4.3' })),
    frow('호스트명', inp(a, 'hostname', { placeholder: 'fw01.corp.local', class: 'mono' })),
    frow('담당 부서', inp(a, 'owner_dept', { placeholder: '보안운영팀' })),
    frow('타임존', inp(a, 'timezone', { class: 'mono' })));

  // 수집 방식
  const snmpBox = h('div', { class: 'sub' });
  const renderSnmp = () => {
    snmpBox.replaceChildren();
    if (!d.snmp?.enabled) return;
    const s = d.snmp;
    snmpBox.append(
      frow('버전', sel(s, 'version', [['2', 'v2c'], ['1', 'v1'], ['3', 'v3']], () => { s.version = Number(s.version); renderSnmp(); })),
      ...(Number(s.version) === 3 ? [
        frow('사용자', inp(s, 'sec_name')),
        frow('보안 수준', sel(s, 'sec_level', [['authPriv', 'authPriv'], ['authNoPriv', 'authNoPriv'], ['noAuthNoPriv', 'noAuthNoPriv']])),
        frow('인증', sel(s, 'auth_protocol', [['SHA', 'SHA'], ['SHA256', 'SHA256'], ['MD5', 'MD5']]), inp(s, 'auth_password', { type: 'password', placeholder: '인증 비밀번호' })),
        frow('암호화', sel(s, 'priv_protocol', [['AES', 'AES'], ['AES256', 'AES256'], ['DES', 'DES']]), inp(s, 'priv_password', { type: 'password', placeholder: '암호화 비밀번호' })),
      ] : [frow('Community', inp(s, 'community', { type: 'password', placeholder: '읽기 전용 community' }))]),
      frow('주기(초)', num(s, 'interval_seconds', { min: 10, max: 3600 })),
      frow('', chk(s, 'collect_interfaces', '인터페이스 상태·오류 수집')),
      frow('', h('button', { class: 'btn small', onclick: () => testCollect('snmp') }, 'SNMP 연결 테스트')));
  };
  const collect = fsec('② 수집 방식',
    frow('방식', sel(d, 'collect_method', [['syslog', 'Syslog (장비가 직접 전송)'], ['agent', '에이전트 (NXLog·Fluent Bit 등 → syslog)']])),
    frow('Syslog', chk(d.syslog, 'enabled', '수신'), h('span', { class: 'hint' }, '미수신 경고'), num(d.syslog, 'silent_minutes', { min: 5, max: 10080 }), '분'),
    frow('Ping', chk(d.icmp, 'enabled', '감시'), h('span', { class: 'hint' }, '주기'), num(d.icmp, 'interval_seconds', { min: 5, max: 3600 }), '초',
      h('button', { class: 'btn small', onclick: () => testCollect('icmp') }, '테스트')),
    frow('SNMP', h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: !!d.snmp?.enabled, onchange: e => {
      d.snmp = e.target.checked ? { enabled: true, version: 2, port: 161, community: '', interval_seconds: 60, timeout_seconds: 5,
        retries: 2, collect_interfaces: true, ...(d.snmp || {}), ...{ enabled: true } } : (d.snmp ? { ...d.snmp, enabled: false } : null);
      renderSnmp();
    } }), '수집')),
    snmpBox,
    h('div', { id: 'collectTest' }));
  renderSnmp();

  // 파싱
  const pbox = h('div');
  const renderParser = () => {
    // 내장 파서 선택 (설계서 8.5 Parser Registry)
    const libSel = h('select', { onchange: e => {
      d.parser_id = e.target.value;
      const lp = parserById(d.parser_id);
      if (lp) {
        if (!d.vendor && lp.vendor) d.vendor = lp.vendor;
        if (!d.device_type && lp.device_type) d.device_type = lp.device_type;
        DEV.sample = lp.samples.join('\n');
      }
      DEV.lastPreview = null;
      renderEditor();
    } }, h('option', { value: '' }, '— 사용 안 함 (아래 사용자 지정 파서) —'),
      DEV.parsers.map(x => h('option', { value: x.id }, `${x.name}  [${(VER[x.verification] || [x.verification])[0]}]`)));
    libSel.value = d.parser_id || '';
    pbox.replaceChildren(frow('내장 파서', libSel));
    const lp = parserById(d.parser_id);
    if (lp) {
      pbox.append(h('div', { class: 'pinfo' },
        h('div', {}, vbadge(lp.verification), ' ', h('b', {}, lp.name), ` · ${lp.method} · 저장 인덱스 ${lp.log_type}`),
        h('div', {}, '로그 유형: ', lp.log_kinds.join(', ')),
        h('div', {}, lp.note),
        h('div', {}, '근거: ', /^https?:/.test(lp.reference) ? lp.reference.split(' , ').map(u => h('a', { href: u, target: '_blank', rel: 'noopener' }, u + ' ')) : lp.reference),
        h('div', { class: 'map-tools' },
          h('button', { class: 'btn small', onclick: () => { DEV.sample = lp.samples.join('\n'); renderEditor(); } }, '샘플 로그 넣기'),
          h('button', { class: 'btn small ghost', onclick: () => showVrl(lp.id) }, 'VRL 코드 보기'))));
      return;
    }
    pbox.append(
      frow('프리셋', h('select', { onchange: e => applyPreset(e.target.value) },
        h('option', { value: '' }, '— 장비 종류로 채우기 —'),
        Object.entries(PRESETS).map(([k, v]) => h('option', { value: k }, v.label)))),
      frow('파서', sel(p, 'type', PARSER_TYPES, renderParser)),
      h('p', { class: 'hint' }, PARSER_HELP[p.type]));
    if (p.type === 'auto') return;
    pbox.append(
      frow('파싱 입력', sel(p, 'input', [['message', 'syslog 본문 (태그 뒤)'], ['after_host', '호스트명 뒤 전체 (태그 없는 장비)']])),
      frow('적용 조건', inp(p, 'match', { placeholder: '이 문자열이 있을 때만 (비우면 항상)' })));
    if (p.type === 'kv') pbox.append(frow('구분자', h('span', { class: 'hint' }, '키·값'), inp(p, 'kv_split', { class: 'tiny' }),
      h('span', { class: 'hint' }, '필드 사이'), inp(p, 'kv_field_split', { class: 'tiny', placeholder: '공백' })));
    if (p.type === 'csv') pbox.append(
      frow('구분자', inp(p, 'csv_delimiter', { class: 'tiny', maxlength: 1 })),
      frow('컬럼 이름', h('textarea', { rows: 3, class: 'mono', placeholder: 'col1,col2,col3 … (순서대로, 쉼표 구분)',
        oninput: e => { p.csv_columns = e.target.value.split(/[,\n]/).map(x => x.trim()).filter(Boolean); } },
        (p.csv_columns || []).join(','))));
    if (p.type === 'regex') pbox.append(frow('정규식', h('textarea', { rows: 3, class: 'mono', placeholder: '(?P<src>[\\d.]+) …',
      oninput: e => { p.regex = e.target.value; } }, p.regex || '')));

    // 필드 매핑
    const mapBox = h('div', { class: 'maps' });
    const renderMaps = () => {
      const keys = previewKeys();
      mapBox.replaceChildren(
        ...p.mapping.map((mp, i) => h('div', { class: 'map-row' },
          sel(mp, 'target', TARGETS),
          h('span', { class: 'arrow' }, '←'),
          inp(mp, 'source', { placeholder: '원본 키 / 컬럼 / 그룹', list: 'srcKeys', class: 'mono' }),
          h('button', { class: 'icon-btn', title: '삭제', onclick: () => { p.mapping.splice(i, 1); renderMaps(); } }, '×'))),
        h('datalist', { id: 'srcKeys' }, keys.map(k => h('option', { value: k }))),
        h('div', { class: 'map-tools' },
          h('button', { class: 'btn small', onclick: () => { p.mapping.push({ target: 'source.ip', source: '' }); renderMaps(); } }, '＋ 매핑 추가'),
          h('button', { class: 'btn small', disabled: !keys.length, title: keys.length ? '' : '먼저 미리보기를 실행하세요',
            onclick: () => { suggestMapping(keys); renderMaps(); } }, '자동 추천')));
    };
    DEV.renderMaps = renderMaps;
    renderMaps();
    pbox.append(h('h4', {}, '필드 매핑 (표준 필드 ← 원본)'), mapBox,
      frow('분류 고정', inp(p, 'event_category', { placeholder: 'network / authentication …', class: 'mono' })),
      frow('성공 값', inp(p, 'success_values', { placeholder: 'allow,accept', class: 'mono' }, v => v.split(',').map(x => x.trim()).filter(Boolean)),
        h('span', { class: 'hint' }, 'event.action 이 이 값이면 결과=success')),
      frow('실패 값', inp(p, 'failure_values', { placeholder: 'deny,drop', class: 'mono' }, v => v.split(',').map(x => x.trim()).filter(Boolean))),
      frow('원본 보관', inp(p, 'raw_target', { class: 'mono tiny2' }), h('span', { class: 'hint' }, '파싱한 전체 필드를 이 이름 아래 저장 (예: pan.rule)')));
  };
  renderParser();

  // 미리보기
  const preview = fsec('④ 파싱 미리보기',
    h('p', { class: 'hint' }, '장비에서 받은 원본 syslog 를 줄 단위로 붙여넣으세요 (최대 20줄). 실제 수집기와 같은 코드로 파싱합니다.'),
    h('textarea', { id: 'devSample', rows: 6, class: 'mono', placeholder: '<14>Nov 17 14:05:45 PA-3220 paloalto: type=TRAFFIC srcip=…' },
      DEV.sample || ''),
    h('div', { class: 'map-tools' },
      h('button', { class: 'btn primary', onclick: runPreview }, '미리보기 실행'),
      h('button', { class: 'btn small ghost', onclick: loadRecentSample, title: '이 IP 에서 최근 수신된 원본 로그 5건' }, '최근 수신 로그 가져오기')),
    h('div', { id: 'devPreview' }));

  $('#devForm').replaceChildren(
    h('div', { class: 'dev-cols' },
      h('div', {}, basic, collect, asset),
      h('div', {}, fsec('③ Syslog 파싱', pbox), preview)),
    h('div', { class: 'dev-actions' },
      !isNew ? h('button', { class: 'btn ghost danger', onclick: deleteDevice }, '삭제') : null,
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn ghost', onclick: closeEditor }, '취소'),
      h('button', { class: 'btn primary', onclick: saveDevice }, isNew ? '등록' : '저장')),
    h('div', { id: 'devSaveResult' }));
}

function applyPreset(key) {
  const pr = PRESETS[key];
  if (!pr) return;
  const d = DEV.editing;
  d.parser = { ...blankDevice().parser, ...structuredClone(pr.parser) };
  if (!d.vendor) d.vendor = pr.vendor;
  if (!d.device_type) d.device_type = pr.device_type;
  DEV.sample = pr.sample;
  renderEditor();
  toast(`'${pr.label}' 설정을 채웠습니다. 미리보기로 확인하세요.`, 3500);
}

function previewKeys() {
  const p = DEV.editing.parser;
  if (p.type === 'csv') return p.csv_columns || [];
  if (p.type === 'regex') return [...(p.regex || '').matchAll(/\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>/g)].map(x => x[1]);
  const ev = DEV.lastPreview?.events?.find(e => e?.[p.raw_target]);
  if (!ev) return [];
  const out = [];
  const walk = (o, pre) => {
    for (const [k, v] of Object.entries(o)) {
      if (v && typeof v === 'object' && !Array.isArray(v) && p.type === 'json') walk(v, pre + k + '.');
      else out.push(pre + k);
    }
  };
  walk(ev[p.raw_target], '');
  return out;
}

function suggestMapping(keys) {
  const p = DEV.editing.parser;
  const have = new Set(p.mapping.map(x => x.target));
  let n = 0;
  for (const k of keys) {
    const leaf = k.split('.').pop();
    const hit = SUGGEST.find(([re]) => re.test(leaf));
    if (hit && !have.has(hit[1])) { p.mapping.push({ target: hit[1], source: k }); have.add(hit[1]); n++; }
  }
  toast(n ? `${n}개 매핑을 추천했습니다.` : '추천할 매핑이 없습니다.');
}

function cleanDevice() {
  const d = structuredClone(DEV.editing);
  for (const k of ['vendor', 'site', 'device_type', 'description']) if (!d[k]) d[k] = null;
  d.parser_id = d.parser_id || null;
  for (const k of ['product', 'os_version', 'owner_dept', 'hostname']) if (!d.asset[k]) d.asset[k] = null;
  const p = d.parser;
  p.match = p.match || null; p.regex = p.regex || null; p.event_category = p.event_category || null;
  p.mapping = p.mapping.filter(x => x.source);
  if (d.snmp && !d.snmp.enabled && !d.snmp.community && !d.snmp.sec_name) d.snmp = null;
  if (d.snmp) d.snmp.version = Number(d.snmp.version);
  delete d.id; delete d.created_at; delete d.updated_at;
  return d;
}

async function runPreview() {
  const out = $('#devPreview');
  const samples = $('#devSample').value.split('\n').map(x => x.trimEnd()).filter(Boolean).slice(0, 20);
  DEV.sample = $('#devSample').value;
  if (!samples.length) { toast('샘플 로그를 입력하세요.'); return; }
  const d = cleanDevice();
  out.replaceChildren(h('div', { class: 'loading' }, '파싱 중…'));
  try {
    const res = await api('/collect/parse-preview', { ip: d.ip || '0.0.0.0', name: d.name || 'preview', parser_id: d.parser_id,
      parser: d.parser, samples });
    DEV.lastPreview = res;
    renderPreview(res, samples, d.parser_id ? { type: 'builtin', raw_target: RAW_KEY[d.parser_id] || 'parsed' } : d.parser);
    DEV.renderMaps?.();
  } catch (e) { out.replaceChildren(h('div', { class: 'err' }, e.message)); }
}

function getPath(o, path) { return path.split('.').reduce((a, k) => (a == null ? a : a[k]), o); }

function renderPreview(res, samples, p) {
  const out = $('#devPreview');
  const shown = [...new Set(['@timestamp', 'host.name', 'process.name', ...TARGETS.map(t => t[0]),
    'log.parser', 'siem.action', 'siem.severity', 'siem.log_type', 'event.code', 'user.domain', 'user.target.name',
    'user.effective.name', 'process.command_line', 'threat.id', 'url.domain', 'url.category', 'network.transport',
    'source.bytes', 'destination.bytes'])];
  const okN = res.events.filter(e => e.log?.parser).length;
  out.replaceChildren(
    h('div', { class: 'pv-sum' }, p.type === 'auto' ? '자동 파싱 결과' : `${samples.length}줄 중 ${okN}줄 파싱 성공`),
    ...res.events.map((ev, i) => {
      const fail = (ev.tags || []).includes('device_parse_failure');
      const skipped = p.type !== 'auto' && !ev.log?.parser && !fail;
      const status = p.type === 'auto' ? ['자동', 'off'] : fail ? ['파싱 실패', 'bad'] : skipped ? ['적용 조건 불일치 — 건너뜀', 'warn'] : ['파싱 성공', 'ok'];
      const rows = shown.map(f => [f, getPath(ev, f)]).filter(([, v]) => v != null && v !== '');
      const raw = ev[p.raw_target];
      return h('details', { class: 'pv-ev', open: i < 3 },
        h('summary', {}, h('span', { class: 'st ' + status[1] }, '● ', status[0]), ' ', h('span', { class: 'mono pv-line' }, samples[i])),
        h('table', { class: 'pv-tbl' }, h('tbody', {}, rows.map(([f, v]) =>
          h('tr', {}, h('td', { class: 'mono' }, f), h('td', { class: 'hint' }, TARGET_LABEL[f] || ''), h('td', { class: 'mono key' }, typeof v === 'object' ? JSON.stringify(v) : String(v)))))),
        raw ? h('div', {}, h('div', { class: 'hint' }, `원본 필드 (${p.raw_target}.*) — 매핑에 쓸 수 있는 키`),
          h('div', { class: 'chips' }, Object.entries(raw).map(([k, v]) =>
            h('span', { class: 'chip', title: typeof v === 'object' ? JSON.stringify(v) : String(v) }, k, ' = ', String(typeof v === 'object' ? JSON.stringify(v) : v).slice(0, 40))))) : null,
        h('details', {}, h('summary', { class: 'hint' }, '저장될 문서 전체 (JSON)'), h('pre', { class: 'json' }, JSON.stringify(ev, null, 2))));
    }),
    res.vrl ? h('details', {}, h('summary', { class: 'hint' }, '생성된 Vector 파싱 코드 (VRL)'), h('pre', { class: 'json' }, res.vrl)) : null);
}

async function loadRecentSample() {
  const ip = (DEV.editing.ip || '').trim();
  if (!ip) { toast('IP 를 먼저 입력하세요.'); return; }
  try {
    const res = await api('/search', { index: 'logs-syslog-*', query: `log.source.ip:"${ip}"`, time_from: 'now-7d', time_to: 'now',
      size: 5, fields: ['event.original'] });
    const lines = (res.hits || []).map(x => x.source?.event?.original).filter(Boolean).map(s => s.trimEnd());
    if (!lines.length) { toast('최근 7일간 이 IP 에서 받은 로그가 없습니다.', 3500); return; }
    $('#devSample').value = lines.join('\n'); DEV.sample = $('#devSample').value;
    toast(`${lines.length}건 가져왔습니다.`);
  } catch (e) { toast(e.message, 4000); }
}

async function testCollect(kind) {
  const box = $('#collectTest');
  box.replaceChildren(h('div', { class: 'loading' }, `${kind.toUpperCase()} 테스트 중… (최대 40초)`));
  try {
    const d = cleanDevice();
    const r = DEV.editing.id ? await api(`/collect/devices/${DEV.editing.id}/test?kind=${kind}`, {})
      : await api(`/collect/test?kind=${kind}`, d);
    box.replaceChildren(h('div', { class: r.ok ? 'okmsg' : 'err' }, r.ok ? `${kind.toUpperCase()} 정상` : `${kind.toUpperCase()} 실패: ${r.error}`),
      r.lines?.length ? h('pre', { class: 'json' }, r.lines.slice(0, 5).join('\n')) : null);
  } catch (e) { box.replaceChildren(h('div', { class: 'err' }, e.message)); }
}

async function saveDevice() {
  const out = $('#devSaveResult');
  const d = cleanDevice();
  if (!d.name || !d.ip) { toast('이름과 IP 는 필수입니다.'); return; }
  out.replaceChildren(h('div', { class: 'loading' }, '저장하고 수집기에 반영하는 중…'));
  try {
    const id = DEV.editing.id;
    const r = id ? await api(`/collect/devices/${id}`, d, 'PUT') : await api('/collect/devices', d);
    const ap = r.apply || {};
    if (ap.error) {
      out.replaceChildren(h('div', { class: 'err' }, '저장은 됐지만 수집기 반영 실패:\n' + ap.error));
    } else {
      const v = ap.vector || {}, t = ap.telegraf || {};
      toast(`저장했습니다 · Vector ${v.changed ? (v.reloaded === false ? '반영 실패' : '반영') : '변경 없음'} · Telegraf ${t.changed ? (t.reloaded === false ? '반영 실패' : '반영') : '변경 없음'}`, 4000);
      DEV.editing = r.device;
      await loadDevices();
      openEditor(DEV.list.find(x => x.id === r.device.id) || r.device);
      $('#devSaveResult').replaceChildren(h('div', { class: 'okmsg' },
        '저장 완료. 새 로그부터 이 설정으로 파싱됩니다 (이미 저장된 로그는 바뀌지 않음).'));
    }
  } catch (e) { out.replaceChildren(h('div', { class: 'err' }, e.message)); }
}

async function deleteDevice() {
  const d = DEV.editing;
  if (!confirm(`'${d.name}' 장비를 삭제할까요? (이미 수집된 로그는 남습니다)`)) return;
  try { await api(`/collect/devices/${d.id}`, undefined, 'DELETE'); toast('삭제했습니다'); closeEditor(); await loadDevices(); }
  catch (e) { toast(e.message, 4000); }
}

async function showVrl(id) {
  try {
    const p = await api(`/collect/parsers/${id}`);
    const box = $('#devLib');
    box.hidden = false;
    box.replaceChildren(h('div', { class: 'dev-head' }, h('h2', {}, `VRL — ${p.name}`),
      h('button', { class: 'icon-btn', onclick: renderLibrary }, '←')), h('pre', { class: 'json' }, p.vrl));
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (e) { toast(e.message, 4000); }
}

function renderLibrary() {
  const box = $('#devLib');
  box.replaceChildren(
    h('div', { class: 'dev-head' }, h('h2', {}, `내장 파서 라이브러리 (${DEV.parsers.length}종) — 설계서 8.5 Parser Registry`),
      h('button', { class: 'icon-btn', title: '닫기', onclick: () => { box.hidden = true; } }, '×')),
    h('p', { class: 'hint' }, '장비 설정의 "③ Syslog 파싱 → 내장 파서"에서 선택합니다. ',
      '"형식 미확인" 파서는 공식 로그 형식 문서를 확보하지 못해 가정한 형식으로 동작하므로, 실제 장비 샘플로 검증한 뒤 운영에 사용하세요.'),
    h('div', { class: 'tbl-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['ID', '이름', '검증', '방식', '로그 유형', '인덱스', '사용 장비', '설명', ''].map(t => h('th', {}, t)))),
      h('tbody', {}, DEV.parsers.map(p => h('tr', {},
        h('td', { class: 'mono key' }, p.id), h('td', {}, p.name), h('td', {}, vbadge(p.verification)),
        h('td', { class: 'mono' }, p.method), h('td', {}, p.log_kinds.join(', ')), h('td', { class: 'mono' }, p.log_type),
        h('td', {}, p.devices.length ? p.devices.join(', ') : '-'),
        h('td', { class: 'note' }, p.note, ' ', /^https?:/.test(p.reference) ? h('a', { href: p.reference.split(' , ')[0], target: '_blank', rel: 'noopener' }, '[문서]') : h('span', { class: 'hint' }, `(${p.reference})`)),
        h('td', {}, h('button', { class: 'btn small ghost', onclick: () => showVrl(p.id) }, 'VRL'))))))));
}

function initDevices() {
  $('#devLibBtn').addEventListener('click', () => {
    const box = $('#devLib');
    box.hidden = !box.hidden;
    if (!box.hidden) renderLibrary();
  });
  $('#devAdd').addEventListener('click', () => openEditor(null));
  $('#devReload').addEventListener('click', loadDevices);
  $('#devSearch').addEventListener('input', renderDeviceList);
  $('#devClose').addEventListener('click', closeEditor);
}
document.addEventListener('DOMContentLoaded', initDevices);
