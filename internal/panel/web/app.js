// Kaze 面板前端:公共部分与用户端页面。管理端页面在 admin.js。
// 不依赖构建工具:Vue 3 全局版 + 模板字符串,随面板二进制一起内嵌分发。
const { createApp, reactive, ref, computed, onMounted, onUnmounted, watch } = Vue;

const store = reactive({
  site: { site_name: 'Kaze', allow_register: true, pay_enabled: false, pay_types: [] },
  user: null,
  token: localStorage.getItem('kaze_token') || '',
  toasts: [],
  route: location.hash.slice(1) || '/',
});

let toastSeq = 0;
function toast(msg, err) {
  // 用 id 而不是对象本身来找回这条提示:从响应式数组里取出来的元素是代理对象,和这里的原始对象不相等
  const id = ++toastSeq;
  store.toasts.push({ id, msg, err });
  setTimeout(() => { store.toasts = store.toasts.filter(x => x.id !== id); }, err ? 5000 : 2600);
}

function setToken(tok) {
  store.token = tok || '';
  if (tok) localStorage.setItem('kaze_token', tok); else localStorage.removeItem('kaze_token');
}

function logout() { setToken(''); store.user = null; }

async function api(method, path, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (store.token) headers.Authorization = 'Bearer ' + store.token;
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new Error('无法连接面板,请检查网络');
  }
  let data = null;
  try { data = await res.json(); } catch (e) { /* 空响应 */ }
  if (res.status === 401 && !path.startsWith('/api/auth/')) { logout(); throw new Error((data && data.error) || '登录已失效,请重新登录'); }
  if (!res.ok) { const err = new Error((data && data.error) || ('请求失败 (' + res.status + ')')); err.status = res.status; throw err; }
  return data;
}

// run 执行一个异步操作,失败时弹出错误提示。
async function run(fn, okMsg) {
  try { const v = await fn(); if (okMsg) toast(okMsg); return v === undefined ? true : v; }
  catch (e) { toast(e.message, true); return false; }
}

async function refreshUser() { store.user = await api('GET', '/api/me'); }

// ---- 格式化 ----
const fmt = {
  bytes(n) {
    n = Number(n) || 0;
    const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n : n.toFixed(n >= 100 ? 1 : 2)) + ' ' + u[i];
  },
  rate(bytesPerSec) {
    let n = (Number(bytesPerSec) || 0) * 8;
    const u = ['bps', 'Kbps', 'Mbps', 'Gbps'];
    let i = 0;
    while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return (i === 0 ? Math.round(n) : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
  },
  money(cents) { return '¥' + ((Number(cents) || 0) / 100).toFixed(2); },
  time(ts) {
    if (!ts) return '-';
    const d = new Date(ts * 1000), p = x => String(x).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  },
  date(ts) { return ts ? fmt.time(ts).slice(0, 10) : '-'; },
  dur(sec) {
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
    if (d) return d + ' 天 ' + h + ' 小时';
    if (h) return h + ' 小时 ' + m + ' 分';
    return m + ' 分钟';
  },
  limit(v, unit) { return v ? v + ' ' + unit : '不限'; },
  gb(bytes) { return +((Number(bytes) || 0) / 1073741824).toFixed(2); },
  toLocalInput(ts) {
    if (!ts) return '';
    const d = new Date(ts * 1000), p = x => String(x).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
  },
  fromLocalInput(s) { return s ? Math.floor(new Date(s).getTime() / 1000) : 0; },
};
const lines = s => String(s || '').split('\n').map(x => x.trim()).filter(Boolean);
const statusText = { ok: '运行中', paused: '已暂停', inactive: '已停用', offline: '节点离线', error: '同步失败' };
const statusTag = { ok: 'ok', paused: '', inactive: 'warn', offline: 'warn', error: 'bad' };
const orderType = { plan: '购买套餐', renew: '自动续费', recharge: '余额充值', redeem: '兑换码', admin: '管理员调整' };
const orderStatus = { paid: '已完成', pending: '待支付', cancelled: '已取消' };
const lbText = { round_robin: '轮询', random: '随机', least_conn: '最小连接数', ip_hash: '按来源 IP', failover: '主备(仅故障时切换)' };

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); }
  catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); ta.remove();
  }
  toast('已复制');
}

// poll 在组件存活期间按间隔重复执行 fn(页面隐藏时暂停)。
function poll(fn, ms) {
  let timer;
  onMounted(() => { fn(); timer = setInterval(() => { if (!document.hidden) fn(); }, ms); });
  onUnmounted(() => clearInterval(timer));
}

// ---- 通用组件 ----
const Modal = {
  props: { title: String, wide: Boolean },
  emits: ['close'],
  setup(props, { emit }) {
    const onKey = e => { if (e.key === 'Escape') emit('close'); };
    onMounted(() => document.addEventListener('keydown', onKey));
    onUnmounted(() => document.removeEventListener('keydown', onKey));
    return {};
  },
  template: `
  <div class="mask" @mousedown.self="$emit('close')">
    <div class="modal" :class="{wide}" role="dialog" aria-modal="true">
      <div class="modal-head"><h2>{{ title }}</h2><button type="button" aria-label="关闭" @click="$emit('close')">×</button></div>
      <div class="modal-body"><slot></slot></div>
      <div class="modal-foot" v-if="$slots.foot"><slot name="foot"></slot></div>
    </div>
  </div>`,
};

// 流量柱状图:上行(橙)叠在下行(青)之上。
const TrafficChart = {
  props: { points: { type: Array, default: () => [] }, unit: { type: String, default: 'hour' } },
  setup(props) {
    const W = 720, H = 190, L = 6, R = 6, T = 18, B = 22;
    const view = computed(() => {
      const pts = props.points || [];
      const max = Math.max(1, ...pts.map(p => p.up + p.down));
      const bw = (W - L - R) / Math.max(1, pts.length);
      const step = props.unit === 'hour' ? 4 : 5;
      const bars = pts.map((p, i) => {
        const hd = (H - T - B) * p.down / max, hu = (H - T - B) * p.up / max;
        const d = new Date(p.t * 1000);
        const label = props.unit === 'hour' ? String(d.getHours()).padStart(2, '0') + ':00' : (d.getMonth() + 1) + '/' + d.getDate();
        return {
          x: L + i * bw + bw * 0.16, w: bw * 0.68,
          yd: H - B - hd, hd, yu: H - B - hd - hu, hu,
          label, showLabel: (pts.length - 1 - i) % step === 0, cx: L + i * bw + bw / 2,
          tip: label + '  下行 ' + fmt.bytes(p.down) + ' / 上行 ' + fmt.bytes(p.up),
        };
      });
      const sum = pts.reduce((a, p) => a + p.up + p.down, 0);
      return { bars, max, sum };
    });
    return { view, W, H, B, T, fmt };
  },
  template: `
  <div>
    <svg class="chart" :viewBox="'0 0 ' + W + ' ' + H" preserveAspectRatio="none" role="img" :aria-label="'流量图,合计 ' + fmt.bytes(view.sum)">
      <line :x1="0" :x2="W" :y1="T" :y2="T"></line>
      <line :x1="0" :x2="W" :y1="H - B" :y2="H - B"></line>
      <text x="6" :y="T - 5">{{ fmt.bytes(view.max) }}</text>
      <g v-for="b in view.bars" :key="b.cx">
        <title>{{ b.tip }}</title>
        <rect class="down" :x="b.x" :y="b.yd" :width="b.w" :height="b.hd" rx="1.5"></rect>
        <rect class="up" :x="b.x" :y="b.yu" :width="b.w" :height="b.hu" rx="1.5"></rect>
        <text v-if="b.showLabel" :x="b.cx" :y="H - 6" text-anchor="middle">{{ b.label }}</text>
      </g>
    </svg>
  </div>`,
};

// 规则的线路表示:入口 → 出口 → 目标
const RouteLine = {
  props: { rule: Object, groups: Object },
  setup(props) {
    const group = id => props.groups[id];
    const name = id => (group(id) && group(id).name) || ('#' + id);
    return { group, name };
  },
  template: `
  <div class="route" :class="rule.status">
    <span class="hop">{{ name(rule.in_group) }}<b>:{{ rule.listen_port }}</b><em v-if="rule.tls_mode">TLS</em></span>
    <template v-if="rule.tls_mode === 'parent'"><span class="wire"></span><span class="hop tgt">按 SNI 分给子规则</span></template>
    <template v-else>
      <template v-if="rule.standalone && rule.standalone.endpoint"><span class="wire"></span>
        <span class="hop">独立单端<em>{{ rule.standalone.transport }}</em></span></template>
      <template v-else-if="rule.out_group"><span class="wire"></span>
        <span class="hop">{{ name(rule.out_group) }}<em v-if="group(rule.out_group) && group(rule.out_group).owner_id">自备</em><em v-else-if="group(rule.out_group) && group(rule.out_group).type === 'chain'">{{ group(rule.out_group).chain_hops }} 跳</em></span></template>
      <span class="wire"></span>
      <span class="hop tgt">{{ rule.targets[0] }}<em v-if="rule.targets.length > 1">等 {{ rule.targets.length }} 个</em><em v-if="rule.tls.origin_tls">TLS</em></span>
    </template>
  </div>`,
};

// ---- 登录 / 注册 ----
const LoginPage = {
  setup() {
    const mode = ref('login');
    const f = reactive({ username: '', password: '' });
    const busy = ref(false);
    async function submit() {
      busy.value = true;
      await run(async () => {
        const r = await api('POST', '/api/auth/' + mode.value, f);
        setToken(r.token);
        store.user = r.user;
        location.hash = '#/';
      });
      busy.value = false;
    }
    return { mode, f, busy, submit, store };
  },
  template: `
  <div class="login">
    <div class="login-art">
      <div>
        <a class="brand" style="padding:0;margin-bottom:48px" href="#/"><logo></logo>{{ store.site.site_name }}</a>
        <h1>把端口交给入口,把线路交给出口</h1>
        <p>建一条规则,选好入口和出口,流量就沿着加密隧道送到目标。用量、限速和到期时间都在这里管。</p>
      </div>
      <svg class="flow" viewBox="0 0 600 360" preserveAspectRatio="none" aria-hidden="true">
        <path d="M-10 300 C 140 300, 180 120, 330 120 S 520 40, 620 40" stroke="#4fd0c8"/>
        <path d="M-10 330 C 160 330, 220 200, 360 200 S 540 150, 620 150" stroke="#e9861f" style="animation-duration:3.1s"/>
        <path d="M-10 250 C 120 250, 160 60, 300 60 S 500 250, 620 250" stroke="#7fa3ad" style="animation-duration:3.8s"/>
      </svg>
    </div>
    <div class="login-form">
      <form @submit.prevent="submit">
        <h2>{{ mode === 'login' ? '登录' : '注册账号' }}</h2>
        <div class="field"><label for="lu">用户名</label><input id="lu" type="text" v-model.trim="f.username" autocomplete="username" required></div>
        <div class="field"><label for="lp">密码</label><input id="lp" type="password" v-model="f.password" :autocomplete="mode === 'login' ? 'current-password' : 'new-password'" required>
          <div class="hint" v-if="mode === 'register'">至少 8 位</div></div>
        <button class="btn primary" :disabled="busy">{{ mode === 'login' ? '登录' : '注册并登录' }}</button>
        <div class="switch" v-if="store.site.allow_register">
          <template v-if="mode === 'login'">还没有账号?<button type="button" class="link" @click="mode = 'register'">注册</button></template>
          <template v-else>已有账号?<button type="button" class="link" @click="mode = 'login'">登录</button></template>
        </div>
      </form>
    </div>
  </div>`,
};

// ---- 概览 ----
const OverviewPage = {
  setup() {
    const data = ref(null);
    const unit = ref('hour');
    poll(() => run(async () => { data.value = await api('GET', '/api/overview'); store.user = data.value.user; }), 15000);
    const u = computed(() => data.value ? data.value.user : store.user);
    const pct = computed(() => u.value.traffic_quota ? Math.min(100, 100 * u.value.traffic_used / u.value.traffic_quota) : 0);
    const state = computed(() => {
      const x = u.value, now = Date.now() / 1000;
      if (x.role === 'admin') return { ok: true, text: '管理员账号不受套餐限制' };
      if (!x.traffic_quota) return { ok: false, text: '还没有套餐,购买后才能创建转发规则', shop: true };
      if (x.expire_at && x.expire_at <= now) return { ok: false, text: '套餐已于 ' + fmt.time(x.expire_at) + ' 到期,规则已停用', shop: true };
      if (x.traffic_used >= x.traffic_quota) return { ok: false, text: '本期流量已用完,规则已停用', shop: true };
      return { ok: true, text: (x.plan_name || '自定义额度') + (x.expire_at ? ',' + fmt.date(x.expire_at) + ' 到期(还剩 ' + fmt.dur(x.expire_at - now) + ')' : ',长期有效') };
    });
    return { data, unit, u, pct, state, fmt };
  },
  template: `
  <div v-if="data">
    <div class="page-head"><div><h1>概览</h1></div></div>
    <div class="notice" v-if="data.announcement">{{ data.announcement }}</div>
    <div class="panel">
      <div class="usage">
        <div class="usage-main">
          <div class="sub">本期已用流量</div>
          <div class="usage-fig">{{ fmt.bytes(u.traffic_used) }}<small v-if="u.traffic_quota">/ {{ fmt.bytes(u.traffic_quota) }}</small></div>
          <div class="gauge" :class="{warn: pct >= 80 && pct < 100, bad: pct >= 100}" v-if="u.traffic_quota"><i :style="{width: pct + '%'}"></i></div>
          <p class="sub" style="margin-top:10px">{{ state.text }} <a v-if="state.shop" href="#/shop">去商城</a></p>
        </div>
        <dl class="facts" style="margin:0">
          <div class="fact"><dt>余额</dt><dd>{{ fmt.money(u.balance) }}</dd></div>
          <div class="fact"><dt>规则 / 自备单端</dt><dd>{{ u.rule_count }}<small v-if="u.role !== 'admin'"> / {{ u.max_rules }} 条</small><small v-if="u.role !== 'admin'"> · 单端 {{ u.self_group_count || 0 }}/{{ u.max_self_groups || 0 }}</small></dd></div>
          <div class="fact"><dt>限速</dt><dd>{{ u.speed_limit || '不限' }}<small v-if="u.speed_limit"> Mbps</small></dd></div>
          <div class="fact"><dt>连接数 / IP 数</dt><dd>{{ u.conn_limit || '不限' }}<small> / {{ u.ip_limit || '不限' }}</small></dd></div>
        </dl>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head">
        <h2>流量走势</h2>
        <div class="actions">
          <div class="legend"><span><i style="background:var(--teal)"></i>下行</span><span><i style="background:var(--amber)"></i>上行</span></div>
          <div class="seg"><button type="button" :class="{on: unit === 'hour'}" @click="unit = 'hour'">24 小时</button><button type="button" :class="{on: unit === 'day'}" @click="unit = 'day'">30 天</button></div>
        </div>
      </div>
      <div class="panel-body"><traffic-chart :points="unit === 'hour' ? data.hourly : data.daily" :unit="unit"></traffic-chart></div>
    </div>
  </div>`,
};

// ---- 转发规则 ----
const tlsFingerprints = ['chrome', 'firefox', 'safari', 'ios', 'edge', 'qq'];
function randHexKey() {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}
function blankStandalone() {
  return { endpoint: '', transport: 'tls', key: '', has_key: false, mux: true, mux_conns: 4, udp_over_tcp: false, sni: '', host: '', path: '/', fingerprint: '', cert_verify: '' };
}
function buildStandaloneCmd(o) {
  const origin = location.origin;
  const parts = ["bash <(curl -fsSL '" + origin + "/install.sh') -u '" + origin + "' --standalone"];
  const port = o.port || (o.endpoint && o.endpoint.includes(':') ? o.endpoint.split(':').pop() : '');
  if (port && /^\d+$/.test(String(port))) parts.push('--port', String(port));
  if (o.transport && o.transport !== 'tls') parts.push('--transport', o.transport);
  if (o.key) parts.push('--key', o.key);
  if (o.path && o.path !== '/' && ['ws', 'wss', 'http'].includes(o.transport)) parts.push('--path', o.path);
  if (o.target) parts.push('--target', o.target);
  if (o.allow_private === false) parts.push('--no-private');
  return parts.join(' ');
}
function blankRule() {
  return { id: 0, name: '', in_group: 0, out_group: 0, listen_port: '', proto: 'tcp+udp', targetsText: '', lb: 'round_robin',
    proxy_protocol: 0, speed_limit: 0, conn_limit: 0, ip_limit: 0,
    tls_mode: '', sniText: '', alpnText: '', cert_pem: '', key_pem: '', has_key: false, origin_tls: false, origin_sni: '', origin_verify: false,
    standalone: blankStandalone() };
}
const csv = s => String(s || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
const tlsModeText = { '': '普通转发', tls: 'TLS 入站(独占一个端口)', child: 'TLS 子规则(共享端口,按 SNI 分流)', parent: '共享 TLS 端口(供子规则挂载)' };

const RulesPage = {
  props: { all: Boolean },
  setup(props) {
    const rules = ref(null), groups = ref([]);
    const form = ref(null), batch = ref(null), diag = ref(null);
    const isAdmin = computed(() => store.user.role === 'admin');
    const gmap = computed(() => Object.fromEntries(groups.value.map(g => [g.id, g])));
    const inGroups = computed(() => groups.value.filter(g => g.type === 'in'));
    const outGroups = computed(() => groups.value.filter(g => g.type === 'out' || g.type === 'chain'));
    const load = () => run(async () => { rules.value = await api('GET', '/api/rules' + (props.all ? '?all=1' : '')); });
    const loadGroups = () => run(async () => { groups.value = await api('GET', '/api/groups' + (props.all ? '?all=1' : '')); });
    onMounted(loadGroups);
    poll(load, 10000);

    const canSelfSingle = inId => {
      const g = gmap.value[inId];
      if (!g || g.direct_mode === 2) return false;
      return isAdmin.value || (g.self_out_policy !== 1 && (store.user.max_self_groups || 0) > 0);
    };
    const canOfficialOut = inId => {
      const g = gmap.value[inId];
      if (!g || g.direct_mode === 2) return false;
      return isAdmin.value || g.self_out_policy !== 2;
    };
    function officialOutsFor(inId) {
      if (!canOfficialOut(inId)) return [];
      const g = gmap.value[inId];
      const allow = (g && g.allowed_out) || [];
      return outGroups.value.filter(o => !o.owner_id && (!allow.length || allow.includes(o.id)));
    }
    function selfOutsFor(inId) {
      if (!canSelfSingle(inId)) return [];
      return outGroups.value.filter(o => o.owner_id === store.user.id);
    }
    const canDirect = inId => {
      const g = gmap.value[inId];
      return !g || isAdmin.value || (g.direct_mode !== 1 && g.self_out_policy !== 2);
    };
    const host = r => { const g = gmap.value[r.in_group]; return g && g.hosts && g.hosts.length ? g.hosts[0] : ''; };
    const entry = r => host(r) ? host(r) + ':' + r.listen_port : '';
    const outLabel = (g, inId) => {
      if (g.owner_id) {
        const ig = gmap.value[inId];
        const extra = [];
        if (g.use_reverse) extra.push(ig && !ig.allow_self_reverse ? '反向未开启' : '反向');
        if (g.within_quota === false) extra.push('超额停用');
        return g.name + '(0x 自备,' + g.transport + (extra.length ? ',' + extra.join(' · ') : '') + ')';
      }
      return g.name + '(' + g.ratio + 'x,' + g.transport + ')';
    };

    // 某个入口组下可选的入站方式:受入口组的 TLS 入站策略约束,管理员不受限
    function modesFor(inId) {
      const g = gmap.value[inId];
      if (!g) return [''];
      const tlsOff = (g.blocked || []).includes('tls');
      const m = [];
      if (isAdmin.value || !g.tls_policy) m.push('');
      if (!tlsOff && (isAdmin.value || g.tls_policy < 2)) m.push('tls');
      if (!tlsOff && g.tls_ports.length) m.push('child');
      if (!tlsOff && isAdmin.value) m.push('parent');
      return m;
    }
    // 把表单调整到与所选入口、入站方式相容的状态
    function settle() {
      const f = form.value, g = gmap.value[f.in_group];
      const modes = modesFor(f.in_group);
      if (!modes.includes(f.tls_mode)) f.tls_mode = modes.length ? modes[0] : '';
      if (f.tls_mode === 'child' && g && !g.tls_ports.find(p => p.port === Number(f.listen_port))) f.listen_port = g.tls_ports.length ? g.tls_ports[0].port : '';
      const selfOuts = selfOutsFor(f.in_group), offOuts = officialOutsFor(f.in_group);
      if (f.out_group === -1 && !canSelfSingle(f.in_group)) f.out_group = 0;
      if (f.out_group > 0 && !selfOuts.find(o => o.id === f.out_group) && !offOuts.find(o => o.id === f.out_group)) f.out_group = 0;
      if (f.out_group === 0 && !canDirect(f.in_group)) {
        if (selfOuts.length) f.out_group = selfOuts[0].id;
        else if (offOuts.length) f.out_group = offOuts[0].id;
        else if (canSelfSingle(f.in_group)) f.out_group = -1;
      }
    }
    function onModeChange(prev) {
      const f = form.value;
      // 子规则的"端口"是共享端口,和普通规则的监听端口不是一回事:切换时清掉
      if ((prev === 'child') !== (f.tls_mode === 'child')) f.listen_port = '';
      settle();
    }

    function openNew() {
      const f = blankRule();
      if (inGroups.value.length) f.in_group = inGroups.value[0].id;
      f.standalone.key = randHexKey();
      form.value = f;
      settle();
    }
    function openEdit(r) {
      const f = Object.assign(blankRule(), r, {
        targetsText: r.targets.join('\n'), listen_port: r.listen_port,
        sniText: r.tls.sni.join(', '), alpnText: r.tls.alpn.join(', '), cert_pem: r.tls.cert_pem || '', key_pem: '', has_key: !!r.tls.has_key,
        origin_tls: r.tls.origin_tls, origin_sni: r.tls.origin_sni || '', origin_verify: r.tls.origin_verify,
        standalone: Object.assign(blankStandalone(), r.standalone || {}),
      });
      if (r.standalone && r.standalone.endpoint) f.out_group = -1;
      form.value = f;
    }
    function standalonePayload(st) {
      return {
        endpoint: st.endpoint, transport: st.transport, key: st.key, mux: !!st.mux, mux_conns: Number(st.mux_conns) || 4,
        udp_over_tcp: !!st.udp_over_tcp, sni: st.sni, host: st.host, path: st.path || '/', fingerprint: st.fingerprint, cert_verify: st.cert_verify,
      };
    }
    async function save() {
      const f = form.value;
      const isSt = f.tls_mode !== 'parent' && f.out_group === -1;
      const body = { name: f.name, in_group: f.in_group, out_group: isSt ? 0 : f.out_group, listen_port: Number(f.listen_port) || 0, proto: f.proto,
        targets: lines(f.targetsText), lb: f.lb, proxy_protocol: Number(f.proxy_protocol), speed_limit: Number(f.speed_limit) || 0,
        conn_limit: Number(f.conn_limit) || 0, ip_limit: Number(f.ip_limit) || 0, tls_mode: f.tls_mode,
        tls: { sni: csv(f.sniText), alpn: csv(f.alpnText), cert_pem: f.cert_pem, key_pem: f.key_pem,
          origin_tls: f.origin_tls, origin_sni: f.origin_sni, origin_verify: f.origin_verify },
        standalone: isSt ? standalonePayload(f.standalone) : null };
      const ok = await run(() => f.id ? api('PUT', '/api/rules/' + f.id, body) : api('POST', '/api/rules', body), f.id ? '规则已保存' : '规则已创建');
      if (ok) { form.value = null; load(); loadGroups(); if (!props.all) refreshUser().catch(() => {}); }
    }
    async function togglePause(r) {
      if (await run(() => api('POST', '/api/rules/' + r.id + '/pause', { paused: !r.paused }), r.paused ? '规则已恢复' : '规则已暂停')) { load(); loadGroups(); }
    }
    async function remove(r) {
      const what = r.tls_mode === 'child' ? 'SNI ' + r.tls.sni.join('、') + ' 会立即停止转发。' : '端口 ' + r.listen_port + ' 会立即停止转发。';
      if (!confirm('删除规则"' + r.name + '"?' + what)) return;
      if (await run(() => api('DELETE', '/api/rules/' + r.id), '规则已删除')) { load(); loadGroups(); if (!props.all) refreshUser().catch(() => {}); }
    }
    async function runDiag(r) {
      diag.value = { rule: r, hops: null };
      const res = await run(() => api('POST', '/api/rules/' + r.id + '/diag'));
      if (diag.value && diag.value.rule === r) diag.value.hops = res ? res.hops : [];
    }
    function openBatch() {
      const inId = inGroups.value.length ? inGroups.value[0].id : 0;
      const b = { in_group: inId, out_group: 0, proto: 'tcp+udp', text: '', standalone: blankStandalone() };
      b.standalone.key = randHexKey();
      if (inId && !canDirect(inId)) {
        const s = selfOutsFor(inId), o = officialOutsFor(inId);
        if (s.length) b.out_group = s[0].id;
        else if (o.length) b.out_group = o[0].id;
        else if (canSelfSingle(inId)) b.out_group = -1;
      }
      batch.value = b;
    }
    async function saveBatch() {
      const b = batch.value;
      const isSt = b.out_group === -1;
      const body = { in_group: b.in_group, out_group: isSt ? 0 : b.out_group, proto: b.proto, text: b.text,
        standalone: isSt ? standalonePayload(b.standalone) : null };
      const res = await run(() => api('POST', '/api/rules/batch', body));
      if (res) { toast('已导入 ' + res.created + ' 条规则'); batch.value = null; load(); refreshUser().catch(() => {}); }
    }
    const kind = r => r.tls_mode === 'parent' ? '共享 TLS 端口' : r.tls_mode ? 'TLS 入站' : r.proto.toUpperCase();
    const usesTLS = tr => tr === 'tls' || tr === 'wss';
    return { rules, groups, gmap, inGroups, outGroups, form, batch, diag, canSelfSingle, officialOutsFor, selfOutsFor, canDirect, entry, outLabel, modesFor, settle, onModeChange,
      openNew, openEdit, save, togglePause, remove, runDiag, openBatch, saveBatch, kind, usesTLS, tlsFingerprints, randHexKey, buildStandaloneCmd, fmt, statusText, statusTag, lbText, tlsModeText, copyText, store };
  },
  template: `
  <div>
    <div class="page-head">
      <div><h1>{{ all ? '全部规则' : '转发规则' }}</h1><p class="sub" v-if="!all && store.user.role !== 'admin'">已用 {{ store.user.rule_count }} / {{ store.user.max_rules }} 条</p></div>
      <div class="actions" v-if="!all"><button class="btn" @click="openBatch">批量导入</button><button class="btn primary" @click="openNew">新建规则</button></div>
    </div>
    <div class="panel">
      <div class="empty" v-if="rules && !rules.length"><b>还没有转发规则</b>{{ all ? '用户创建规则后会出现在这里。' : '新建一条规则,选择入口和目标地址即可开始转发。' }}</div>
      <div class="scroll-x" v-else-if="rules">
        <table class="stack-sm">
          <thead><tr><th>规则</th><th>线路</th><th class="r">上行 / 下行</th><th>状态</th><th></th></tr></thead>
          <tbody>
            <tr v-for="r in rules" :key="r.id">
              <td><div class="rule-name">{{ r.name }}</div>
                <div class="sub"><template v-if="all">{{ r.username }}</template>
                  <button v-else-if="entry(r)" class="link muted num" style="padding:0" title="复制入口地址" @click="copyText(entry(r))">{{ entry(r) }}</button></div>
                <div class="sub dim kind">{{ kind(r) }}</div></td>
              <td><route-line :rule="r" :groups="gmap"></route-line>
                <div class="sub kind" style="margin-top:4px" v-if="r.tls.sni.length">SNI
                  <button v-for="n in r.tls.sni" :key="n" class="link muted num" title="复制 SNI" @click="copyText(n)">{{ n }}</button></div>
                <div class="rule-err" v-if="r.error">{{ r.error }}</div></td>
              <td class="r num updown"><template v-if="r.tls_mode !== 'parent'"><div>{{ fmt.bytes(r.traffic_up) }}</div><div>{{ fmt.bytes(r.traffic_down) }}</div></template></td>
              <td><span class="tag" :class="statusTag[r.status]">{{ statusText[r.status] }}</span></td>
              <td class="ops">
                <button class="link" @click="runDiag(r)">诊断</button>
                <button class="link" @click="togglePause(r)">{{ r.paused ? '恢复' : '暂停' }}</button>
                <button class="link" @click="openEdit(r)">编辑</button>
                <button class="link danger" @click="remove(r)">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <modal v-if="form" :title="form.id ? '编辑规则' : '新建规则'" @close="form = null">
      <form id="rule-form" @submit.prevent="save">
        <div class="field"><label>名称</label><input type="text" v-model.trim="form.name" maxlength="64" placeholder="留空则自动命名"></div>
        <div class="grid2">
          <div class="field"><label>入口</label>
            <select v-model.number="form.in_group" @change="settle">
              <option v-for="g in inGroups" :key="g.id" :value="g.id">{{ g.name }}({{ g.ratio }}x)</option>
            </select></div>
          <div class="field"><label>入站方式</label>
            <select :value="form.tls_mode" @change="e => { const prev = form.tls_mode; form.tls_mode = e.target.value; onModeChange(prev); }">
              <option v-for="m in modesFor(form.in_group)" :key="m" :value="m">{{ tlsModeText[m] }}</option>
            </select></div>
        </div>
        <p class="hint" style="margin:-6px 0 14px" v-if="form.tls_mode === 'tls'">入口在这个端口上完成 TLS 握手,把解密后的流量送往目标。客户端要用 TLS 连接入口。</p>
        <p class="hint" style="margin:-6px 0 14px" v-else-if="form.tls_mode === 'child'">多条规则共用一个 TLS 端口,入口按客户端握手时带的 SNI 决定交给哪条规则。</p>
        <p class="hint" style="margin:-6px 0 14px" v-else-if="form.tls_mode === 'parent'">只负责监听端口和完成 TLS 握手,自己不转发。用户可以把子规则挂到这个端口上。</p>

        <div class="grid2">
          <div class="field" v-if="form.tls_mode === 'child'"><label>共享 TLS 端口</label>
            <select v-model.number="form.listen_port">
              <option v-for="p in (gmap[form.in_group] ? gmap[form.in_group].tls_ports : [])" :key="p.port" :value="p.port">{{ p.port }}({{ p.name }})</option>
            </select></div>
          <div class="field" v-else><label>监听端口</label><input type="number" v-model="form.listen_port" min="0" max="65535" placeholder="留空自动分配">
            <div class="hint" v-if="gmap[form.in_group]">可用端口 {{ gmap[form.in_group].port_range }}</div></div>
          <div class="field" v-if="form.tls_mode !== 'parent'"><label>出口</label>
            <select v-model.number="form.out_group">
              <option v-if="canDirect(form.in_group)" :value="0">直接转发(不经出口)</option>
              <option v-if="canSelfSingle(form.in_group)" :value="-1">独立单端(直填地址与密钥)</option>
              <optgroup v-if="selfOutsFor(form.in_group).length" label="我的自备单端">
                <option v-for="g in selfOutsFor(form.in_group)" :key="g.id" :value="g.id">{{ outLabel(g, form.in_group) }}</option>
              </optgroup>
              <optgroup v-if="officialOutsFor(form.in_group).length" label="公共出口线路">
                <option v-for="g in officialOutsFor(form.in_group)" :key="g.id" :value="g.id">{{ outLabel(g, form.in_group) }}</option>
              </optgroup>
            </select>
            <div class="hint">{{ form.out_group === -1 ? '不接入面板的落地机器,仅按入口倍率计费' : '计费倍率为入口与出口之和(自备单端为 0x)' }}</div></div>
        </div>

        <template v-if="form.tls_mode !== 'parent' && form.out_group === -1">
          <div style="border:1px solid var(--line);border-radius:8px;padding:14px 14px 2px;margin-bottom:14px;background:#f8fbfb">
            <div class="grid2">
              <div class="field"><label>单端节点地址 (主机:端口)</label>
                <input type="text" v-model.trim="form.standalone.endpoint" required placeholder="1.2.3.4:8443"></div>
              <div class="field"><label>隧道传输层</label>
                <select v-model="form.standalone.transport">
                  <option value="tls">TLS(推荐)</option><option value="wss">WebSocket + TLS</option>
                  <option value="http">HTTP 伪装</option><option value="ws">WebSocket</option><option value="tcp">TCP(仅专线)</option>
                </select></div>
            </div>
            <div class="field"><label>预共享密钥 (64 位 hex)</label>
              <div style="display:flex;gap:8px">
                <input type="text" class="num" v-model.trim="form.standalone.key" :required="!form.standalone.has_key" :placeholder="form.standalone.has_key ? '已保存,留空则不修改' : '点击右侧生成或粘贴对端密钥'">
                <button type="button" class="btn" @click="form.standalone.key = randHexKey()">随机生成</button>
                <button type="button" class="btn" v-if="form.standalone.key" @click="copyText(buildStandaloneCmd(form.standalone))">复制部署命令</button>
              </div>
              <div class="hint" v-if="form.standalone.key">在落地 VPS 运行 <code>install.sh --standalone</code> 或 <code>kaze-node -standalone</code> 并使用同一个密钥与端口。</div>
            </div>
            <details class="more">
              <summary>独立单端高级选项(复用、TLS 指纹、证书校验)</summary>
              <div class="grid2">
                <label class="check" style="margin-top:6px"><input type="checkbox" v-model="form.standalone.mux" :disabled="['ws','wss'].includes(form.standalone.transport)">多路复用</label>
                <label class="check" style="margin-top:6px"><input type="checkbox" v-model="form.standalone.udp_over_tcp">UDP 走隧道 (UDP over TCP)</label>
              </div>
              <div class="grid3">
                <div class="field"><label>复用连接数</label><input type="number" min="1" max="32" v-model="form.standalone.mux_conns"></div>
                <div class="field"><label>TLS 握手指纹</label><select v-model="form.standalone.fingerprint" :disabled="!usesTLS(form.standalone.transport)">
                  <option value="">默认</option><option v-for="fp in tlsFingerprints" :key="fp" :value="fp">{{ fp }}</option></select></div>
                <div class="field"><label>TLS SNI</label><input type="text" v-model.trim="form.standalone.sni" placeholder="自动" :disabled="!usesTLS(form.standalone.transport)"></div>
              </div>
              <div class="grid2" v-if="['ws','wss','http'].includes(form.standalone.transport)">
                <div class="field"><label>Host 头</label><input type="text" v-model.trim="form.standalone.host" placeholder="留空用单端地址"></div>
                <div class="field"><label>请求路径</label><input type="text" v-model.trim="form.standalone.path" placeholder="/"></div>
              </div>
              <div class="field" v-if="usesTLS(form.standalone.transport)"><label>对端证书校验</label>
                <input type="text" v-model.trim="form.standalone.cert_verify" placeholder="留空则按密钥自动派生并固定校验(推荐); 经 CDN 填 ca; 或填 64 位 sha256 指纹"></div>
            </details>
          </div>
        </template>

        <template v-if="form.tls_mode === 'tls' || form.tls_mode === 'child'">
          <div class="grid2">
            <div class="field"><label>SNI</label><input type="text" v-model.trim="form.sniText" :required="form.tls_mode === 'child'" placeholder="app.example.com">
              <div class="hint">{{ form.tls_mode === 'child' ? '只有带这个 SNI 的连接会交给这条规则,多个用逗号分隔。' : '只接受带这些 SNI 的连接,多个用逗号分隔;留空则不检查。' }}
                <template v-if="gmap[form.in_group] && (gmap[form.in_group].allowed_hosts || []).length">该入口只允许以 {{ gmap[form.in_group].allowed_hosts.join('、') }} 结尾的域名。</template></div></div>
            <div class="field"><label>ALPN</label><input type="text" v-model.trim="form.alpnText" placeholder="h2, http/1.1">
              <div class="hint">留空则不协商。填了以后,客户端声明的协议必须在其中。</div></div>
          </div>
          <div class="grid2">
            <div class="field"><label>送到目标时</label>
              <select v-model="form.origin_tls"><option :value="false">明文(入口已解密)</option><option :value="true">再用 TLS 加密一次</option></select></div>
            <div class="field" v-if="form.origin_tls"><label>目标的 SNI</label><input type="text" v-model.trim="form.origin_sni" placeholder="留空则用目标主机名">
              <label class="check" style="margin:8px 0 0"><input type="checkbox" v-model="form.origin_verify">校验目标的证书</label></div>
          </div>
        </template>
        <details class="more" v-if="form.tls_mode" :open="!!form.cert_pem">
          <summary>使用自己的证书</summary>
          <div class="field"><label>证书 (PEM)</label><textarea class="code" rows="4" v-model="form.cert_pem" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
          <div class="field"><label>私钥 (PEM)</label><textarea class="code" rows="4" v-model="form.key_pem" spellcheck="false" :placeholder="form.has_key ? '已保存,留空则不修改' : '-----BEGIN PRIVATE KEY-----'"></textarea>
            <div class="hint">{{ form.tls_mode === 'parent' ? '没有自带证书的子规则会用这张证书(适合通配符证书)。留空则为每条子规则自动签发自签名证书。' : '留空则由入口自动签发自签名证书,客户端需要关闭证书校验。' }}</div></div>
        </details>

        <template v-if="form.tls_mode !== 'parent'">
          <div class="grid2" v-if="!form.tls_mode">
            <div class="field"><label>协议</label>
              <select v-model="form.proto"><option value="tcp+udp">TCP + UDP</option><option value="tcp">仅 TCP</option><option value="udp">仅 UDP</option></select></div>
          </div>
          <div class="field"><label>转发目标</label>
            <textarea class="code" rows="3" v-model="form.targetsText" placeholder="example.com:443" required></textarea>
            <div class="hint">每行一个 主机:端口。填多个时按下面的策略做负载均衡。</div></div>
          <details class="more" :open="form.lb !== 'round_robin' || form.proxy_protocol || form.speed_limit || form.conn_limit || form.ip_limit">
            <summary>负载均衡、PROXY protocol 与限制</summary>
            <div class="grid2">
              <div class="field"><label>多目标策略</label><select v-model="form.lb"><option v-for="(t, k) in lbText" :key="k" :value="k">{{ t }}</option></select></div>
              <div class="field"><label>PROXY protocol</label><select v-model.number="form.proxy_protocol"><option :value="0">关闭</option><option :value="1">v1</option><option :value="2">v2</option></select>
                <div class="hint">向目标传递访客真实 IP,目标需支持</div></div>
            </div>
            <div class="grid3">
              <div class="field"><label>限速 (Mbps)</label><input type="number" min="0" v-model="form.speed_limit"></div>
              <div class="field"><label>连接数</label><input type="number" min="0" v-model="form.conn_limit"></div>
              <div class="field"><label>来源 IP 数</label><input type="number" min="0" v-model="form.ip_limit"></div>
            </div>
            <div class="hint">填 0 表示不限。规则级限制与账号级限制同时生效。</div>
          </details>
        </template>
      </form>
      <template #foot><button class="btn" @click="form = null">取消</button><button class="btn primary" form="rule-form">{{ form.id ? '保存规则' : '创建规则' }}</button></template>
    </modal>

    <modal v-if="batch" title="批量导入规则" @close="batch = null">
      <div class="grid2">
        <div class="field"><label>入口</label><select v-model.number="batch.in_group"><option v-for="g in inGroups" :key="g.id" :value="g.id">{{ g.name }}</option></select></div>
        <div class="field"><label>出口</label><select v-model.number="batch.out_group">
          <option v-if="canDirect(batch.in_group)" :value="0">直接转发(不经出口)</option>
          <option v-if="canSelfSingle(batch.in_group)" :value="-1">独立单端(直填地址与密钥)</option>
          <optgroup v-if="selfOutsFor(batch.in_group).length" label="我的自备单端"><option v-for="g in selfOutsFor(batch.in_group)" :key="g.id" :value="g.id">{{ g.name }}</option></optgroup>
          <optgroup v-if="officialOutsFor(batch.in_group).length" label="公共出口线路"><option v-for="g in officialOutsFor(batch.in_group)" :key="g.id" :value="g.id">{{ g.name }}</option></optgroup>
        </select></div>
      </div>
      <div class="grid2" v-if="batch.out_group === -1">
        <div class="field"><label>独立单端地址</label><input type="text" v-model.trim="batch.standalone.endpoint" placeholder="1.2.3.4:8443"></div>
        <div class="field"><label>传输层 / 密钥</label>
          <div style="display:flex;gap:6px"><select style="width:110px" v-model="batch.standalone.transport"><option value="tls">tls</option><option value="wss">wss</option><option value="http">http</option><option value="ws">ws</option><option value="tcp">tcp</option></select>
            <input type="text" class="num" v-model.trim="batch.standalone.key" placeholder="64位密钥"></div></div>
      </div>
      <div class="field"><label>规则列表</label>
        <textarea class="code" rows="8" v-model="batch.text" placeholder="名称#监听端口#目标地址#目标端口&#10;游戏服##203.0.113.8#25565"></textarea>
        <div class="hint">每行一条普通转发规则,监听端口留空则自动分配。任意一行有误时整批都不会导入。</div></div>
      <template #foot><button class="btn" @click="batch = null">取消</button><button class="btn primary" @click="saveBatch">导入规则</button></template>
    </modal>

    <modal v-if="diag" :title="'链路诊断:' + diag.rule.name" @close="diag = null">
      <p class="sub" v-if="!diag.hops">正在让各节点测量到下一跳的连通情况…</p>
      <table v-else-if="diag.hops.length">
        <thead><tr><th>从</th><th>到</th><th class="r">耗时</th></tr></thead>
        <tbody><tr v-for="(h, i) in diag.hops" :key="i">
          <td>{{ h.from }}</td><td>{{ h.to }}</td>
          <td class="r"><span v-if="h.error" class="tag bad" style="white-space:normal">{{ h.error }}</span><span v-else-if="h.ms" class="num">{{ h.ms.toFixed(1) }} ms</span><span v-else class="tag ok">正常</span></td>
        </tr></tbody>
      </table>
      <p class="sub" v-else>没有拿到诊断结果,入口或出口节点可能不在线。</p>
    </modal>
  </div>`,
};

// ---- 节点状态(探针)----
const StatusPage = {
  setup() {
    const groups = ref(null);
    poll(() => run(async () => { groups.value = await api('GET', '/api/status'); }), 5000);
    const pct = (a, b) => b ? Math.min(100, 100 * a / b) : 0;
    return { groups, pct, fmt, now: () => Date.now() / 1000 };
  },
  template: `
  <div>
    <div class="page-head"><div><h1>节点状态</h1><p class="sub">每 5 秒刷新一次</p></div></div>
    <div class="panel" v-if="groups && !groups.length"><div class="empty"><b>暂时没有可用的节点</b>管理员添加设备组并对接机器后,状态会显示在这里。</div></div>
    <div class="panel" v-for="g in groups" :key="g.id">
      <div class="panel-head"><h2>{{ g.name }} <span class="tag">{{ g.type === 'in' ? '入口' : '出口' }}</span></h2></div>
      <div class="empty" v-if="!g.nodes.length">这个设备组还没有对接机器。</div>
      <div class="scroll-x" v-else>
        <table>
          <thead><tr><th>机器</th><th>CPU</th><th>内存</th><th class="r">负载</th><th class="r">上传 / 下载</th><th class="r">连接</th><th class="r">在线时长</th><th>版本</th></tr></thead>
          <tbody>
            <tr v-for="n in g.nodes" :key="n.id">
              <td><span class="dot" :class="n.online ? 'on' : 'off'"></span>{{ n.hostname || '未命名' }}<span class="sub num" v-if="n.ip"> {{ n.ip }}</span>
                <span class="tag" :class="n.metrics.rev_up < n.metrics.rev_total ? 'warn' : 'ok'" v-if="n.online && n.metrics && n.metrics.rev_total"
                  :title="g.type === 'in' ? '已有出口接入的出口组数 / 允许接入的出口组数' : '已连上的入口机器数 / 需要连入的入口机器数'">反向隧道 {{ n.metrics.rev_up || 0 }}/{{ n.metrics.rev_total }}</span>
                <div class="rule-err" v-if="n.error">{{ n.error }}</div></td>
              <template v-if="n.online && n.metrics">
                <td><span class="meter" :class="{hot: n.metrics.cpu > 80}"><i :style="{width: n.metrics.cpu + '%'}"></i></span><span class="num">{{ n.metrics.cpu.toFixed(0) }}%</span></td>
                <td><span class="meter" :class="{hot: pct(n.metrics.mem_used, n.metrics.mem_total) > 85}"><i :style="{width: pct(n.metrics.mem_used, n.metrics.mem_total) + '%'}"></i></span><span class="num">{{ fmt.bytes(n.metrics.mem_used) }}</span></td>
                <td class="r num">{{ n.metrics.load1.toFixed(2) }}</td>
                <td class="r num">{{ fmt.rate(n.metrics.tx_rate) }} / {{ fmt.rate(n.metrics.rx_rate) }}</td>
                <td class="r num">{{ n.metrics.tcp_conns }}<span class="dim" v-if="n.metrics.udp_sess"> + {{ n.metrics.udp_sess }} UDP</span></td>
                <td class="r">{{ fmt.dur(n.metrics.uptime) }}</td>
              </template>
              <td v-else colspan="6" class="dim">{{ n.online ? '等待上报…' : '离线,最后在线 ' + fmt.time(n.last_seen) }}</td>
              <td class="num">{{ n.version }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>`,
};

// ---- 商城 ----
const ShopPage = {
  setup() {
    const plans = ref([]), orders = ref([]);
    const code = ref(''), recharge = ref(null);
    const load = () => run(async () => {
      [plans.value, orders.value] = await Promise.all([api('GET', '/api/plans'), api('GET', '/api/orders')]);
      await refreshUser();
    });
    onMounted(load);
    async function buy(p) {
      const renew = store.user.plan_id === p.id && store.user.expire_at > Date.now() / 1000;
      const tip = renew ? '续费后到期时间顺延 ' + p.days + ' 天,已用流量清零。' : '新套餐立即生效,已用流量清零' + (store.user.plan_id ? ',原套餐剩余时长不保留。' : '。');
      if (!confirm('用余额 ' + fmt.money(p.price) + ' 购买"' + p.name + '"?\n' + tip)) return;
      if (await run(() => api('POST', '/api/plans/' + p.id + '/buy'), '已购买 ' + p.name)) load();
    }
    async function redeem() {
      if (!code.value.trim()) return;
      const r = await run(() => api('POST', '/api/redeem', { code: code.value.trim() }));
      if (r) { toast(r.message); code.value = ''; load(); }
    }
    function openRecharge() { recharge.value = { amount: 50, method: (store.site.pay_types || [])[0] || 'alipay' }; }
    async function pay() {
      const r = await run(() => api('POST', '/api/recharge', { amount: Number(recharge.value.amount), method: recharge.value.method }));
      if (r) location.href = r.url;
    }
    async function setRenew(e) {
      const enabled = e.target.checked;
      if (await run(() => api('POST', '/api/me/auto_renew', { enabled }), enabled ? '已开启自动续费' : '已关闭自动续费')) store.user.auto_renew = enabled;
      else e.target.checked = !enabled;
    }
    const payName = { alipay: '支付宝', wxpay: '微信支付', qqpay: 'QQ 钱包', usdt: 'USDT' };
    return { plans, orders, code, recharge, buy, redeem, openRecharge, pay, setRenew, fmt, store, orderType, orderStatus, payName };
  },
  template: `
  <div>
    <div class="page-head"><div><h1>商城</h1></div></div>
    <div class="panel">
      <div class="panel-body" style="display:flex;gap:28px;flex-wrap:wrap;align-items:flex-end">
        <div><div class="sub">余额</div><div class="usage-fig" style="font-size:34px">{{ fmt.money(store.user.balance) }}</div></div>
        <button class="btn primary" v-if="store.site.pay_enabled" @click="openRecharge">充值</button>
        <form style="display:flex;gap:8px;flex:1;min-width:260px;max-width:420px" @submit.prevent="redeem">
          <input type="text" v-model="code" placeholder="输入兑换码" aria-label="兑换码">
          <button class="btn">兑换</button>
        </form>
        <label class="check" style="margin:0 0 6px"><input type="checkbox" :checked="store.user.auto_renew" @change="setRenew">到期时用余额自动续费</label>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><h2>套餐</h2><span class="sub" v-if="store.user.plan_name">当前:{{ store.user.plan_name }}</span></div>
      <div class="empty" v-if="!plans.length"><b>暂时没有在售套餐</b>请联系管理员开通。</div>
      <div class="scroll-x" v-else>
        <table>
          <thead><tr><th>套餐</th><th class="r">流量</th><th class="r">时长</th><th class="r">规则数</th><th class="r">自备单端</th><th class="r">限速</th><th class="r">价格</th><th></th></tr></thead>
          <tbody>
            <tr v-for="p in plans" :key="p.id">
              <td><div class="plan-name">{{ p.name }} <span class="tag ok" v-if="store.user.plan_id === p.id">使用中</span></div><div class="sub" v-if="p.description">{{ p.description }}</div></td>
              <td class="r num">{{ fmt.bytes(p.traffic) }}</td>
              <td class="r num">{{ p.days ? p.days + ' 天' : '不限期' }}</td>
              <td class="r num">{{ p.max_rules }}</td>
              <td class="r num">{{ p.max_self_groups ? p.max_self_groups + ' 个' : '不支持' }}</td>
              <td class="r num">{{ fmt.limit(p.speed_limit, 'Mbps') }}</td>
              <td class="r"><span class="price">{{ fmt.money(p.price) }}</span></td>
              <td class="ops"><button class="btn sm primary" @click="buy(p)">{{ store.user.plan_id === p.id ? '续费' : '购买' }}</button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><h2>订单记录</h2></div>
      <div class="empty" v-if="!orders.length">还没有订单。</div>
      <div class="scroll-x" v-else>
        <table>
          <thead><tr><th>时间</th><th>类型</th><th>说明</th><th class="r">金额</th><th>状态</th><th>订单号</th></tr></thead>
          <tbody><tr v-for="o in orders" :key="o.id">
            <td class="num">{{ fmt.time(o.created_at) }}</td><td>{{ orderType[o.type] || o.type }}</td><td>{{ o.note }}</td>
            <td class="r num">{{ fmt.money(o.amount) }}</td>
            <td><span class="tag" :class="o.status === 'paid' ? 'ok' : ''">{{ orderStatus[o.status] || o.status }}</span></td>
            <td class="num dim">{{ o.order_no }}</td>
          </tr></tbody>
        </table>
      </div>
    </div>
    <modal v-if="recharge" title="余额充值" @close="recharge = null">
      <div class="field"><label>金额(元)</label><input type="number" min="1" step="0.01" v-model="recharge.amount"></div>
      <div class="field"><label>支付方式</label><select v-model="recharge.method"><option v-for="t in store.site.pay_types" :key="t" :value="t">{{ payName[t] || t }}</option></select></div>
      <p class="sub">点击后会跳转到支付页面,支付完成后余额自动到账。</p>
      <template #foot><button class="btn" @click="recharge = null">取消</button><button class="btn primary" @click="pay">去支付</button></template>
    </modal>
  </div>`,
};

// ---- 我的单端(模式一:自备单端设备组;模式二:独立单端命令生成)----
function blankSingleGroup() {
  return {
    id: 0, name: '', note: '', advanced: false, json: '',
    config: {
      transport: 'tls', mux: true, mux_conns: 4, tunnel_port: 0, connect_host: '', connect_port: 0,
      sni: '', ws_host: '', ws_path: '/', cdn: false, cdn_tls: true, udp_over_tcp: false,
      fingerprint: '', allow_private: true, use_reverse: false, max_fail: 3, fail_timeout: 30,
    },
  };
}

const SingleEndPage = {
  setup() {
    const data = ref(null), form = ref(null), install = ref(null);
    const stGen = reactive({ port: 8443, transport: 'tls', key: randHexKey(), path: '/', target: '', allow_private: true });
    const load = () => run(async () => { data.value = await api('GET', '/api/single-groups'); });
    poll(load, 8000);
    const usesTLS = c => c.cdn ? c.cdn_tls : (c.transport === 'tls' || c.transport === 'wss');
    const forcedMux = c => c.cdn || c.transport === 'ws' || c.transport === 'wss';
    const nodeAddr = n => n.tunnel_port ? ((n.connect_host || n.ip) + ':' + n.tunnel_port) : '-';
    const stInstallCmd = computed(() => buildStandaloneCmd(stGen));
    const stCliCmd = computed(() => {
      const p = ['./kaze-node -standalone', '-port', String(Number(stGen.port) || 0), '-transport', stGen.transport];
      if (stGen.key) p.push('-key', stGen.key);
      if (stGen.path && stGen.path !== '/' && ['ws', 'wss', 'http'].includes(stGen.transport)) p.push('-path', stGen.path);
      if (stGen.target) p.push('-target', stGen.target);
      if (!stGen.allow_private) p.push('-allow-private=false');
      return p.join(' ');
    });
    const details = g => run(() => api('GET', '/api/single-groups/' + g.id));
    async function showInstall(g) { install.value = await details(g); }
    async function open(g) {
      if (g) { g = await details(g); if (!g) return; }
      const f = blankSingleGroup();
      if (g) {
        f.id = g.id; f.name = g.name; f.note = g.note || '';
        f.config = Object.assign(f.config, JSON.parse(JSON.stringify(g.config)));
        f.originalConfig = { ...g.config };
      }
      form.value = f;
    }
    function toggleAdvanced() {
      const f = form.value;
      if (!f.advanced) { f.json = JSON.stringify(f.config, null, 2); f.advanced = true; return; }
      try { f.config = Object.assign(blankSingleGroup().config, JSON.parse(f.json)); } catch (e) { toast('JSON 格式有误: ' + e.message, true); return; }
      f.advanced = false;
    }
    async function save() {
      const f = form.value;
      let cfg;
      if (f.advanced) { try { cfg = JSON.parse(f.json); } catch (e) { toast('JSON 格式有误: ' + e.message, true); return; } }
      else {
        cfg = Object.assign({}, f.config);
        for (const k of ['mux_conns', 'tunnel_port', 'connect_port', 'max_fail', 'fail_timeout']) cfg[k] = Number(cfg[k]) || 0;
      }
      if (f.id) {
        cfg = { ...cfg };
        const orig = f.originalConfig || {};
        if (cfg.tunnel_key === orig.tunnel_key) delete cfg.tunnel_key;
        for (const [cert, key] of [['cert_pem', 'key_pem'], ['rev_cert_pem', 'rev_key_pem']]) {
          if (cfg[cert] === orig[cert] && cfg[key] === orig[key]) {
            delete cfg[cert]; delete cfg[key];
          }
        }
      }
      const res = await run(() => f.id ? api('PUT', '/api/single-groups/' + f.id, { name: f.name, note: f.note, config: cfg })
        : api('POST', '/api/single-groups', { name: f.name, note: f.note, config: cfg }), f.id ? '自备单端组已保存' : null);
      if (!res) return;
      form.value = null;
      await load();
      refreshUser().catch(() => {});
      if (!f.id) install.value = res;
    }
    async function remove(g) {
      if (!confirm('删除自备单端组"' + g.name + '"?已对接机器会断开连接。')) return;
      try { await api('DELETE', '/api/single-groups/' + g.id); }
      catch (e) {
        if (e.status !== 409) { toast(e.message, true); return; }
        if (!confirm(e.message + '。继续删除?')) return;
        if (!await run(() => api('DELETE', '/api/single-groups/' + g.id + '?force=1'))) return;
      }
      toast('自备单端组已删除'); load(); refreshUser().catch(() => {});
    }
    async function resetToken() {
      if (!confirm('重置后将撤回该单端组已登记的节点地址、断开已对接机器并更换隧道密钥,需要用新命令重新对接。继续?')) return;
      const r = await run(() => api('POST', '/api/single-groups/' + install.value.id + '/reset_token'), '令牌已重置');
      if (r) { install.value = Object.assign({}, install.value, r); load(); }
    }
    async function removeNode(g, n) {
      if (!confirm('移除离线机器"' + (n.hostname || n.uid) + '"?')) return;
      if (await run(() => api('DELETE', '/api/single-groups/' + g.id + '/nodes/' + n.id), '已移除')) load();
    }
    return { data, form, install, stGen, stInstallCmd, stCliCmd, tlsFingerprints, usesTLS, forcedMux, nodeAddr, showInstall, open, toggleAdvanced, save, remove, resetToken, removeNode, randHexKey, copyText, fmt };
  },
  template: `
  <div v-if="data">
    <div class="page-head">
      <div><h1>我的单端</h1>
        <p class="sub" v-if="!data.is_admin">已建自备单端组 {{ data.self_group_count }} / {{ data.max_self_groups }} 个 · 自备单端出口固定 0x 倍率(仅按入口倍率计费)</p>
        <p class="sub" v-else>管理个人单端设备组(0x 倍率)或生成独立单端部署命令</p></div>
      <div class="actions"><button class="btn primary" :disabled="!data.active || (!data.is_admin && data.self_group_count >= data.max_self_groups)" @click="open(null)">新建自备单端组</button></div>
    </div>

    <div class="notice" v-if="!data.is_admin && data.max_self_groups === 0">当前套餐未开通单端权限(自备单端上限为 0)。请在 <a href="#/shop">商城</a> 升级支持单端的套餐,或联系管理员调整额度。</div>

    <div class="panel">
      <div class="panel-head"><h2>自备单端设备组(模式一 · 面板托管)</h2><span class="sub">适合需要多机器负载均衡、在线探针或 NAT 反向连入的场景</span></div>
      <div class="empty" v-if="!data.groups.length"><b>还没有自备单端设备组</b>点击右上角创建一个单端组并把你自己的落地 VPS 接入即可使用。</div>
      <div v-else>
        <div class="scroll-x">
          <table>
            <thead><tr><th>名称</th><th>状态</th><th class="r">规则</th><th>隧道设置</th><th>操作</th></tr></thead>
            <tbody>
              <template v-for="g in data.groups" :key="g.id">
                <tr>
                  <td><b>{{ g.name }}</b> <span class="tag warn" v-if="!g.within_quota">超出套餐上限</span>
                    <div class="sub" v-if="g.note">{{ g.note }}</div></td>
                  <td><span class="dot" :class="g.online ? 'on' : 'off'"></span><span class="num">{{ g.online }} / {{ g.node_count }}</span> 在线</td>
                  <td class="r num">{{ g.rule_count }}</td>
                  <td>{{ g.config.cdn ? 'ws 经 CDN' : g.config.transport }}<span class="sub">{{ g.config.mux ? ',复用' : '' }}{{ g.config.use_reverse ? ',NAT 反向连入' : '' }}{{ g.config.allow_private ? ',允许本机回环' : '' }}</span></td>
                  <td class="ops"><button class="link" @click="showInstall(g)">对接</button><button class="link" @click="open(g)">编辑</button><button class="link danger" @click="remove(g)">删除</button></td>
                </tr>
                <tr v-if="g.nodes && g.nodes.length" style="background:#fafcfc">
                  <td colspan="5" style="padding:8px 18px">
                    <div v-for="n in g.nodes" :key="n.id" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:4px 0;font-size:13px">
                      <div><span class="dot" :class="n.online ? 'on' : 'off'"></span><b>{{ n.hostname || n.uid }}</b>
                        <span class="num dim"> {{ n.ip }}</span> <span class="num">→ {{ nodeAddr(n) }}</span>
                        <span class="tag" :class="n.metrics.rev_up < n.metrics.rev_total ? 'warn' : 'ok'" v-if="n.online && n.metrics && n.metrics.rev_total" style="margin-left:6px">反向 {{ n.metrics.rev_up || 0 }}/{{ n.metrics.rev_total }}</span>
                        <span class="tag warn" v-if="n.outdated" style="margin-left:6px">需升级节点</span>
                        <span class="rule-err" v-if="n.error">{{ n.error }}</span></div>
                      <div><span class="dim" style="margin-right:10px">{{ n.online ? '在线' : '离线 ' + fmt.time(n.last_seen) }}</span>
                        <button class="link danger" v-if="!n.online" @click="removeNode(g, n)">移除</button></div>
                    </div>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><h2>独立单端部署助手(模式二 · 不接入面板)</h2><span class="sub">落地机无需连回面板,建规则时把出口选成"独立单端"并填这里生成的地址与密钥</span></div>
      <div class="panel-body">
        <div class="grid3">
          <div class="field"><label>隧道监听端口</label><input type="number" min="1" max="65535" v-model="stGen.port"></div>
          <div class="field"><label>隧道传输层</label><select v-model="stGen.transport"><option value="tls">TLS(推荐)</option><option value="wss">WebSocket + TLS</option><option value="http">HTTP 伪装</option><option value="ws">WebSocket</option><option value="tcp">TCP(专线)</option></select></div>
          <div class="field" v-if="['ws','wss','http'].includes(stGen.transport)"><label>请求路径</label><input type="text" v-model.trim="stGen.path" placeholder="/"></div>
          <div class="field" v-else><label>固定目标(可选)</label><input type="text" v-model.trim="stGen.target" placeholder="留空则按面板规则目标转发"></div>
        </div>
        <div class="field"><label>预共享密钥</label>
          <div style="display:flex;gap:8px"><input type="text" class="num" v-model.trim="stGen.key"><button type="button" class="btn" @click="stGen.key = randHexKey()">换一个密钥</button></div></div>
        <label class="check"><input type="checkbox" v-model="stGen.allow_private">允许独立单端转发到本机或内网端口(如 127.0.0.1:443)</label>
        <div class="field"><label>Linux 一键安装为 systemd 服务</label>
          <pre class="cmd">{{ stInstallCmd }}</pre>
          <div style="margin-top:8px"><button type="button" class="btn sm primary" @click="copyText(stInstallCmd)">复制一键安装命令</button></div></div>
        <div class="field" style="margin-bottom:0"><label>直接运行命令(前台或自管进程)</label>
          <pre class="cmd">{{ stCliCmd }}</pre>
          <div style="margin-top:8px"><button type="button" class="btn sm" @click="copyText(stCliCmd)">复制运行命令</button></div></div>
      </div>
    </div>

    <modal v-if="install" :title="'对接我的机器到 ' + install.name" wide @close="install = null">
      <p style="margin-bottom:10px">在你的落地 Linux VPS 上以 root 运行下面的命令:</p>
      <pre class="cmd">{{ install.install_cmd }}</pre>
      <p class="sub" style="margin-top:10px">如需指定固定隧道端口或内网连接 IP,可在命令末尾追加 <code>--port 端口</code> 或 <code>--connect-host 地址</code>。多台机器用同一条命令即可自动负载均衡。</p>
      <template #foot><button class="btn danger" @click="resetToken">重置令牌</button><button class="btn primary" @click="copyText(install.install_cmd)">复制命令</button></template>
    </modal>

    <modal v-if="form" :title="form.id ? '编辑自备单端组' : '新建自备单端组'" wide @close="form = null">
      <form id="single-form" @submit.prevent="save">
        <div class="grid2">
          <div class="field"><label>名称</label><input type="text" v-model.trim="form.name" required maxlength="64" placeholder="例如:香港落地 HK-01"></div>
          <div class="field"><label>备注</label><input type="text" v-model="form.note"></div>
        </div>
        <template v-if="!form.advanced">
          <div class="grid3">
            <div class="field"><label>隧道传输层</label><select v-model="form.config.transport" :disabled="form.config.cdn">
              <option value="tls">TLS(推荐)</option><option value="wss">WebSocket + TLS</option><option value="http">HTTP 伪装</option>
              <option value="ws">WebSocket(明文头)</option><option value="tcp">TCP(仅专线)</option></select></div>
            <div class="field"><label>TLS 握手指纹</label><select v-model="form.config.fingerprint" :disabled="!usesTLS(form.config)">
              <option value="">默认</option><option v-for="fp in tlsFingerprints" :key="fp" :value="fp">{{ fp }}</option></select></div>
            <div class="field"><label>TLS SNI</label><input type="text" v-model.trim="form.config.sni" placeholder="留空自动生成" :disabled="!usesTLS(form.config)"></div>
          </div>
          <div class="grid2">
            <label class="check" style="margin-top:24px"><input type="checkbox" v-model="form.config.mux" :disabled="forcedMux(form.config)">多路复用</label>
            <div class="field"><label>复用连接数</label><input type="number" min="1" max="32" v-model="form.config.mux_conns"></div>
          </div>
          <label class="check"><input type="checkbox" v-model="form.config.udp_over_tcp">UDP 走隧道(UDP over TCP)</label>
          <label class="check"><input type="checkbox" v-model="form.config.allow_private">允许转发到单端本机 / 内网地址(推荐,便于转发 127.0.0.1 端口)</label>
          <label class="check" v-if="data.reverse_supported"><input type="checkbox" v-model="form.config.use_reverse" :disabled="form.config.cdn">NAT / 无公网 IP 反向连入(由单端主动连接入口的反向隧道端口)</label>
          <details class="more" :open="form.config.cdn || !!form.config.connect_host || !!form.config.tunnel_port || ['ws','wss','http'].includes(form.config.transport)">
            <summary>监听端口、连接地址与 CDN</summary>
            <div class="grid3">
              <div class="field"><label>监听端口</label><input type="number" min="0" max="65535" v-model="form.config.tunnel_port"><div class="hint">0 = 自动选择</div></div>
              <div class="field"><label>入口连接地址</label><input type="text" v-model.trim="form.config.connect_host" placeholder="留空用机器公网 IP"></div>
              <div class="field"><label>入口连接端口</label><input type="number" min="0" max="65535" v-model="form.config.connect_port"><div class="hint">0 = 监听端口</div></div>
            </div>
            <div class="grid2">
              <div class="field"><label>Host 头</label><input type="text" v-model.trim="form.config.ws_host" placeholder="留空用连接地址"></div>
              <div class="field"><label>请求路径</label><input type="text" v-model.trim="form.config.ws_path"></div>
            </div>
            <label class="check"><input type="checkbox" v-model="form.config.cdn">经 CDN 中转(单端监听明文 WebSocket 供 CDN 回源)</label>
            <label class="check" v-if="form.config.cdn"><input type="checkbox" v-model="form.config.cdn_tls">入口到 CDN 使用 HTTPS</label>
          </details>
        </template>
        <div class="field" v-else><label>配置 (JSON)</label><textarea class="code" rows="12" v-model="form.json" spellcheck="false"></textarea></div>
      </form>
      <template #foot>
        <button class="btn" style="margin-right:auto" @click="toggleAdvanced">{{ form.advanced ? '返回表单' : '高级编辑' }}</button>
        <button class="btn" @click="form = null">取消</button><button class="btn primary" form="single-form">{{ form.id ? '保存' : '创建并获取命令' }}</button>
      </template>
    </modal>
  </div>`,
};

// ---- 账号 ----
const AccountPage = {
  setup() {
    const f = reactive({ old: '', new: '', again: '' });
    async function save() {
      if (f.new !== f.again) { toast('两次输入的新密码不一致', true); return; }
      const r = await run(() => api('POST', '/api/me/password', { old: f.old, new: f.new }));
      if (r) { setToken(r.token); f.old = f.new = f.again = ''; toast('密码已修改,其他设备上的登录已失效'); }
    }
    return { f, save, store, fmt };
  },
  template: `
  <div>
    <div class="page-head"><div><h1>账号</h1><p class="sub">{{ store.user.username }},注册于 {{ fmt.date(store.user.created_at) }}</p></div></div>
    <div class="panel" style="max-width:460px">
      <div class="panel-head"><h2>修改密码</h2></div>
      <form class="panel-body" @submit.prevent="save">
        <div class="field"><label>当前密码</label><input type="password" v-model="f.old" autocomplete="current-password" required></div>
        <div class="field"><label>新密码</label><input type="password" v-model="f.new" autocomplete="new-password" minlength="8" required><div class="hint">至少 8 位</div></div>
        <div class="field"><label>再输入一次新密码</label><input type="password" v-model="f.again" autocomplete="new-password" required></div>
        <button class="btn primary">修改密码</button>
      </form>
    </div>
  </div>`,
};

const Logo = { template: `<svg viewBox="0 0 32 32" aria-hidden="true"><path d="M4 11h15a3.2 3.2 0 1 0-3.2-3.2M4 16.5h23M4 22h17a3.2 3.2 0 1 1-3.2 3.2" fill="none" stroke="#4fd0c8" stroke-width="2.4" stroke-linecap="round"/></svg>` };

const pages = {
  '/': OverviewPage, '/rules': RulesPage, '/single': SingleEndPage, '/status': StatusPage, '/shop': ShopPage, '/account': AccountPage,
};
const userNav = [['/', '概览'], ['/rules', '转发规则'], ['/single', '我的单端'], ['/status', '节点状态'], ['/shop', '商城'], ['/account', '账号']];
