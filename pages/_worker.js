// ============================================================================
//  Glass Panel 个人版核心（Workers / Pages 共用，单管理员，无注册/TG）
//  存储：有 KV 绑定(env.KV)就用 KV；没有就用内存(Map)。
//        => 不绑定任何东西也能“粘贴即跑”，绑定一个 KV 后保存才会真正持久化。
//
//  鉴权（安全版）：
//   - 不再使用写死在客户端的固定令牌（那等于把 root 密码公开给所有访客）。
//   - 改为：用户用“访问密码”登录 -> 服务端签发一个随机会话令牌(sess:<token>)，
//     之后所有管理接口都校验这个会话令牌是否有效且未过期。
//   - 前端已移除自动登录逻辑，必须输入密码才能进入。
// ============================================================================

const ADMIN_USER = 'admin';
const DEFAULT_ADMIN_PASSWORD = 'changeme123';
const SESSION_TTL = 14 * 24 * 3600 * 1000; // 个人版会话 14 天

// 可选教程链接（设置里填写，留空隐藏）
// 约定：config 里没有这个 key => 用默认值；key 存在但为空字符串 => 用户主动隐藏该入口
const DEFAULT_LINKS = { intro_link: '' };
const LINK_KEYS = ['intro_link'];

// 链接白名单：只放行 http(s)
// 其余（如 javascript:、data:）一律判为非法并返回空字符串，避免把危险链接渲染进 href
function safeLink(v) {
  const s = String(v === null || v === undefined ? '' : v).trim();
  if (!s || s.length > 2048) return '';
  try {
    const u = new URL(s);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? u.toString() : '';
  } catch { return ''; }
}

// 极简持久层：优先用 KV，否则内存兜底
function store(env) {
  if (env && env.KV) {
    return {
      async get(k) { const v = await env.KV.get(k); return v ? JSON.parse(v) : null; },
      async put(k, v, ttlSeconds) {
        const opts = ttlSeconds && ttlSeconds >= 60 ? { expirationTtl: Math.floor(ttlSeconds) } : undefined;
        await env.KV.put(k, JSON.stringify(v), opts);
      },
      async delete(k) { await env.KV.delete(k); },
    };
  }
  if (!globalThis.__mem) globalThis.__mem = new Map();
  const m = globalThis.__mem;
  return {
    async get(k) { return m.has(k) ? JSON.parse(JSON.stringify(m.get(k))) : null; },
    async put(k, v) { m.set(k, JSON.parse(JSON.stringify(v))); },
    async delete(k) { m.delete(k); },
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' },
  });
}

async function readBody(request) {
  try {
    const ct = request.headers.get('content-type') || '';
    if (ct.includes('application/json')) return (await request.json()) || {};
    const form = await request.formData();
    const o = {};
    for (const [k, v] of form.entries()) o[k] = v;
    return o;
  } catch { return {}; }
}

function b64urlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function b64urlDecode(str) {
  const b64 = String(str).replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(str).length + 3) % 4);
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
function timingSafeEqual(a, b) {
  const ea = new TextEncoder().encode(String(a));
  const eb = new TextEncoder().encode(String(b));
  let diff = ea.length ^ eb.length;
  const n = Math.max(ea.length, eb.length);
  for (let i = 0; i < n; i++) diff |= (ea[i % Math.max(1, ea.length)] || 0) ^ (eb[i % Math.max(1, eb.length)] || 0);
  return diff === 0;
}
async function hashPassword(pwd) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(pwd)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return 'pbkdf2$100000$' + b64urlEncode(salt) + '$' + b64urlEncode(new Uint8Array(bits));
}
async function verifyPassword(pwd, stored) {
  const value = String(stored || '');
  if (!value.startsWith('pbkdf2$')) return timingSafeEqual(pwd, value); // 旧版明文，登录成功后自动迁移为哈希
  const parts = value.split('$');
  if (parts.length !== 4) return false;
  const iterations = Math.min(100000, Math.max(10000, parseInt(parts[1], 10) || 100000));
  const salt = b64urlDecode(parts[2]);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(pwd)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256);
  return timingSafeEqual(b64urlEncode(new Uint8Array(bits)), parts[3]);
}
function mustChangePassword(admin) {
  return !!(admin && (admin.must_change_password || admin.password === DEFAULT_ADMIN_PASSWORD));
}

// 校验会话令牌，并返回管理员记录；改密码会递增 session_epoch，旧会话随之失效
async function getSessionAdmin(body, env) {
  const t = body && body.token;
  if (!t || typeof t !== 'string' || t.length > 128) return null;
  const s = store(env);
  const sess = await s.get('sess:' + t);
  if (!sess || !sess.exp || sess.exp <= Date.now()) return null;
  const admin = await getAdmin(env);
  if (!admin) return null;
  if ((sess.epoch || 1) !== (admin.session_epoch || 1)) return null;
  return admin;
}
async function isAdmin(body, env) { return !!(await getSessionAdmin(body, env)); }
async function authorize(body, env, allowMustChange = false) {
  const admin = await getSessionAdmin(body, env);
  if (!admin) return { response: json({ success: false, msg: '请先登录' }, 401) };
  if (!allowMustChange && mustChangePassword(admin)) {
    return { response: json({ success: false, mustChangePassword: true, msg: '请先修改默认密码' }, 403) };
  }
  return { admin };
}

async function getConfig(env) {
  const s = store(env);
  return (await s.get('config')) || {};
}
async function setConfig(env, data) {
  const s = store(env);
  const cfg = (await s.get('config')) || {};
  const allowed = ['sub_link','notice'];
  for (const k of allowed) if (k in data) cfg[k] = data[k] === null || data[k] === undefined ? '' : String(data[k]);
  // 面板链接：统一走白名单校验后落库
  for (const k of LINK_KEYS) if (k in data) cfg[k] = safeLink(data[k]);
  cfg.updated_at = Date.now();
  await s.put('config', cfg);
}

// 面板链接的对外取值（驼峰命名，与前端保持一致）：
// 未配置过 => 用默认值；显式清空 => 返回空字符串（前端据此隐藏该入口）
function panelLinks(cfg) {
  return { introLink: cfg.intro_link === undefined ? DEFAULT_LINKS.intro_link : cfg.intro_link };
}
async function getAdmin(env) {
  const s = store(env);
  return (await s.get('user')) || null;
}
async function setAdmin(env, user) {
  const s = store(env);
  await s.put('user', user);
}

let _adminChecked = false;
async function ensureAdmin(env) {
  if (_adminChecked) return;
  const s = store(env);
  let admin = await s.get('user');
  if (!admin) {
    const initial = (env && env.ADMIN_PASSWORD) || DEFAULT_ADMIN_PASSWORD;
    admin = {
      username: ADMIN_USER,
      password: await hashPassword(initial),
      must_change_password: !(env && env.ADMIN_PASSWORD),
      session_epoch: 1,
      proxy_mode: '', proxy_content: '', name_follow_ip: true, name_mode: DEFAULT_NAME_MODE,
    };
    await s.put('user', admin);
  } else if (env && env.ADMIN_PASSWORD && admin.password === DEFAULT_ADMIN_PASSWORD) {
    admin.password = await hashPassword(env.ADMIN_PASSWORD);
    admin.must_change_password = false;
    await s.put('user', admin);
  }
  _adminChecked = true;
}

function computeSubscription(cfg, user) {
  return {
    // 个人版无 VIP/SVIP/到期概念：主人永久有效，只保留一条上游订阅。
    // 旧 KV 若只填了 vip/svip 链接，自动当作主订阅兜底，避免升级后断链。
    link: cfg.sub_link || cfg.svip_sub_link || cfg.vip_sub_link || '',
    proxyMode: (user && user.proxy_mode) || '',
    proxyContent: (user && user.proxy_content) || '',
    nameMode: effectiveNameMode(user),
    nameFollowIp: effectiveNameMode(user) === 'follow',
    protocolEnabled: !!(user && user.protocol_enabled),
    protocol: (user && ['all','vless','trojan','ss','xhttp'].includes(user.protocol)) ? user.protocol : 'all',
    notice: cfg.notice || '',
    ...panelLinks(cfg),
  };
}

function genToken(len = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(Math.ceil(len * 0.75) + 2));
  return b64urlEncode(bytes).slice(0, len);
}

// 登录成功后签发会话令牌
async function issueSession(env, admin) {
  const token = genToken(43);
  const s = store(env);
  await s.put('sess:' + token, { user: ADMIN_USER, epoch: (admin && admin.session_epoch) || 1, exp: Date.now() + SESSION_TTL }, SESSION_TTL / 1000);
  return token;
}

// ============================================================================
//  /sub —— 面板自建订阅生成器（让「自定义优选」真正生效）
// ----------------------------------------------------------------------------
//  为什么要它：面板自己不生产节点，节点来自「设置 → 我的订阅配置 → 订阅链接」。
//  原版点「自定义」只是在订阅链接后面加一个 custom=1 参数，而上游（第三方
//  生成器）根本不认识这个参数，所以「优选模式 → 自定义优选」里填的 IP
//  填了也白填 —— 链路是断的。
//
//  现在 /sub?custom=1 由面板自己处理这条链路：
//    ① 抓取上游订阅（自动把 isp / protocol 转发给上游）；
//    ② 读取「自定义优选」里保存的 IP 列表（支持直接粘贴 `IP:端口#备注`、
//       返回纯文本列表的 https 地址，以及 sub:// 订阅器）；
//    ③ 用这些 IP 替换节点地址，重新打包成 base64 订阅返回。
//
//  鉴权：/sub?t=<subToken>。subToken 由服务端随机生成、随 config 持久化，
//  只通过登录后的 /api/get_user_subscription 下发，避免订阅被裸奔抓走。
// ============================================================================
const SUB_MAX_NODES = 300;      // 生成节点数上限，防止订阅过大拖慢客户端
const SUB_MAX_APIS = 8;         // 「自定义优选」里一次最多抓取几条 API，防止被当成抓取器滥用
const SUB_FETCH_TIMEOUT = 8000; // 抓上游订阅 / 抓优选 API 的超时（毫秒）
const SUB_MAX_SOURCE = 200000;  // 优选列表最大读取长度，防止把内存打满
const NAME_MAX_CP = 20;         // 节点名前缀保留的「码点」数（按码点切，不会切坏 emoji）
const NAME_REMARK_MAX_CP = 48;  // 「优选信息优先」模式下，备注保留的码点数
const NAME_REGION_SEP = '·';    // 原名没有地区前缀时，用这个符号把地区码前置
// 节点名显示方式：
//   ip     → 节点名 = `IP:端口 备注`，例如 `172.64.79.200:443 美国圣何塞|153ms|30MB/s`（默认）
//   follow → 上游原名 + 地区跟随（`US🐲…-172.64.79.200:443`）
//   off    → 上游原名 + IP 后缀，不改地区（`HK🐲…-172.64.79.200:443`）
const DEFAULT_NAME_MODE = 'ip';
const NAME_MODES = ['ip', 'follow', 'off'];

// 生效的节点名模式：新字段 name_mode 优先；只有老字段时按其推断；两者都没存过则用默认
function effectiveNameMode(user) {
  const u = user || {};
  const m = String(u.name_mode == null ? '' : u.name_mode).toLowerCase();
  if (NAME_MODES.indexOf(m) >= 0) return m;
  if (typeof u.name_follow_ip === 'boolean') return u.name_follow_ip ? 'follow' : 'off';
  return DEFAULT_NAME_MODE;
}
// 地区码白名单：节点名以这些码开头时才「替换」，否则「前置」。避免把 `IP`、`TG` 之类误判成地区
const REGION_CODES = new Set(('HK TW MO CN US CA JP KR SG MY TH VN PH ID IN PK BD LK NP KH MM LA MN KZ AE SA QA KW BH OM JO IQ IR IL TR EG ZA NG KE GB UK IE FR DE NL BE AT CH SE NO DK FI IT ES PT PL CZ HU RO GR RU UA BY LT LV EE BG HR SI SK MX BR AR CL CO PE NZ AU').split(' '));
// 中文地区名 → 地区码（优选列表的备注也可能写成中文）
const REGION_CN = { '香港':'HK','澳门':'MO','中国':'CN','台湾':'TW','美国':'US','加拿大':'CA','日本':'JP','韩国':'KR','新加坡':'SG','马来西亚':'MY','泰国':'TH','越南':'VN','菲律宾':'PH','印尼':'ID','印度':'IN','巴基斯坦':'PK','阿联酋':'AE','沙特':'SA','土耳其':'TR','以色列':'IL','埃及':'EG','南非':'ZA','尼日利亚':'NG','英国':'GB','法国':'FR','德国':'DE','荷兰':'NL','比利时':'BE','瑞士':'CH','瑞典':'SE','挪威':'NO','丹麦':'DK','芬兰':'FI','意大利':'IT','西班牙':'ES','葡萄牙':'PT','波兰':'PL','捷克':'CZ','俄罗斯':'RU','乌克兰':'UA','墨西哥':'MX','巴西':'BR','阿根廷':'AR','智利':'CL','澳大利亚':'AU','新西兰':'NZ' };

function subText(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: Object.assign({
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'access-control-allow-origin': '*',
      'profile-update-interval': '6',
    }, headers || {}),
  });
}

function subB64Decode(s) {
  try {
    let b64 = String(s == null ? '' : s).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    b64 += '==='.slice((b64.length + 3) % 4);
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch { return ''; }
}
function subB64Encode(s) {
  try {
    const bytes = new TextEncoder().encode(String(s == null ? '' : s));
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  } catch { return ''; }
}

function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h === '::1' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

async function fetchText(url, maxBytes = 1000000, timeoutMs = SUB_FETCH_TIMEOUT) {
  let parsed;
  try { parsed = new URL(url); } catch { return { ok: false, status: 0, text: '', err: '地址格式不正确' }; }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    let res = null;
    for (let hop = 0; hop <= 3; hop++) {
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return { ok: false, status: 0, text: '', err: '只支持 http/https 地址' };
      }
      if (isPrivateHost(parsed.hostname)) return { ok: false, status: 0, text: '', err: '不允许访问内网地址' };
      res = await fetch(parsed.toString(), {
        signal: ctl.signal, redirect: 'manual',
        headers: { 'user-agent': 'GlassPanel-Personal/1.1', 'accept': 'text/plain,*/*' },
      });
      if (res && res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        if (hop === 3) return { ok: false, status: res.status, text: '', err: '重定向次数过多' };
        parsed = new URL(res.headers.get('location'), parsed);
        continue;
      }
      break;
    }
    if (!res || !res.ok) return { ok: false, status: (res && res.status) || 0, text: '' };
    const headers = {};
    for (const k of ['subscription-userinfo', 'profile-title', 'profile-update-interval', 'content-disposition']) {
      const v = res.headers.get(k);
      if (v) headers[k] = v;
    }
    const decodeBytes = (bytes) => {
      const ct = (res.headers.get('content-type') || '').toLowerCase();
      const charset = (ct.match(/charset=([^\s;]+)/) || [])[1] || '';
      const labels = /gb|big5/.test(charset) ? ['gb18030', 'utf-8'] : ['utf-8', 'gb18030'];
      for (const label of labels) {
        try {
          const text = new TextDecoder(label, { fatal: label === 'utf-8' }).decode(bytes);
          if (text && !text.includes('\ufffd')) return text;
        } catch {}
      }
      return new TextDecoder().decode(bytes);
    };
    if (!res.body || !res.body.getReader) {
      const buf = new Uint8Array(await res.arrayBuffer());
      if (buf.length > maxBytes) return { ok: false, status: res.status, text: '', err: '响应过大' };
      return { ok: true, status: res.status, text: decodeBytes(buf), headers };
    }
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > maxBytes) { try { await reader.cancel(); } catch {} return { ok: false, status: res.status, text: '', err: '响应过大' }; }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { merged.set(c, off); off += c.length; }
    return { ok: true, status: res.status, text: decodeBytes(merged), headers };
  } catch (e) {
    return { ok: false, status: 0, text: '', err: (e && e.name === 'AbortError') ? '请求超时' : '请求失败' };
  } finally {
    clearTimeout(timer);
  }
}

function appendQuery(raw, params) {
  try {
    const u = new URL(raw);
    for (const k in params) u.searchParams.set(k, params[k]);
    return u.toString();
  } catch { return raw; }
}

// 解析「优选 IP 列表」：每行 `IP` / `IP:端口` / `IP:端口#备注`，兼容 [IPv6]:端口
function validEndpointHost(ip) {
  if (!ip || ip.length > 253) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return ip.split('.').every((x) => /^\d{1,3}$/.test(x) && +x <= 255);
  if (ip.includes(':')) return /^[0-9A-Fa-f:]+$/.test(ip) && ip.split(':').length >= 3;
  return /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(ip) && !ip.includes('..');
}

function normIpList(text) {
  let raw = String(text == null ? '' : text).trim();
  // 优选 API 也可能返回 base64 编码的 IP/节点列表
  if (/^[A-Za-z0-9+/=_\-\s]+$/.test(raw) && raw.length > 40) {
    const dec = subB64Decode(raw);
    if (dec && (dec.includes('://') || /\d+\.\d+\.\d+\.\d+/.test(dec))) raw = dec;
  }
  const out = [];
  const seen = new Set();
  const lines = raw.split(/\r?\n/);
  let csvMap = null;
  for (let i = 0; i < lines.length && out.length < 1000; i++) {
    const rawLine = lines[i].trim();
    if (rawLine.includes(',') && /(IP|地址)/i.test(rawLine) && /(端口|延迟|速度|数据中心|国家|城市)/.test(rawLine)) {
      const heads = rawLine.split(',').map((x) => x.trim());
      csvMap = {
        ip: heads.findIndex((h) => /IP|地址/i.test(h)),
        port: heads.findIndex((h) => h.includes('端口')),
        remark: heads.findIndex((h) => /国家|城市|数据中心|地区/.test(h)),
        delay: heads.findIndex((h) => h.includes('延迟')),
        speed: heads.findIndex((h) => h.includes('速度')),
        tls: heads.findIndex((h) => /^TLS$/i.test(h)),
      };
      continue;
    }
    if (csvMap && rawLine.includes(',')) {
      const cols = rawLine.split(',').map((x) => x.trim());
      if (csvMap.tls >= 0 && cols[csvMap.tls] && cols[csvMap.tls].toLowerCase() !== 'true') continue;
      const ip0 = cols[csvMap.ip] || '';
      const port0 = csvMap.port >= 0 ? cols[csvMap.port] : '';
      const remark0 = [csvMap.remark >= 0 ? cols[csvMap.remark] : '',
        csvMap.delay >= 0 && cols[csvMap.delay] ? cols[csvMap.delay] + 'ms' : '',
        csvMap.speed >= 0 && cols[csvMap.speed] ? cols[csvMap.speed] + 'MB/s' : ''].filter(Boolean).join('|');
      lines[i] = ip0 + (port0 ? ':' + port0 : '') + (remark0 ? '#' + remark0 : '');
    }
    let line = lines[i].trim();
    if (!line || line[0] === '#' || line.startsWith('//')) continue;
    let name = '';
    const h = line.indexOf('#');
    if (h >= 0) { name = line.slice(h + 1).trim(); line = line.slice(0, h).trim(); }
    // CSV/TSV 格式：endpoint,地区,延迟,...（API 常见）
    if (/[,\t;]/.test(line)) {
      const cols = line.split(/[,\t;]/).map((x) => x.trim()).filter(Boolean);
      if (!cols.length) continue;
      line = cols[0];
      if (!name && cols.length > 1) name = cols.slice(1, 4).join(' ');
      if (/^(ip|endpoint|address)$/i.test(line)) continue;
    }
    line = line.replace(/^[A-Za-z][A-Za-z0-9+.\-]*:\/\//, '');
    const cut = line.search(/[/?]/);
    if (cut >= 0) line = line.slice(0, cut);
    line = line.trim();
    if (!line) continue;
    let ip = line, port = 0;
    const m6 = line.match(/^\[([^\]]+)\](?::(\d+))?$/);
    const m4 = line.match(/^([^:]+):(\d{1,5})$/);
    if (m6) { ip = m6[1]; port = parseInt(m6[2] || '0', 10); }
    else if (m4) { ip = m4[1]; port = parseInt(m4[2], 10); }
    else if (line.includes(':') && !/^[0-9A-Fa-f:]+$/.test(line)) continue;
    ip = ip.trim();
    if (!validEndpointHost(ip)) continue;
    if (port < 0 || port > 65535) continue;
    const key = ip.toLowerCase() + ':' + port;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ip, port, name, region: ipRegionOf(name) });
  }
  return out;
}

// 保存前校验摘要：不抓 API，只统计用户填写内容
function analyzeProxyContent(content) {
  const lines = String(content == null ? '' : content).split(/\r?\n/).map((x) => x.trim()).filter((x) => x && x[0] !== '#' && !x.startsWith('//'));
  let apiCount = 0, subCount = 0, inlineCount = 0, invalidCount = 0;
  const seen = new Set();
  let duplicateCount = 0;
  for (const line of lines) {
    if (isSubLine(line)) { subCount++; continue; }
    if (isApiLine(line)) { apiCount++; continue; }
    const parsed = normIpList(line);
    if (!parsed.length) { invalidCount++; continue; }
    for (const item of parsed) {
      const k = item.ip.toLowerCase() + ':' + item.port;
      if (seen.has(k)) duplicateCount++;
      else { seen.add(k); inlineCount++; }
    }
  }
  return { lineCount: lines.length, apiCount, subCount, inlineCount, invalidCount, duplicateCount, apiLimit: SUB_MAX_APIS, overApiLimit: Math.max(0, apiCount + subCount - SUB_MAX_APIS) };
}

// 从优选行的「备注」里提取地区码：
//   `HK [优选高速 68.85ms 11.45Mbps]` → 'HK'      `[US]xx` → 'US'      `美国 xx` → 'US'
//   只是把作者写的标注读出来，不联网、不做任何地理位置判定
function ipRegionOf(label) {
  const t = String(label == null ? '' : label).trim();
  if (!t) return '';
  const m = t.match(/^\[?\s*([A-Za-z]{2})\b/);
  if (m && REGION_CODES.has(m[1].toUpperCase())) return m[1].toUpperCase();
  const m2 = t.match(/^\[?\s*([A-Za-z]{2})\s*\]/);
  if (m2 && REGION_CODES.has(m2[1].toUpperCase())) return m2[1].toUpperCase();
  for (const k in REGION_CN) if (t.indexOf(k) >= 0) return REGION_CN[k];
  return '';
}

// 让节点名的地区前缀「跟随」优选 IP 的地区码：
//   原名以地区码开头（`HK🐲™️【免费共享】`）→ 替换成 `US🐲™️【免费共享】`
//   原名没有地区码（`天诚🌐官方…`）        → 前置成 `US·天诚🌐官方…`
// 这样「名字里的地区」和「括号里的 IP」才是一套数据，不会互相打架。
function applyRegion(name, region) {
  const nm = String(name == null ? '' : name).trim() || '优选';
  if (!region) return nm;
  const m = nm.match(/^([A-Za-z]{2})(?![A-Za-z])/);
  if (m && REGION_CODES.has(m[1].toUpperCase())) return region + nm.slice(m[1].length);
  if (nm.toUpperCase().indexOf(region) === 0) return nm;
  return region + NAME_REGION_SEP + nm;
}

function isApiLine(l) { return /^https?:\/\/\S+$/i.test(l); }

// ---- sub:// 订阅器支持（edgetunnel × Senflare Link 融合，沿用 sub-merge.fixed.js 逻辑并收敛到本站安全约束） ----
const SUB_PROBE_UUID = '00000000-0000-4000-8000-000000000000';
const SUB_PROBE_HOST = 'example.com';
const SUB_EDGE_UA = 'v2rayN/edgetunnel (https://github.com/cmliu/edgetunnel)';
const SUB_EDT_VERSION = 210;
const SUB_UA_LIST = (uid) => [
  SUB_EDGE_UA + ' Uid/0x' + (uid || '000000') + ' Version/' + SUB_EDT_VERSION,
  SUB_EDGE_UA,
  'SenflareLink-Panel',
];
const SUB_HTML_RE = /<!doctype|<html[\s>]|<head[\s>]|<body[\s>]/i;

function isSubLine(l) { return /^sub:\/\/\S+$/i.test(l); }
function isRemoteLine(l) { return isApiLine(l) || isSubLine(l); }
function isHtmlResponse(t) { return SUB_HTML_RE.test(String(t || '')); }

function subTryDecode(text) {
  let b64 = String(text == null ? '' : text).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!b64) return null;
  while (b64.length % 4) b64 += '=';
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder('utf-8').decode(bytes);
  } catch { return null; }
}
function subSafeDecodeURI(s) {
  try { return decodeURIComponent(s); } catch { return String(s == null ? '' : s); }
}

// 归一化 sub:// 地址：兼容域名 / http(s) URL / Base64 包裹的地址，保留自定义路径与查询参数
function parseSubAddress(raw) {
  const s = String(raw == null ? '' : raw).trim();
  if (!/^sub:\/\//i.test(s)) throw new Error('不是 sub:// 链接');
  let body = s.slice(6).replace(/#.*$/, '').trim();
  if (!body) throw new Error('sub:// 内容不能为空');
  if (/^[A-Za-z0-9+/=_-]+$/.test(body)) {
    const dec = (subTryDecode(body) || '').trim();
    if (/^https?:\/\//i.test(dec) || /^[\w-]+(\.[\w-]+)+$/.test(dec)) body = dec;
  }
  const direct = /^https?:\/\//i.test(body);
  const withProto = direct ? body : 'https://' + body.replace(/^\/+/, '');
  let u;
  try { u = new URL(withProto); } catch { throw new Error('sub:// 地址格式化异常'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('只支持 http/https 地址');
  if (isPrivateHost(u.hostname)) throw new Error('不允许访问内网地址');
  const path = (u.pathname && u.pathname !== '/' ? u.pathname : '/sub') + u.search;
  return { origin: u.origin, path, targetUrl: u.href, direct };
}

// 把 `IP:端口#备注` 行列表归一为本项目的优选对象，复用 normIpList 的 CSV / IPv6 / 校验逻辑
function subIpsFromLines(lines, defaultPort) {
  const items = normIpList(Array.isArray(lines) ? lines.join('\n') : lines);
  return items.map((x) => ({
    ip: x.ip,
    port: x.port || defaultPort || 443,
    name: x.name || '',
    region: x.region || ipRegionOf(x.name),
  }));
}

// 按 edgetunnel 协议探测对方 /sub 端点（多 UA 轮流，兼容 SenflareLink-Panel）
async function probeSubGenerator(info, uid) {
  const sep = info.path.indexOf('?') >= 0 ? '&' : '?';
  const addr = info.origin + info.path + sep + 'host=' + SUB_PROBE_HOST + '&uuid=' + SUB_PROBE_UUID;
  let lastErr = null;
  for (const ua of SUB_UA_LIST(uid)) {
    try {
      const res = await fetch(addr, { headers: { 'User-Agent': ua }, signal: AbortSignal.timeout(SUB_FETCH_TIMEOUT) });
      if (!res || !res.ok) { lastErr = new Error('HTTP ' + (res ? res.status : 0)); continue; }
      const raw = await res.text();
      const plain = subTryDecode(raw) ?? raw;
      if (!plain.trim() || isHtmlResponse(plain)) { lastErr = new Error('返回内容不是订阅数据'); continue; }
      const rows = plain.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
      const best = [], others = [];
      for (const row of rows) {
        if (row.indexOf(SUB_PROBE_UUID) >= 0 && row.indexOf(SUB_PROBE_HOST) >= 0) {
          const m = row.match(/:\/\/[^@]+@([^?]+)/);
          if (!m) continue;
          const addrPort = m[1].replace(/#.*$/, '');
          let remark = '';
          const rm = row.match(/#(.+)$/);
          if (rm) remark = '#' + subSafeDecodeURI(rm[1]);
          best.push(addrPort + remark);
        } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(row)) {
          others.push(row);
        }
      }
      if (best.length || others.length) return { ips: best, others };
      lastErr = new Error('返回内容为空');
    } catch (e) { lastErr = e; }
  }
  throw lastErr || new Error('探测失败');
}

// 直链回退：解析纯文本 IP 列表 / Base64 / CSV；节点链接本面板不用（节点模板来自用户订阅）
function extractFromSubText(text, defaultPort) {
  let plain = String(text == null ? '' : text);
  const clean = plain.replace(/\s+/g, '');
  if (clean && /^[A-Za-z0-9+/=_-]+$/.test(clean)) {
    const dec = subTryDecode(clean);
    if (dec && dec !== clean && !dec.includes('\ufffd')) plain = dec;
  }
  if (!plain.trim() || isHtmlResponse(plain)) return [];
  if (plain.split('#')[0].includes('://')) return [];
  return subIpsFromLines(plain, defaultPort);
}

// 一条 sub:// 来源的完整解析：备注剥离 → 地址归一化 → 探测优选 → 必要时直链回退
async function resolveSubSource(line) {
  const hash = line.indexOf('#');
  const body = hash > -1 ? line.slice(0, hash) : line;
  const remark = hash > -1 ? subSafeDecodeURI(line.slice(hash + 1)) : '';
  const info = parseSubAddress(body);
  let items = [];
  try {
    const probe = await probeSubGenerator(info);
    items = subIpsFromLines(probe.ips, 443);
  } catch {}
  if (!items.length && info.direct) {
    const r = await fetchText(info.targetUrl, SUB_MAX_SOURCE, SUB_FETCH_TIMEOUT);
    if (r.ok) items = extractFromSubText(r.text, 443);
  }
  if (remark) {
    items = items.map((x) => x.name
      ? { ...x, name: x.name + ' [' + remark + ']' }
      : { ...x, name: remark, region: ipRegionOf(remark) });
  }
  return items;
}

// 自定义优选内容：**逐行**解析，每行可以是
//   ① 一条 API 地址（支持多条，多个 API 用回车分开）
//   ② 一行 IP / IP:端口 / IP:端口#备注（可与 API 混填，写在同一段里）
// 返回结果按「填写顺序」拼起来，并按 IP:端口 去重（多条 API 之间重复只保留第一条）。
// 某条 API 抓不到不影响其它来源：只要整体拿到了 IP 就照常替换。
async function resolveCustomSource(content) {
  if (!globalThis.__customCache) globalThis.__customCache = new Map();
  const cacheKey = String(content || '');
  const cached = globalThis.__customCache.get(cacheKey);
  if (cached && cached.exp > Date.now()) return cached.value;
  const lines = String(content == null ? '' : content)
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s && s[0] !== '#' && s.indexOf('//') !== 0);
  if (!lines.length) return { ips: [], src: 'empty' };

  const remote = lines.filter(isRemoteLine);
  const use = remote.slice(0, SUB_MAX_APIS);
  const got = new Map();
  if (use.length) {
    const rs = await Promise.all(use.map((u) => isSubLine(u)
      ? resolveSubSource(u).then((items) => ({ ok: true, sub: true, items })).catch(() => ({ ok: false, sub: true }))
      : fetchText(u.split('#')[0], SUB_MAX_SOURCE, 3500).then((r) => Object.assign({}, r, { sub: false }))));
    rs.forEach((r, i) => got.set(use[i], r));
  }

  const seen = new Set();
  const out = [];
  const push = (items) => {
    for (let i = 0; i < items.length; i++) {
      const k = items[i].ip + ':' + items[i].port;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push(items[i]);
    }
  };

  let okApi = 0, failApi = 0, inlineIp = 0;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (isSubLine(l)) {
      const r = got.get(l);
      if (!r) continue; // 超出 SUB_MAX_APIS 上限的那几条直接跳过
      if (r.ok) { okApi++; push(r.items || []); } else failApi++;
      continue;
    }
    if (isApiLine(l)) {
      const r = got.get(l);
      if (!r) continue; // 超出 SUB_MAX_APIS 上限的那几条直接跳过
      if (r.ok) {
        okApi++;
        let items = normIpList(r.text);
        let apiRemark = '', apiPort = 0;
        try {
          const u = new URL(l);
          apiRemark = decodeURIComponent(u.hash.slice(1) || '');
          apiPort = parseInt(u.searchParams.get('port') || '0', 10) || 0;
        } catch {}
        if (apiPort >= 1 && apiPort <= 65535) items = items.map((x) => x.port ? x : { ...x, port: apiPort });
        if (apiRemark) items = items.map((x) => x.name ? { ...x, name: x.name + ' [' + apiRemark + ']' } : { ...x, name: apiRemark, region: ipRegionOf(apiRemark) });
        push(items);
      } else failApi++;
      continue;
    }
    const one = normIpList(l);
    inlineIp += one.length;
    push(one);
  }

  let src;
  if (!use.length) src = out.length ? 'inline' : 'empty';
  else if (okApi && failApi) src = 'api-partial';
  else if (okApi) src = inlineIp ? 'api+inline' : 'api';
  else src = out.length ? 'inline' : 'api-fail';
  const value = { ips: out.slice(0, 1000), src };
  if (value.ips.length) {
    globalThis.__customCache.set(cacheKey, { value, exp: Date.now() + 10 * 60 * 1000 });
    while (globalThis.__customCache.size > 10) globalThis.__customCache.delete(globalThis.__customCache.keys().next().value);
  } else if (cached && cached.value.ips.length) {
    return { ips: cached.value.ips, src: 'stale' };
  }
  return value;
}

// 判断上游订阅是什么格式：base64 节点列表 / 明文节点列表 / Clash YAML / 未知
function sniffUpstream(raw) {
  const t = String(raw == null ? '' : raw).trim();
  if (!t) return { kind: 'empty', text: '' };
  if (/^[A-Za-z0-9+/_\-=\s]+$/.test(t)) {
    const dec = subB64Decode(t);
    if (dec && dec.indexOf('://') >= 0) return { kind: 'nodes', text: dec };
    return { kind: 'unknown', text: t };
  }
  if (t.indexOf('://') >= 0) return { kind: 'nodes', text: t };
  if (/^\s*(proxies|proxy-groups|rules|mixed-port|socks-port|port)\s*:/m.test(t)) return { kind: 'clash', text: t };
  return { kind: 'unknown', text: t };
}

// 拆解一条分享链接：scheme://[userinfo@]host[:port][/path][?query][#name]
// 不用 new URL()：vless/trojan 等是非标准协议，URL 解析会把 host 当成 path。
function splitNode(line) {
  const m = String(line).match(/^([A-Za-z][A-Za-z0-9+.\-]*):\/\/([\s\S]*)$/);
  if (!m) return null;
  const scheme = m[1];
  let rest = m[2];
  let name = '';
  const h = rest.indexOf('#');
  if (h >= 0) { name = rest.slice(h + 1); rest = rest.slice(0, h); }
  let tail = '';
  const cut = rest.search(/[/?]/);
  let head = rest;
  if (cut >= 0) { head = rest.slice(0, cut); tail = rest.slice(cut); }
  let userinfo = '';
  const at = head.lastIndexOf('@');
  if (at >= 0) { userinfo = head.slice(0, at + 1); head = head.slice(at + 1); }
  let host = head, port = '';
  const v6 = head.match(/^(\[[^\]]+\])(?::(\d+))?$/);
  if (v6) { host = v6[1]; port = v6[2] || ''; }
  else {
    const ci = head.lastIndexOf(':');
    if (ci > 0 && /^\d+$/.test(head.slice(ci + 1))) { host = head.slice(0, ci); port = head.slice(ci + 1); }
  }
  return { scheme, userinfo, host, port, tail, name, raw: String(line) };
}

// 节点名（# 之后的 fragment）在上游通常是 percent-encoded 的，例如
//   %E5%A4%A9%E8%AF%9A%E6%96%B9%E5%AE%9E%E7%BE%A4%E7%BC%84HK%F0%9F%90%B2%E3%80%90%E5%85%8D%E8%B4%B9%E3%80%91
// 一旦按「字符数」硬截断，就会切在转义中间（留下 `%E2%84` 这种残缺序列），
// 客户端解码失败后只能把 %XX 原样显示出来 —— 这就是「乱码」的来源。
// 这里做容错解码：合法 %XX 按 UTF-8 还原；残缺/非法转义直接丢弃，绝不残留 %。
function decodeNodeName(raw) {
  const t = String(raw == null ? '' : raw);
  if (t.indexOf('%') < 0) return t;
  try { return decodeURIComponent(t); } catch { /* 含残缺转义：走下面的逐序列解码 */ }
  let out = '';
  let bytes = [];
  const flush = () => {
    if (!bytes.length) return;
    try { out += new TextDecoder('utf-8').decode(new Uint8Array(bytes)); } catch { /* 非法字节：忽略 */ }
    bytes = [];
  };
  for (let i = 0; i < t.length; i++) {
    const c = t.charAt(i);
    if (c === '%' && /^[0-9A-Fa-f]{2}$/.test(t.substr(i + 1, 2))) {
      bytes.push(parseInt(t.substr(i + 1, 2), 16));
      i += 2;
      continue;
    }
    flush();
    if (c !== '%') out += c; // 残缺的 % 丢弃，否则客户端解码会整串失败
  }
  flush();
  return out;
}

// 规整节点名：容错解码 → 去控制字符/残缺字节 → 按「码点」截断（不切坏 emoji）→ 去掉 % 与 #
// 注：只清掉 U+FFFD（残缺字节被解码成的替换字符）与零宽空格/BOM；保留 ZWJ 与变体选择符，
//     否则 👨‍👩‍👧 这类组合 emoji 会被拆散、™️ 会丢掉「️」。
function cleanNodeName(raw, maxCp) {
  const s = decodeNodeName(raw)
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/[\ufffd\u200b\ufeff]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  let cp = Array.from(s).filter((ch) => !(ch.length === 1 && ch >= '\uD800' && ch <= '\uDFFF'));
  if (maxCp > 0 && cp.length > maxCp) cp = cp.slice(0, maxCp);
  return cp.join('').replace(/[%#]/g, '').trim();
}

// 生成最终节点名。
//   mode = 'ip'     → 名字直接写这条优选行本身：`172.64.79.200:443 美国圣何塞|153ms|30MB/s`
//                     （`#` 不能出现在 URI 的 fragment 里，所以用空格隔开）
//   mode = 'follow' → 上游原名 + 地区跟随：`US🐲…-172.64.79.200:443`
//   mode = 'off'    → 上游原名 + IP 后缀：`HK🐲…-172.64.79.200:443`
function makeNodeName(mode, upName, ip, usePort, region, remark) {
  const addr = (ip.includes(':') && !ip.startsWith('[') ? '[' + ip + ']' : ip) + (usePort ? ':' + usePort : '');
  if (mode === 'ip') {
    const rk = cleanNodeName(remark, NAME_REMARK_MAX_CP);
    return rk ? addr + ' ' + rk : addr;
  }
  let base = cleanNodeName(upName, NAME_MAX_CP) || '优选';
  if (mode === 'follow' && region) base = applyRegion(base, region);
  return base + '-' + addr;
}

// 把一条节点模板的地址换成自定义优选 IP（保留 uuid / sni / host / path 等参数）
// opt: { mode, region, remark } —— mode 为空时按默认模式处理
function rewriteNode(line, ip, port, opt) {
  const o = opt || {};
  const mode = NAME_MODES.indexOf(o.mode) >= 0 ? o.mode : DEFAULT_NAME_MODE;
  const region = o.region || '';
  const remark = o.remark || '';
  const s = splitNode(line);
  if (!s || !s.host) return '';
  if (s.scheme.toLowerCase() === 'vmess') {
    const dec = subB64Decode(s.raw.slice('vmess://'.length).split('#')[0]);
    if (!dec) return '';
    let cfg;
    try { cfg = JSON.parse(dec); } catch { return ''; }
    if (!cfg || typeof cfg !== 'object') return '';
    cfg.add = ip;
    if (port) cfg.port = String(port);
    const vPort = port ? String(port) : (cfg.port ? String(cfg.port) : '');
    cfg.ps = makeNodeName(mode, cfg.ps, ip, vPort, region, remark);
    return 'vmess://' + subB64Encode(JSON.stringify(cfg));
  }
  const usePort = port ? String(port) : s.port;
  const nm = makeNodeName(mode, s.name, ip, usePort, region, remark);
  const host = ip.includes(':') && !ip.startsWith('[') ? '[' + ip + ']' : ip;
  return s.scheme + '://' + s.userinfo + host + (usePort ? ':' + usePort : '') + s.tail + '#' + encodeURIComponent(nm);
}

// 节点模板 × 优选 IP 轮转配对：上游有 N 个节点、优选有 M 个 IP，就产出 max(N,M) 条
function buildCustomNodes(plain, ips, mode) {
  const lines = String(plain).split(/\r?\n/).map((s) => s.trim()).filter((s) => s && s.indexOf('://') >= 0);
  if (!lines.length || !ips.length) return [];
  const total = Math.min(Math.max(lines.length, ips.length), SUB_MAX_NODES);
  const out = [];
  for (let i = 0; i < total; i++) {
    const cur = ips[i % ips.length];
    const node = rewriteNode(lines[i % lines.length], cur.ip, cur.port, { mode, region: cur.region, remark: cur.name });
    if (node) out.push(node);
  }
  return out;
}

// Clash YAML 兜底：按行把 server / 紧随其后的 port 轮转替换
function rewriteClash(yaml, ips) {
  const lines = String(yaml).split('\n');
  const out = [];
  let idx = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const sm = line.match(/^(\s*(?:-\s*)?server\s*:\s*)(\S+)(\s*)$/);
    if (sm && ips.length) {
      const cur = ips[idx % ips.length];
      idx++;
      out.push(sm[1] + cur.ip + sm[3]);
      continue;
    }
    const pm = line.match(/^(\s*(?:-\s*)?port\s*:\s*)(\d+)(\s*)$/);
    if (pm && ips.length && idx > 0) {
      const cur = ips[(idx - 1) % ips.length];
      out.push(pm[1] + (cur.port || pm[2]) + pm[3]);
      continue;
    }
    out.push(line);
  }
  return out.join('\n');
}

// ===== 协议筛选（服务端真筛选，不依赖上游是否认识 protocol 参数）=====
const PROTOCOLS = ['all', 'default', 'vless', 'trojan', 'ss', 'xhttp'];
function normalizeProtocol(v) {
  const p = String(v || '').toLowerCase();
  return PROTOCOLS.includes(p) ? p : '';
}
function nodeTransport(line, scheme) {
  if (scheme === 'vmess') {
    try {
      const cfg = JSON.parse(subB64Decode(String(line).slice('vmess://'.length).split('#')[0]));
      return String(cfg.net || cfg.type || '').toLowerCase();
    } catch { return ''; }
  }
  const q = String(line).split('#')[0].split('?')[1] || '';
  const params = new URLSearchParams(q);
  return String(params.get('type') || params.get('network') || params.get('transport') || '').toLowerCase();
}
function nodeMatchesProtocol(line, protocol) {
  if (!protocol || protocol === 'all') return true;
  const s = splitNode(line);
  if (!s) return false;
  const scheme = s.scheme.toLowerCase();
  if (protocol === 'default') return scheme === 'vless' || scheme === 'trojan';
  if (protocol === 'xhttp') return nodeTransport(line, scheme) === 'xhttp';
  if (protocol === 'ss') return scheme === 'ss' || scheme === 'ssr';
  return scheme === protocol;
}
function filterNodes(plain, protocol) {
  const lines = String(plain).split(/\r?\n/).map((x) => x.trim()).filter((x) => x && x.includes('://'));
  if (!protocol || protocol === 'all') return lines;
  return lines.filter((line) => nodeMatchesProtocol(line, protocol));
}
function yamlScalar(v) {
  return String(v || '').trim().replace(/^['"]|['"]$/g, '');
}
function filterClash(yaml, protocol) {
  if (!protocol || protocol === 'all') return { text: yaml, kept: -1, removed: 0 };
  const lines = String(yaml).split('\n');
  const out = [];
  const removedNames = new Set();
  let section = '';
  let kept = 0, removed = 0;
  for (let i = 0; i < lines.length;) {
    const line = lines[i];
    const top = line.match(/^([A-Za-z][\w-]*)\s*:/);
    if (top) section = top[1];
    if (section === 'proxies' && /^\s*-\s+/.test(line)) {
      const block = [line];
      i++;
      while (i < lines.length && !/^\s*-\s+/.test(lines[i]) && !/^[A-Za-z][\w-]*\s*:/.test(lines[i])) {
        block.push(lines[i]); i++;
      }
      const text = block.join('\n');
      const type = yamlScalar((text.match(/(?:^|\n)\s*(?:-\s*)?type\s*:\s*([^\n#]+)/) || [])[1]).toLowerCase();
      const network = yamlScalar((text.match(/(?:^|\n)\s*(?:-\s*)?network\s*:\s*([^\n#]+)/) || [])[1]).toLowerCase();
      const name = yamlScalar((text.match(/(?:^|\n)\s*(?:-\s*)?name\s*:\s*([^\n#]+)/) || [])[1]);
      let match = false;
      if (protocol === 'default') match = type === 'vless' || type === 'trojan';
      else if (protocol === 'xhttp') match = network === 'xhttp';
      else if (protocol === 'ss') match = type === 'ss' || type === 'ssr';
      else match = type === protocol;
      if (match) { out.push(...block); kept++; }
      else { removed++; if (name) removedNames.add(name); }
      continue;
    }
    out.push(line); i++;
  }
  if (!removed) return { text: out.join('\n'), kept, removed };
  // 同步清理 proxy-groups 里对已删除节点的引用，避免客户端报错
  const cleaned = [];
  let inGroups = false;
  for (const line of out) {
    const top = line.match(/^([A-Za-z][\w-]*)\s*:/);
    if (top) inGroups = top[1] === 'proxy-groups';
    if (inGroups) {
      const item = line.match(/^(\s*-\s+)(.+?)\s*$/);
      if (item && removedNames.has(yamlScalar(item[2]))) continue;
      const inline = line.match(/^(\s*(?:-\s*)?proxies\s*:\s*)\[(.*)\]\s*$/);
      if (inline) {
        const names = inline[2].split(',').map((x) => x.trim()).filter((x) => x && !removedNames.has(yamlScalar(x)));
        cleaned.push(inline[1] + '[' + names.join(', ') + ']');
        continue;
      }
    }
    cleaned.push(line);
  }
  return { text: cleaned.join('\n'), kept, removed };
}

// 订阅令牌：首次需要时生成并持久化（与登录会话无关，长期有效）
async function ensureSubToken(env) {
  const s = store(env);
  const cfg = (await s.get('config')) || {};
  if (cfg.sub_token) return cfg.sub_token;
  cfg.sub_token = genToken(32);
  await s.put('config', cfg);
  return cfg.sub_token;
}

export async function handleSub(request, env) {
  try {
    if (request.method !== 'GET' && request.method !== 'HEAD') return subText('405 method not allowed', 405);
    const url = new URL(request.url);
    const q = url.searchParams;
    const cfg = await getConfig(env);

    if (!cfg.sub_token) return subText('# 订阅令牌未初始化：请先登录面板一次\n', 403);
    if (!timingSafeEqual(q.get('t') || '', cfg.sub_token)) return subText('# 订阅令牌无效\n', 403);

    const upstream = cfg.sub_link || cfg.svip_sub_link || cfg.vip_sub_link || '';
    if (!upstream) return subText('# 订阅未配置：请在面板「设置 → 我的订阅配置」里填写订阅链接\n', 404);

    const fwd = {};
    const isp = q.get('isp'); if (isp && /^[A-Za-z0-9_-]{1,32}$/.test(isp)) fwd.isp = isp;
    const isCustom = q.get('custom') === '1' || q.get('custom') === 'true';
    const user = (await getAdmin(env)) || {};
    // 协议筛选由面板服务端执行：显式参数优先，其次用保存的协议配置
    const protocol = normalizeProtocol(q.get('protocol')) ||
      (user.protocol_enabled ? normalizeProtocol(user.protocol) : '') || 'default';
    let nm = effectiveNameMode(user);
    const nmQ = String(q.get('nm') || '').toLowerCase();
    if (NAME_MODES.indexOf(nmQ) >= 0) nm = nmQ;
    else {
      const renQ = String(q.get('ren') || '').toLowerCase();
      if (renQ === '0' || renQ === 'false') nm = 'off';
      else if (renQ === '1' || renQ === 'true') nm = 'follow';
    }
    const nmHeaders = { 'x-glass-nm': nm, 'x-glass-ren': nm === 'follow' ? 'on' : 'off' };

    // 5 分钟内存缓存：客户端频繁更新时不重复打上游；上游失败时用旧结果兜底
    if (!globalThis.__subCache) globalThis.__subCache = new Map();
    const cache = globalThis.__subCache;
    const cacheKey = JSON.stringify([upstream, fwd, isCustom, protocol, nm, isCustom ? (user.proxy_content || '') : '', cfg.updated_at || 0]);
    const cached = cache.get(cacheKey);
    if (cached && cached.exp > Date.now()) {
      const headers = Object.assign({}, cached.headers, { 'x-glass-cache': 'hit' });
      if (request.headers.get('if-none-match') && request.headers.get('if-none-match') === headers.etag) {
        return new Response(null, { status: 304, headers });
      }
      return subText(cached.body, 200, headers);
    }

    const up = await fetchText(appendQuery(upstream, fwd), 1000000);
    if (!up.ok) {
      if (cached) return subText(cached.body, 200, Object.assign({}, cached.headers, { 'x-glass-cache': 'stale' }));
      return subText('# 上游订阅抓取失败：' + (up.err || ('HTTP ' + up.status)) + '\n', 502);
    }

    let body = up.text;
    const upstreamHeaders = {};
    if (up.headers && up.headers['subscription-userinfo']) upstreamHeaders['subscription-userinfo'] = up.headers['subscription-userinfo'];
    if (up.headers && up.headers['profile-title']) upstreamHeaders['profile-title'] = up.headers['profile-title'];
    let headers = Object.assign({ 'x-glass-mode': 'passthrough', 'x-glass-cache': 'miss', 'x-glass-protocol': protocol,
      'profile-web-page-url': url.origin + '/',
      'content-disposition': "attachment; filename*=utf-8''" + encodeURIComponent('Glass Panel') }, nmHeaders, upstreamHeaders);
    const sniff = sniffUpstream(up.text);
    if (isCustom) {
      const src = await resolveCustomSource(user.proxy_content);
      if (!src.ips.length) {
        headers = Object.assign({}, headers, { 'x-glass-custom': src.src, 'x-glass-ips': '0' });
        // 没有可用优选 IP 时仍执行协议筛选
        if (protocol !== 'all' && sniff.kind === 'nodes') {
          const kept = filterNodes(sniff.text, protocol);
          if (kept.length) { body = subB64Encode(kept.join('\n') + '\n'); headers['x-glass-mode'] = 'v2ray'; }
        } else if (protocol !== 'all' && sniff.kind === 'clash') {
          const f = filterClash(sniff.text, protocol);
          if (f.kept > 0) { body = f.text; headers['x-glass-mode'] = 'clash'; }
        }
      } else if (sniff.kind === 'nodes') {
        const templates = filterNodes(sniff.text, protocol);
        const built = buildCustomNodes(templates.join('\n'), src.ips, nm);
        if (built.length) {
          body = subB64Encode(built.join('\n') + '\n');
          headers = Object.assign({}, headers, { 'x-glass-mode': 'v2ray', 'x-glass-custom': src.src, 'x-glass-ips': String(src.ips.length), 'x-glass-nodes': String(built.length) });
        } else {
          headers = Object.assign({}, headers, { 'x-glass-custom': 'no-matching-nodes', 'x-glass-ips': String(src.ips.length) });
        }
      } else if (sniff.kind === 'clash') {
        const f = filterClash(sniff.text, protocol);
        body = rewriteClash(f.text, src.ips);
        headers = Object.assign({}, headers, { 'x-glass-mode': 'clash', 'x-glass-custom': src.src, 'x-glass-ips': String(src.ips.length) });
      } else {
        headers = Object.assign({}, headers, { 'x-glass-custom': 'unsupported', 'x-glass-ips': String(src.ips.length) });
      }
    } else if (protocol !== 'all') {
      if (sniff.kind === 'nodes') {
        const kept = filterNodes(sniff.text, protocol);
        if (kept.length) {
          body = subB64Encode(kept.join('\n') + '\n');
          headers = Object.assign({}, headers, { 'x-glass-mode': 'v2ray', 'x-glass-nodes': String(kept.length) });
        } else {
          headers = Object.assign({}, headers, { 'x-glass-protocol-result': 'no-matching-nodes' });
        }
      } else if (sniff.kind === 'clash') {
        const f = filterClash(sniff.text, protocol);
        if (f.kept > 0) {
          body = f.text;
          headers = Object.assign({}, headers, { 'x-glass-mode': 'clash', 'x-glass-nodes': String(f.kept) });
        } else {
          headers = Object.assign({}, headers, { 'x-glass-protocol-result': 'no-matching-nodes' });
        }
      } else {
        headers = Object.assign({}, headers, { 'x-glass-protocol-result': 'unsupported-format' });
      }
    }
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body));
    headers.etag = '"' + b64urlEncode(new Uint8Array(digest)).slice(0, 32) + '"';
    cache.set(cacheKey, { body, headers, exp: Date.now() + 5 * 60 * 1000 });
    while (cache.size > 20) cache.delete(cache.keys().next().value);
    return subText(body, 200, headers);
  } catch (e) {
    console.error('handleSub failed', e && e.message);
    return subText('# 生成订阅失败，请稍后重试\n', 500);
  }
}

function validHttpUrl(v) {
  if (!v) return true;
  if (String(v).length > 4096) return false;
  try { const u = new URL(String(v)); return u.protocol === 'https:' || u.protocol === 'http:'; } catch { return false; }
}

const routes = {
  '/api/user_login': async (req, body, env) => {
    const pwd = typeof body.password === 'string' ? body.password : '';
    if (!pwd || pwd.length > 128) return json({ success: false, msg: '访问密码错误' }, 401);
    const ip = req.headers.get('cf-connecting-ip') || (req.headers.get('x-forwarded-for') || '').split(',')[0].trim() || 'unknown';
    const s = store(env);
    const failKey = 'login_fail:' + ip;
    const fail = await s.get(failKey);
    if (fail && fail.count >= 10 && fail.exp > Date.now()) {
      return json({ success: false, msg: '尝试次数过多，请 15 分钟后再试' }, 429);
    }
    const admin = await getAdmin(env);
    const ok = admin && await verifyPassword(pwd, admin.password);
    if (!ok) {
      const count = fail && fail.exp > Date.now() ? fail.count + 1 : 1;
      await s.put(failKey, { count, exp: Date.now() + 15 * 60 * 1000 }, 15 * 60);
      return json({ success: false, msg: '访问密码错误' }, 401);
    }
    await s.delete(failKey);
    if (!String(admin.password).startsWith('pbkdf2$')) {
      admin.password = await hashPassword(pwd); // 旧版明文自动迁移
      await setAdmin(env, admin);
    }
    const token = await issueSession(env, admin);
    return json({ success: true, token, mustChangePassword: mustChangePassword(admin), msg: 'ok' });
  },
  '/api/logout': async (req, body, env) => {
    if (body.token && typeof body.token === 'string') await store(env).delete('sess:' + body.token);
    return json({ success: true, msg: '已退出登录' });
  },
  '/api/get_user_subscription': async (req, body, env) => {
    const a = await authorize(body, env);
    if (a.response) return a.response;
    const cfg = await getConfig(env);
    const subToken = await ensureSubToken(env);
    const sub = computeSubscription(cfg, a.admin);
    sub.subToken = subToken;
    sub.subEndpoint = '/sub?t=' + encodeURIComponent(subToken);
    return json({ success: true, subscription: sub, username: ADMIN_USER, msg: 'ok' });
  },
  '/api/save_user_proxy': async (req, body, env) => {
    const a = await authorize(body, env);
    if (a.response) return a.response;
    const admin = a.admin;
    let summary = null;
    if ('proxyMode' in body || 'proxyContent' in body) {
      const mode = body.proxyMode === 'custom' ? 'custom' : 'default';
      const content = typeof body.proxyContent === 'string' ? body.proxyContent : '';
      if (content.length > 100000) return json({ success: false, msg: '自定义优选内容过长' }, 400);
      summary = analyzeProxyContent(content);
      if (mode === 'custom' && !summary.apiCount && !summary.subCount && !summary.inlineCount) {
        return json({ success: false, msg: '没有识别到有效的 IP、优选 API 或 sub:// 订阅器，请检查填写格式', summary }, 400);
      }
      admin.proxy_mode = mode;
      admin.proxy_content = content;
    }
    if ('nameMode' in body) {
      const m = String(body.nameMode || '').toLowerCase();
      if (NAME_MODES.indexOf(m) >= 0) admin.name_mode = m;
    }
    if ('protocolEnabled' in body) admin.protocol_enabled = !!body.protocolEnabled;
    if ('protocol' in body) {
      const proto = normalizeProtocol(body.protocol);
      if (proto) admin.protocol = proto;
    }
    await setAdmin(env, admin);
    return json({ success: true, msg: '已保存节点优选配置', summary });
  },
  '/api/update_profile': async (req, body, env) => {
    const a = await authorize(body, env, true);
    if (a.response) return a.response;
    const oldPwd = typeof body.oldPassword === 'string' ? body.oldPassword : '';
    const newPwd = typeof body.newPassword === 'string' ? body.newPassword : '';
    if (!newPwd || newPwd.length < 8 || newPwd.length > 128) return json({ success: false, msg: '新密码至少 8 位' }, 400);
    if (!(await verifyPassword(oldPwd, a.admin.password))) return json({ success: false, msg: '原密码错误' }, 400);
    if (newPwd === oldPwd) return json({ success: false, msg: '新密码不能与当前密码相同' }, 400);
    const admin = a.admin;
    admin.password = await hashPassword(newPwd);
    admin.must_change_password = false;
    admin.session_epoch = (admin.session_epoch || 1) + 1; // 其他设备会话立即失效
    await setAdmin(env, admin);
    const newToken = await issueSession(env, admin);
    return json({ success: true, newToken, msg: '密码已更新' });
  },
  '/api/get_notice': async (req, body, env) => {
    const a = await authorize(body, env, true);
    if (a.response) return a.response;
    const cfg = await getConfig(env);
    return json({ success: true, notice: cfg.notice || '', msg: 'ok' });
  },
  '/api/admin/save_subscription': async (req, body, env) => {
    const a = await authorize(body, env);
    if (a.response) return a.response;
    for (const k of ['sub_link']) {
      if (k in body && !validHttpUrl(body[k])) return json({ success: false, msg: '订阅链接格式不正确，只支持 http/https' }, 400);
    }
    if ('notice' in body && String(body.notice || '').length > 2000) return json({ success: false, msg: '公告内容过长' }, 400);
    const m = {};
    for (const k of ['sub_link','notice'].concat(LINK_KEYS)) if (k in body) m[k] = body[k];
    await setConfig(env, m);
    await ensureSubToken(env);
    return json({ success: true, msg: '配置已保存', links: panelLinks(await getConfig(env)) });
  },
  '/api/ip_history': async (req, body, env) => {
    const a = await authorize(body, env, true);
    if (a.response) return a.response;
    const s = store(env);
    let hist = (await s.get('ip_history')) || {};
    if (body.history && typeof body.history === 'object' && !Array.isArray(body.history)) {
      // 合并客户端上报的历史：只收 IP:端口 -> {runs, median, last}，防脏数据
      for (const [k, v] of Object.entries(body.history).slice(0, 500)) {
        if (!/^[0-9A-Za-z.\-:]+:\d{1,5}$/.test(k) || !v || typeof v !== 'object') continue;
        const runs = Math.max(1, Math.min(999, parseInt(v.runs, 10) || 1));
        const medianRaw = parseInt(v.median, 10) || 0;
        if (medianRaw <= 0) continue;
        const median = Math.min(10000, medianRaw);
        const last = Math.max(0, Math.min(Date.now() + 86400000, parseInt(v.last, 10) || 0));
        const old = hist[k];
        if (!old || last >= (old.last || 0)) hist[k] = { runs: Math.max(runs, old ? old.runs || 0 : 0), median, last };
      }
      const entries = Object.entries(hist).sort((x, y) => (y[1].last || 0) - (x[1].last || 0)).slice(0, 500);
      hist = Object.fromEntries(entries);
      await s.put('ip_history', hist);
    }
    return json({ success: true, history: hist, msg: 'ok' });
  },
  '/api/network_info': async (req, body, env) => {
    const a = await authorize(body, env, true);
    if (a.response) return a.response;
    const cf = req.cf || {};
    return json({ success: true, network: {
      ip: req.headers.get('cf-connecting-ip') || '',
      country: cf.country || '', colo: cf.colo || '',
      asn: cf.asn || '', asOrganization: cf.asOrganization || '',
    }, msg: 'ok' });
  },
  '/api/get_panel_links': async (req, body, env) => {
    const cfg = await getConfig(env);
    return json({ success: true, links: panelLinks(cfg), msg: 'ok' });
  },
  '/api/rotate_sub_token': async (req, body, env) => {
    const a = await authorize(body, env);
    if (a.response) return a.response;
    const s = store(env);
    const cfg = (await s.get('config')) || {};
    cfg.sub_token = genToken(32);
    cfg.updated_at = Date.now();
    await s.put('config', cfg);
    return json({ success: true, subToken: cfg.sub_token, msg: '订阅令牌已重置' });
  },
};

export async function handleApi(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method.toUpperCase() !== 'POST') return json({ success: false, msg: '方法不允许，请使用 POST' }, 405);
  const handler = routes[path];
  if (!handler) return json({ success: false, msg: '接口不存在' }, 404);
  const len = parseInt(request.headers.get('content-length') || '0', 10);
  if (len > 262144) return json({ success: false, msg: '请求内容过大' }, 413);
  try { await ensureAdmin(env); } catch (e) { console.error('ensureAdmin failed', e && e.message); return json({ success: false, msg: '服务暂时不可用' }, 500); }
  const body = await readBody(request);
  try {
    return await handler(request, body, env);
  } catch (e) {
    console.error('api failed', path, e && e.message);
    return json({ success: false, msg: '服务器内部错误，请稍后重试' }, 500);
  }
}


const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' https: data:; connect-src 'self' https:; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cache-control': 'no-cache',
};
function withSecurityHeaders(res) {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}
function notFound() {
  return new Response('Not Found', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' } });
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.pathname.startsWith('/api/')) return await handleApi(request, env);
      if (url.pathname === '/sub' || url.pathname === '/sub/') return await handleSub(request, env);
      if (url.pathname === '/' || url.pathname === '/index.html') {
        const res = await env.ASSETS.fetch(new Request(url.origin + '/index.html'));
        return withSecurityHeaders(res);
      }
      return notFound();
    } catch (e) {
      console.error('upload entry failed', e && e.message);
      return new Response('Service Error', { status: 500, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
  }
};
