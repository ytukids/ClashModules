// 中国移动 App 每日签到 v4.5（Clash 模块脚本）
// 抓取模式：打开中国移动 App 签到页时，从 wx.10086.cn/qwhdsso/appTokenLogin
//   请求体里取 token/provinceCode/cityCode/userCheckId 存本地（不打日志、不外发）。
// 定时模式：每天用该凭证走 SSO 换活动会话，查签到状态，未签则签到，
//   再回查确认，并领取可领的累计/连签奖励，结果弹通知。
// 出站域名只有 wx.10086.cn。凭证是登录会话票据，只存 Clash 本地脚本存储。
// 接口链路依据社区抓包实现 mli84/cmcc-auto-checkin（2026-12-19 版）还原。
// v2 新增：签到后顺带 AI 豆兑话费券（同会话）；AI豆苗养成（签到/浏览/分享
//   任务+领阳光值，凭证从 client.app.coc.10086.cn 请求 Cookie 抓取）。
// 出站域名：wx.10086.cn、dev.coc.10086.cn。解密域名：wx.10086.cn、
//   client.app.coc.10086.cn（仅匹配 cache_server 请求抓 Cookie）。
// 存储键：cmcc_cred_v1、cmcc_ts_v1、cmcc_coc3_v1、cmcc_seed_state_v1、cmcc_jwt_v1、
//   cmcc_template_v1（一键登录模板，含手机号）、cmcc_mint_v1、cmcc_probe_v1。
// 清理：面板「清空数据」填 1 手动运行定时脚本即全清；凭证超过 35 天
//   定时脚本自动清空并通知重新抓取。删模块前先跑一次清空，不留孤儿键。

const KEY_CRED = "cmcc_cred_v1";
const KEY_TS = "cmcc_ts_v1";
const KEY_COC3 = "cmcc_coc3_v1";
const KEY_SEED_STATE = "cmcc_seed_state_v1";
const KEY_JWT = "cmcc_jwt_v1";
const KEY_TEMPLATE = "cmcc_template_v1";
const KEY_MINT = "cmcc_mint_v1";
const KEY_PROBE = "cmcc_probe_v1";
const NAME = "中国移动签到";
const BASE = "https://wx.10086.cn";
const ACT_URL = BASE + "/qwhdhub/qwhdmark/1021122301?channelId=P00000109876";
const UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148/wkwebview leadeon/12.5.2/CMCCIT";
const EXPIRE_MS = 35 * 24 * 3600 * 1000;

function notify(sub, body) {
  $notification.post(NAME, sub || "", body || "");
}

function parseArgument() {
  const out = {};
  if (typeof $argument === "string" && $argument) {
    $argument.split("&").forEach(function (pair) {
      const i = pair.indexOf("=");
      if (i > 0) out[pair.slice(0, i)] = decodeURIComponent(pair.slice(i + 1));
    });
  }
  return out;
}

function clearAll() {
  $persistentStore.write(null, KEY_CRED);
  $persistentStore.write(null, KEY_TS);
  $persistentStore.write(null, KEY_COC3);
  $persistentStore.write(null, KEY_SEED_STATE);
  $persistentStore.write(null, KEY_JWT);
  $persistentStore.write(null, KEY_TEMPLATE);
  $persistentStore.write(null, KEY_MINT);
  $persistentStore.write(null, KEY_PROBE);
}

function todayStr() {
  const d = new Date();
  const m = ("0" + (d.getMonth() + 1)).slice(-2);
  const day = ("0" + d.getDate()).slice(-2);
  return "" + d.getFullYear() + m + day;
}

function http(opts) {
  return new Promise(function (resolve) {
    const method = (opts.method || "GET").toLowerCase();
    $httpClient[method](opts, function (err, resp, data) {
      resolve({ err: err, resp: resp || {}, data: data || "" });
    });
  });
}

function apiHeaders(referer, cookie) {
  return {
    "User-Agent": UA,
    "Accept": "*/*",
    "Accept-Language": "zh-CN,zh-Hans;q=0.9",
    "Content-Type": "application/json;charset=UTF-8",
    "Origin": BASE,
    "Referer": referer,
    "login-check": "1",
    "X-Requested-With": "XMLHttpRequest",
    "Cookie": cookie
  };
}

// ---- 纯 JS MD5 / AES-128-CBC / Base64 / UTF-8（autoLogin 现签用，无外部依赖）----
function utf8Bytes(str) {
  const out = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < str.length) {
      const c2 = str.charCodeAt(++i);
      c = 0x10000 + ((c & 0x3ff) << 10) + (c2 & 0x3ff);
      out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    } else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return out;
}
function utf8String(bytes) {
  let out = "", i = 0;
  while (i < bytes.length) {
    const b = bytes[i++];
    if (b < 0x80) out += String.fromCharCode(b);
    else if (b < 0xe0) out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[i++] & 0x3f));
    else if (b < 0xf0) out += String.fromCharCode(((b & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f));
    else {
      const cp = ((b & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f);
      out += String.fromCharCode(0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff));
    }
  }
  return out;
}
const B64C = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function b64Encode(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64C[a >> 2] + B64C[((a & 3) << 4) | (b >> 4)] +
      (i + 1 < bytes.length ? B64C[((b & 15) << 2) | (c >> 6)] : "=") +
      (i + 2 < bytes.length ? B64C[c & 63] : "=");
  }
  return out;
}
function b64Decode(str) {
  const clean = String(str).replace(/[^A-Za-z0-9+/=]/g, "");
  const out = [];
  for (let i = 0; i < clean.length; i += 4) {
    const a = B64C.indexOf(clean[i]), b = B64C.indexOf(clean[i + 1]);
    const c = clean[i + 2] === "=" ? -1 : B64C.indexOf(clean[i + 2]);
    const d = clean[i + 3] === "=" ? -1 : B64C.indexOf(clean[i + 3]);
    out.push((a << 2) | (b >> 4));
    if (c >= 0) out.push(((b & 15) << 4) | (c >> 2));
    if (d >= 0) out.push(((c & 3) << 6) | d);
  }
  return out;
}
function md5hex(str) {
  const S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
             5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
             4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
             6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const K = [];
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
  const bytes = utf8Bytes(str);
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  for (let i = 0; i < 8; i++) bytes.push(Math.floor(bitLen / Math.pow(2, 8 * i)) % 256);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const rotl = (x, n) => (x << n) | (x >>> (32 - n));
  for (let off = 0; off < bytes.length; off += 64) {
    const M = [];
    for (let i = 0; i < 16; i++)
      M[i] = bytes[off + i * 4] | (bytes[off + i * 4 + 1] << 8) |
             (bytes[off + i * 4 + 2] << 16) | (bytes[off + i * 4 + 3] << 24);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + M[g]) | 0;
      A = D; D = C; C = B;
      B = (B + rotl(F, S[i])) | 0;
    }
    a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
  }
  return [a0, b0, c0, d0].map(function (x) {
    let s = "";
    for (let i = 0; i < 4; i++) s += ("0" + ((x >>> (8 * i)) & 0xff).toString(16)).slice(-2);
    return s;
  }).join("");
}
const AES_SBOX = [], AES_INV = [];
(function () {
  const p = [], q = [];
  let x = 1, y = 1;
  do {
    x = x ^ ((x << 1) & 0xff) ^ (x & 0x80 ? 0x1b : 0);
    y ^= (y << 1) & 0xff; y ^= (y << 2) & 0xff; y ^= (y << 4) & 0xff;
    y &= 0xff; if (y & 0x80) y ^= 0x09; y &= 0xff;
    const s = y ^ ((y << 1) | (y >> 7)) ^ ((y << 2) | (y >> 6)) ^
              ((y << 3) | (y >> 5)) ^ ((y << 4) | (y >> 4)) ^ 0x63;
    AES_SBOX[x] = s & 0xff; AES_INV[s & 0xff] = x;
  } while (x !== 1);
  AES_SBOX[0] = 0x63; AES_INV[0x63] = 0;
})();
function aesExpandKey(key) {
  const w = key.slice();
  const rcon = [1,2,4,8,16,32,64,128,27,54];
  for (let i = 4; i < 44; i++) {
    let t = w.slice((i - 1) * 4, i * 4);
    if (i % 4 === 0) {
      t = [AES_SBOX[t[1]] ^ rcon[i / 4 - 1], AES_SBOX[t[2]], AES_SBOX[t[3]], AES_SBOX[t[0]]];
    }
    for (let j = 0; j < 4; j++) w.push(w[(i - 4) * 4 + j] ^ t[j]);
  }
  return w;
}
function aesBlock(block, w, decrypt) {
  const s = block.slice();
  const addRound = function (r) {
    for (let i = 0; i < 16; i++) s[i] ^= w[r * 16 + i];
  };
  const sub = function (box) { for (let i = 0; i < 16; i++) s[i] = box[s[i]]; };
  const shift = function (inv) {
    const t = s.slice();
    for (let r = 0; r < 4; r++)
      for (let c = 0; c < 4; c++)
        s[c * 4 + r] = t[((c + (inv ? 4 - r : r)) % 4) * 4 + r];
  };
  const xtime = function (a) { return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff; };
  const mul = function (a, b) {
    let r = 0;
    while (b) { if (b & 1) r ^= a; a = xtime(a); b >>= 1; }
    return r;
  };
  const mix = function (inv) {
    for (let c = 0; c < 4; c++) {
      const a = s.slice(c * 4, c * 4 + 4);
      if (!inv) {
        s[c*4]   = mul(a[0],2) ^ mul(a[1],3) ^ a[2] ^ a[3];
        s[c*4+1] = a[0] ^ mul(a[1],2) ^ mul(a[2],3) ^ a[3];
        s[c*4+2] = a[0] ^ a[1] ^ mul(a[2],2) ^ mul(a[3],3);
        s[c*4+3] = mul(a[0],3) ^ a[1] ^ a[2] ^ mul(a[3],2);
      } else {
        s[c*4]   = mul(a[0],14) ^ mul(a[1],11) ^ mul(a[2],13) ^ mul(a[3],9);
        s[c*4+1] = mul(a[0],9) ^ mul(a[1],14) ^ mul(a[2],11) ^ mul(a[3],13);
        s[c*4+2] = mul(a[0],13) ^ mul(a[1],9) ^ mul(a[2],14) ^ mul(a[3],11);
        s[c*4+3] = mul(a[0],11) ^ mul(a[1],13) ^ mul(a[2],9) ^ mul(a[3],14);
      }
    }
  };
  if (!decrypt) {
    addRound(0);
    for (let r = 1; r < 10; r++) { sub(AES_SBOX); shift(false); mix(false); addRound(r); }
    sub(AES_SBOX); shift(false); addRound(10);
  } else {
    addRound(10);
    for (let r = 9; r >= 1; r--) { shift(true); sub(AES_INV); addRound(r); mix(true); }
    shift(true); sub(AES_INV); addRound(0);
  }
  return s;
}
function aesCbcEncrypt(keyStr, ivStr, plainStr) {
  const key = utf8Bytes(keyStr), iv = utf8Bytes(ivStr);
  const data = utf8Bytes(plainStr);
  const pad = 16 - (data.length % 16);
  for (let i = 0; i < pad; i++) data.push(pad);
  const w = aesExpandKey(key);
  const out = [];
  let prev = iv;
  for (let off = 0; off < data.length; off += 16) {
    const block = data.slice(off, off + 16).map(function (b, i) { return b ^ prev[i]; });
    prev = aesBlock(block, w, false);
    out.push.apply(out, prev);
  }
  return b64Encode(out);
}
function aesCbcDecrypt(keyStr, ivStr, b64) {
  const key = utf8Bytes(keyStr), iv = utf8Bytes(ivStr);
  const data = b64Decode(b64);
  if (!data.length || data.length % 16) return null;
  const w = aesExpandKey(key);
  const out = [];
  let prev = iv;
  for (let off = 0; off < data.length; off += 16) {
    const block = data.slice(off, off + 16);
    const dec = aesBlock(block, w, true);
    out.push.apply(out, dec.map(function (b, i) { return b ^ prev[i]; }));
    prev = block;
  }
  const pad = out[out.length - 1];
  if (pad < 1 || pad > 16) return null;
  return utf8String(out.slice(0, out.length - pad));
}

// ---- autoLogin 现签新会话（参考 cmcc_session.py 实测结论）----
// app_token 闲置即被回收；autoLogin 不校验来者 JSESSIONID，靠模板里的
// xk + cellNum 识别用户。现签即一次一键登录：缓存 8 小时、两次现签至少
// 间隔 10 分钟、命中风控码按码静默，绝不连打。
const AUTOLOGIN_URL = "https://client.app.coc.10086.cn/biz-orange/LN/uamonekeylogin/autoLogin";
const MINT_SILENCE = { "233031": 600, "214100": 7200, "214103": 86400, "213245": 7200 };
async function mintCookie(forcePath) {
  const now = Date.now();
  let st = {};
  try { st = JSON.parse($persistentStore.read(KEY_MINT) || "{}"); } catch (e) { st = {}; }
  if (!forcePath && st.cookie && st.cookieTs && now - st.cookieTs < 8 * 3600 * 1000)
    return { cookie: st.cookie, cached: true };
  if (st.blockedUntil && st.blockedUntil > now)
    return { error: "风控静默中（" + (st.code || "") + "），" +
      Math.ceil((st.blockedUntil - now) / 60000) + " 分钟后再试" };
  if (!forcePath && st.ts && now - st.ts < 600 * 1000)
    return { error: "现签冷却中，" + Math.ceil((600000 - (now - st.ts)) / 60000) + " 分钟后再试" };
  let plain = $persistentStore.read(KEY_TEMPLATE);
  if (!plain) return { error: "未抓到一键登录模板（冷启动中国移动 App 一次）" };
  let tplMeta = {};
  try {
    const w = JSON.parse(plain);
    if (w && w.plain) { tplMeta = w; plain = w.plain; }
  } catch (e) {}
  let tpl;
  try { tpl = JSON.parse(plain); } catch (e) { return { error: "一键登录模板损坏" }; }
  if (!tpl.xk) return { error: "一键登录模板缺 xk" };
  const jsid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (ch) {
    const r = Math.floor(Math.random() * 16);
    return (ch === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
  const tsMs = String(Date.now());
  const nonce = String(10000000 + Math.floor(Math.random() * 90000000));
  let path = forcePath || tplMeta.src || "/biz-orange/LN/uamonekeylogin/autoLogin";

  // 短信线模板（uamrandcodelogin）现签出的会话只有 JSESSIONID、活动页不认，

  // 还白白消耗一次现签额度、把紧接着的一键线现签撞进 233031 频繁风控。

  // 2027-01-01 实测后改：短信线模板直接走一键登录线现签，只打一次。

  if (path.indexOf("uamrandcodelogin") !== -1)

    path = "/biz-orange/LN/uamonekeylogin/autoLogin";
  const mintUrl = "https://client.app.coc.10086.cn" + path;
  const xtoken = aesCbcEncrypt("bAIgvwAuA4tbDr9d", "9791027341711819",
    tpl.xk + "_" + path + "_" + tsMs + "_" + nonce);
  st.ts = now;
  $persistentStore.write(JSON.stringify(st), KEY_MINT);
  const r = await http({
    method: "POST",
    url: mintUrl,
    headers: {
      "x-qen": tplMeta.qen || "14",
      "Accept": "*/*",
      "xs": md5hex(mintUrl + "_" + plain + "_Leadeon/SecurityOrganization"),
      "x-sign": md5hex(xtoken + "_" + tsMs + "_" + nonce + "_" + jsid),
      "x-nonce": nonce,
      "x-token": xtoken,
      "Accept-Encoding": "deflate",
      "Content-Type": "application/Json",
      "x-time": tsMs,
      "User-Agent": tplMeta.ua || "ChinaMobile/12.5.5 (iPhone; iOS 26.7.1; Scale/3.00)",
      "Cookie": "JSESSIONID=" + jsid + "; UID=placeholder"
    },
    body: aesCbcEncrypt("tVkdaRWRY0ZkV1Vr", "VjFSQ1ZtVkQxRTlQ", plain),
    timeout: 25
  });
  if (r.err) return { error: "现签请求失败：" + r.err };
  let resp = null, text = String(r.data || "").trim();
  for (let i = 0; i < 2 && !resp; i++) {
    const dec = aesCbcDecrypt("RYV0hCV1lV25KYVJ", "VjFSQ1ZtVkQxRTlQ", text);
    if (!dec) break;
    if (dec.charAt(0) === "{") { try { resp = JSON.parse(dec); } catch (e) { resp = null; } }
    text = dec;
  }
  if (!resp || String(resp.retCode) !== "000000") {
    const code = resp ? String(resp.retCode || "") : "";
    const desc = resp ? String(resp.retDesc || "") : "响应无法解密";
    if (MINT_SILENCE[code]) {
      st.blockedUntil = Date.now() + MINT_SILENCE[code] * 1000;
      st.code = code;
      $persistentStore.write(JSON.stringify(st), KEY_MINT);
    }
    return { error: "现签失败 " + code + " " + desc };
  }
  let setCookie = (r.resp.headers && (r.resp.headers["Set-Cookie"] || r.resp.headers["set-cookie"])) || "";
  if (Array.isArray(setCookie)) setCookie = setCookie.join(", ");
  const pairs = [], seenName = {};
  const attr = { expires:1, path:1, domain:1, "max-age":1, secure:1, httponly:1, samesite:1 };
  let mm;
  const re = /(?:^|[,;\n]\s*)([A-Za-z0-9_-]+)=([^;,\n]+)/g; // Clash 可能把多个 Set-Cookie 用分号/换行合并，旧正则只认逗号分隔会丢 UID 段
  while ((mm = re.exec(setCookie)) !== null) {
    const name = mm[1];
    if (attr[name.toLowerCase()] || seenName[name]) continue;
    seenName[name] = 1;
    pairs.push(name + "=" + mm[2].trim());
  }
  if (!seenName.JSESSIONID) return { error: "现签成功但未拿到会话 Cookie" };
  st.cookie = pairs.join("; ");
  st.cookieTs = Date.now();
  delete st.blockedUntil; delete st.code;
  $persistentStore.write(JSON.stringify(st), KEY_MINT);
  const rawDiag = "响应头[" + Object.keys(r.resp.headers || {}).join(",") + "] Set-Cookie长" +
    setCookie.length + " 含UID:" + (/UID=/.test(setCookie) ? "是" : "否");
  return { cookie: st.cookie, cached: false, path: path, rawDiag: rawDiag };
}

// 通用 SSO 登录：给任意活动页换会话（同一 jwt 跨 hub 通用，不同 hub 落不同令牌名）。
// 成功返回 {actUrl, cookie, loginMethod}，失败返回 {error}。
async function loginSession(cred, targetActUrl) {
  const fail = function (msg) { return { error: msg }; };
  // 1. 登录中转页取 sid
  const loginPage = await http({
    url: BASE + "/qwhdsso/login?dlwmh=true&actUrl=" + encodeURIComponent(targetActUrl),
    headers: { "User-Agent": UA, "Accept-Language": "zh-CN,zh-Hans;q=0.9" },
    timeout: 15
  });
  if (loginPage.err) return fail("登录页请求失败：" + loginPage.err);
  const m = /loginPath\s*=\s*'([^']+)'/.exec(loginPage.data);
  if (!m) return fail("登录页未返回 sid，SSO 入口可能已变更");
  const loginUrl = BASE + "/qwhdsso" + m[1];

  // 2. appTokenLogin 换活动页地址
  // jwt 与 token 不能同发：服务端优先校验 jwt，死 jwt 会连累新 token
  // （参考实现 cmcc_sign.exchange_session 的实测结论）。先 jwt-only 续期，
  // 失败清掉 jwt 再 token-only 回落引导。
  const baseBody = {
    provinceCode: cred.provinceCode || "731",
    cityCode: cred.cityCode || "0731",
    userCheckId: cred.userCheckId || (function () {
      try {
        let t = JSON.parse($persistentStore.read(KEY_TEMPLATE) || "{}");
        if (t && t.plain) t = JSON.parse(t.plain);
        return t.tel ? parseInt(t.tel, 10).toString(16) : "";
      } catch (e) { return ""; }
    })(),
    carrierOperator: cred.carrierOperator || "002",
    appVersionCode: cred.appVersionCode || "12.5.2",
    took: 120 + Math.floor(Math.random() * 780)
  };
  async function tryLogin(jwtToken, token) {
    const b = Object.assign({}, baseBody, { jwtToken: jwtToken, token: token });
    const r = await http({
      method: "POST",
      url: loginUrl,
      headers: {
        "User-Agent": UA,
        "Content-Type": "application/json;charset=UTF-8",
        "Accept-Language": "zh-CN,zh-Hans;q=0.9"
      },
      body: JSON.stringify(b),
      timeout: 15
    });
    if (r.err) return { err: r.err };
    try { return { json: JSON.parse(r.data) }; }
    catch (e) { return { err: "登录响应不是 JSON" }; }
  }
  const okLogin = function (j) {
    return !!(j && j.code === "SUCCESS" && j.data && j.data.url);
  };
  let loginJson = null, loginMethod = "";
  const storedJwt = $persistentStore.read(KEY_JWT);
  if (storedJwt) {
    const r1 = await tryLogin(storedJwt, "");
    if (r1.err) return fail("登录请求失败：" + r1.err);
    if (okLogin(r1.json)) { loginJson = r1.json; loginMethod = "jwt续期"; }
    else $persistentStore.write(null, KEY_JWT);
  }
  if (!loginJson) {
    const r2 = await tryLogin(null, cred.token);
    if (r2.err) return fail("登录请求失败：" + r2.err);
    loginJson = r2.json;
    if (okLogin(loginJson)) loginMethod = "抓取凭证";
  }
  let mintError = "";
  if (!okLogin(loginJson)) {
    const mint = await mintCookie();
    if (mint.cookie) {
      const r3 = await tryLogin(null, mint.cookie);
      if (!r3.err && okLogin(r3.json)) { loginJson = r3.json; loginMethod = mint.cached ? "现签缓存会话" : "现签新会话"; }
      else if (mint.cached) {
        // 缓存会话已被回收，清掉它，下次运行（冷却后）重新现签
        try {
          const st = JSON.parse($persistentStore.read(KEY_MINT) || "{}");
          delete st.cookie; delete st.cookieTs;
          $persistentStore.write(JSON.stringify(st), KEY_MINT);
        } catch (e) {}
        mintError = "缓存会话已失效，已清除";
      } else {
        mintError = "现签会话登录仍失败（Cookie段：" +
          mint.cookie.split(";").map(function (x) { return x.split("=")[0].trim(); }).join(",") + "；" + (mint.rawDiag || "") + "）";
        const mint2 = (mint.path && mint.path.indexOf("uamonekeylogin") !== -1)

          ? { error: "已走一键登录线，不再重复现签" }

          : await mintCookie("/biz-orange/LN/uamonekeylogin/autoLogin");
        if (mint2.cookie) {
          const r4 = await tryLogin(null, mint2.cookie);
          if (!r4.err && okLogin(r4.json)) {
            loginJson = r4.json; loginMethod = "现签新会话（一键登录线）";
          } else mintError += "；一键登录线现签会话也被拒（Cookie段：" +
            mint2.cookie.split(";").map(function (x) { return x.split("=")[0].trim(); }).join(",") + "）";
        } else mintError += "；一键登录线现签：" + (mint2.error || "失败");
      }
    } else mintError = mint.error || "";
  }
  if (!okLogin(loginJson)) {
    const cleanMsg = String(loginJson.msg || "").replace(/错误码:\[[^\]]*\]/, "").trim();
    return fail("登录失败：" + (loginJson.code || "") + " " + cleanMsg +
      (mintError ? "（现签：" + mintError + "）" : "（进 App 签到页重新抓取凭证）"));
  }
  if (loginJson.data.jwt) $persistentStore.write(loginJson.data.jwt, KEY_JWT);
  const actUrl = loginJson.data.url;
  if (actUrl.indexOf(BASE + "/") !== 0) return fail("活动页地址域名异常，已中止");

  // 3. 访问活动页拿会话 Cookie
  const act = await http({
    url: actUrl,
    headers: { "User-Agent": UA, "Accept-Language": "zh-CN,zh-Hans;q=0.9" },
    timeout: 15
  });
  if (act.err) return fail("活动页请求失败：" + act.err);
  const setCookie = (act.resp.headers && (act.resp.headers["Set-Cookie"] || act.resp.headers["set-cookie"])) || "";
  const cm = /([A-Z_]*SESSION_TOKEN=[^;]+)/.exec(setCookie);
  if (!cm) return fail("未取得活动会话令牌，会话兑换失败");
  const cookie = cm[1];
  return { actUrl: actUrl, cookie: cookie, loginMethod: loginMethod };
}

async function runCheckin(cred) {
  const fail = function (msg) { return { lines: [msg], session: null }; };
  const sess = await loginSession(cred, ACT_URL);
  if (sess.error) return fail(sess.error);
  const actUrl = sess.actUrl, cookie = sess.cookie, loginMethod = sess.loginMethod;

  // 4. 查签到状态
  async function markStatus() {
    const r = await http({
      method: "POST",
      url: BASE + "/qwhdhub/api/mark/mark31/markstatus",
      headers: apiHeaders(actUrl, cookie),
      body: "{}",
      timeout: 15
    });
    if (r.err) return null;
    try {
      const j = JSON.parse(r.data);
      return j.code === "SUCCESS" ? j.data : null;
    } catch (e) { return null; }
  }

  const today = todayStr();
  let status = await markStatus();
  if (!status) return fail("查询签到状态失败");
  const acc = (status.userinfo && status.userinfo.accumulateTimes) || "?";
  const signedToday = (status.markstatus || []).some(function (d) {
    return d.date === today && d.status === "1";
  });

  const lines = ["登录方式：" + loginMethod];
  if (signedToday) {
    lines.push("今日已签到（累计 " + acc + " 天）");
  } else {
    const mark = await http({
      method: "POST",
      url: BASE + "/qwhdhub/api/mark/mark31/domark",
      headers: apiHeaders(actUrl, cookie),
      body: JSON.stringify({ date: today }),
      timeout: 15
    });
    if (mark.err) return fail("签到请求失败：" + mark.err);
    let mj;
    try { mj = JSON.parse(mark.data); } catch (e) { return fail("签到响应不是 JSON"); }
    if (mj.code === "SUCCESS" || mj.status === "HAVE_MARKED" ||
        (mj.msg && mj.msg.indexOf("已签") !== -1)) {
      // 回查确认，不只看签到接口的成功响应
      status = await markStatus();
      const acc2 = status && status.userinfo ? status.userinfo.accumulateTimes : acc;
      const confirmed = status && (status.markstatus || []).some(function (d) {
        return d.date === today && d.status === "1";
      });
      lines.push(confirmed
        ? "签到成功，回查已确认（累计 " + acc2 + " 天）"
        : "签到接口返回成功，但回查未确认今日已签（累计 " + acc2 + " 天）");
      const prize = mj.data && mj.data.markPrize;
      if (prize && prize.name) {
        const unit = prize.prizeCategory === "FLOW" ? "MB" : "元";
        lines.push("今日奖品：" + prize.name + (prize.prizeValue ? " " + prize.prizeValue + unit : ""));
      }
    } else {
      return fail("签到失败：" + (mj.code || "") + " / " + (mj.status || "") + " / " + (mj.msg || ""));
    }
  }

  // 5. 领取可领的累计/连签奖励（幂等，领完条目即消失）
  if (status) {
    const chances = status.taskAwardChance || [];
    for (let i = 0; i < chances.length; i++) {
      const tid = chances[i].id;
      if (!tid) continue;
      const award = await http({
        method: "POST",
        url: BASE + "/qwhdhub/api/mark/mark31/taskAward/" + tid,
        headers: apiHeaders(actUrl, cookie),
        body: "{}",
        timeout: 15
      });
      try {
        const aj = JSON.parse(award.data);
        const ad = aj.data || {};
        if (ad.prizeName) {
          const unit = ad.prizeCategory === "FLOW" ? "MB" : (ad.prizeCategory === "FEE" ? "元" : "");
          lines.push("累计奖励领到：" + ad.prizeName + (ad.prizeValue ? " " + ad.prizeValue + unit : ""));
        } else {
          lines.push("累计奖励任务" + tid + "：" + (aj.status || aj.code || "?") + " " + (aj.msg || ""));
        }
      } catch (e) {
        lines.push("累计奖励任务" + tid + "：响应解析失败");
      }
    }
  }
  return { lines: lines, session: { actUrl: actUrl, cookie: cookie } };
}


// ---- 周三充值日拼图（hlwyxhdhub，移植自 mli84/cmcc_wed.py 的低风险子集）----
// 做任务攒抽奖次数 -> 抽拼图 -> 集齐领折扣话费券（95折4片/9折6片/8折9片）。
// 只做直接上报能过的任务；邀请助力/真实充值/浏览签到页不代做；不做周三秒杀。
const WED_ACT_URL = BASE + "/hlwyxhdhub/act-wedrecharge/1024101716" +
  "?pageId=1849008675699650560&channelId=P00000093619";
const WED_API = BASE + "/hlwyxhdhub/api/wedrecharge";
const WED_TIERS = { dp1: "95折话费券", dp2: "9折话费券", dp3: "8折话费券" };
const WED_RECEIVE = { 1: "r6", 2: "r5", 3: "r4" };
const WED_SKIP = { yqyh: 1, czhf: 1, llym: 1, dlhd: 1 };

async function runWed(cred) {
  const lines = [];
  const sess = await loginSession(cred, WED_ACT_URL);
  if (sess.error) return ["周三充值日：登录失败（" + sess.error + "）"];
  async function wed(path, payload) {
    const r = await http({
      method: "POST", url: WED_API + "/" + path,
      headers: apiHeaders(sess.actUrl, sess.cookie),
      body: JSON.stringify(payload || {}), timeout: 15
    });
    if (r.err) return { code: "NET", msg: r.err };
    try { return JSON.parse(r.data); }
    catch (e) { return { code: "BADJSON", msg: "响应不是 JSON" }; }
  }
  function puzzleText(state) {
    const pics = state.pictureList || {};
    const out = [];
    Object.keys(pics).sort(function (a, b) { return a - b; }).forEach(function (idx) {
      const pieces = pics[idx] || {};
      const keys = Object.keys(pieces);
      const have = keys.filter(function (k) { return parseInt(pieces[k], 10) >= 1; }).length;
      out.push("拼图" + idx + "（" + (WED_TIERS["dp" + idx] || ("dp" + idx)) + "）" +
        have + "/" + keys.length + (keys.length && have === keys.length ? " 已集齐" : ""));
    });
    return out.join("，");
  }
  function complete(pieces) {
    const keys = Object.keys(pieces || {});
    return keys.length > 0 && keys.every(function (k) { return parseInt(pieces[k], 10) >= 1; });
  }

  const info = await wed("queryActivityInfo");
  if (String(info.code) !== "0")
    return ["周三充值日：活动接口返回 " + info.code + " " + (info.msg || "") + "，本轮跳过"];
  let state = (await wed("queryPictureActInfo")).data || {};
  const tasks = (await wed("taskList")).data || [];

  // 做任务（直接上报；失败如实报，不走 jt 握手）
  let didTasks = 0;
  for (const t of tasks) {
    if (WED_SKIP[t.taskId] || t.status === 2) continue;
    if (typeof t.requireTimes === "number" && t.requireTimes > 0 &&
        (t.completedTimes || 0) >= t.requireTimes) continue;
    const r = await wed("finishTask", { taskId: t.taskId });
    if (String(r.code) === "0") didTasks++;
    else lines.push("周三充值日任务「" + (t.title || t.taskId) + "」上报未过：" +
      r.code + " " + (r.msg || ""));
  }
  if (didTasks) lines.push("周三充值日：代做任务 " + didTasks + " 项");

  // 抽光次数（当前拼图集齐则收手，不浪费）
  let draws = 0;
  for (let i = 0; i < 30; i++) {
    state = (await wed("queryPictureActInfo")).data || {};
    const times = parseInt(state.drawTimes || 0, 10);
    if (!(times > 0)) break;
    const active = parseInt(state.activeIndex || 1, 10);
    const pieces = (state.pictureList || {})[String(active)] || {};
    if (complete(pieces)) break;
    const r = await wed("drawPicture", { round: "dp" + active });
    if (String(r.code) !== "0") {
      lines.push("周三充值日抽奖停止：" + r.code + " " + (r.msg || ""));
      break;
    }
    draws++;
  }
  state = (await wed("queryPictureActInfo")).data || {};
  lines.push("周三充值日：本次抽 " + draws + " 次，剩余 " + (state.drawTimes || 0) +
    " 次；" + puzzleText(state));

  // 集齐自动领取
  const pics = state.pictureList || {};
  for (const idx of Object.keys(pics).sort(function (a, b) { return a - b; })) {
    if (!complete(pics[idx]) || !WED_RECEIVE[idx]) continue;
    const r = await wed("receiveNew", { round: WED_RECEIVE[idx] });
    const label = WED_TIERS["dp" + idx] || ("拼图" + idx);
    if (String(r.code) === "0") lines.push("周三充值日：" + label + " 已领取");
    else if ((r.msg || "").indexOf("已领取") !== -1) lines.push("周三充值日：" + label + " 已领取过");
    else lines.push("周三充值日：" + label + " 领取失败：" + r.code + " " + (r.msg || ""));
  }
  return lines;
}

// ---- 评价有礼（qwhdhub assess，移植自 mli84/cmcc_rate.py）----
// 每周满分评价 +10 评价币，攒够自动兑 2 元话费券（20 币，每月限兑次数以服务端为准）。
// 参考实现注：该期活动 2026-12-31 结束；新一期未开时接口报错，本轮如实报一行跳过。
const RATE_ACT_URL = BASE + "/qwhdhub/assess/1024071116" +
  "?A_C_CODE=mbQ0p2z44K&channelId=P00000054182&yx=1182211444";

async function runRate(cred) {
  const lines = [];
  const sess = await loginSession(cred, RATE_ACT_URL);
  if (sess.error) return ["评价有礼：登录失败（" + sess.error + "）"];
  async function req(method, path, params) {
    let url = BASE + "/qwhdhub" + path;
    const opts = { method: method, headers: apiHeaders(sess.actUrl, sess.cookie), timeout: 15 };
    if (method === "GET" && params) {
      url += "?" + Object.keys(params).map(function (k) {
        return k + "=" + encodeURIComponent(params[k]);
      }).join("&");
    } else if (method === "POST") opts.body = JSON.stringify(params || {});
    opts.url = url;
    const r = await http(opts);
    if (r.err) return { code: "NET", msg: r.err };
    try { return JSON.parse(r.data); }
    catch (e) { return { code: "BADJSON", msg: "响应不是 JSON" }; }
  }

  const st = (await req("GET", "/assess/markStatus")).data || {};
  if (st.chance) {
    const r = await req("GET", "/assess/assess", { score: 10, time: Date.now() });
    lines.push(r.code === "SUCCESS"
      ? "评价有礼：满分评价成功，+10 评价币"
      : "评价有礼：评价失败 " + r.code + " " + (r.msg || ""));
  } else if (st.score !== undefined) {
    lines.push("评价有礼：本周已评过（" + st.score + " 分）");
  } else {
    return ["评价有礼：活动状态查不到（可能本期已结束），本轮跳过"];
  }

  const acc = (await req("POST", "/account/query")).data || {};
  const info = (await req("GET", "/activity/info")).data || {};
  const pz = (await req("GET", "/assess/prizeStatus")).data || {};
  const statusMap = pz.prizeStatusHashMap || {};
  lines.push("评价币余额 " + (acc.balance !== undefined ? acc.balance : "?") +
    "，剩余兑换次数 " + (pz.remain !== undefined ? pz.remain : "?"));

  const prizes = (info.prizes || []).filter(function (p) {
    return statusMap[String(p.id)] !== undefined;
  });
  const meta = prizes.filter(function (p) {
    return String(p.name || "").trim() === "2元话费券";
  })[0] || prizes.filter(function (p) {
    return String(p.name || "").indexOf("话费") !== -1;
  })[0];
  if (meta && typeof acc.balance === "number" &&
      acc.balance >= (meta.exchangePrice || 0) && (pz.remain || 0) > 0) {
    const r = await req("GET", "/assess/redeem", { prizeId: meta.id, time: Date.now() });
    lines.push(r.code === "SUCCESS"
      ? "评价有礼：已兑换 " + meta.name + "（" + meta.exchangePrice + " 币），券 48 小时内到账"
      : "评价有礼：兑换失败 " + r.code + " " + (r.msg || ""));
  }
  return lines;
}

// ---- AI 豆兑话费券（与签到同会话）----
async function runGold(session) {
  const API = BASE + "/qwhdhub/api/mark/task";
  const TIERS = ["5元话费券", "2元话费券", "1.5元话费券", "1元话费券"];
  async function post(path, payload) {
    const r = await http({ method: "POST", url: API + path,
      headers: apiHeaders(session.actUrl, session.cookie),
      body: JSON.stringify(payload), timeout: 15 });
    if (r.err) return null;
    try { return JSON.parse(r.data); } catch (e) { return null; }
  }
  async function fetchState() {
    const resp = await post("/getExchangeList", { channel: "app" });
    if (!resp || !resp.data) return null;
    return { balance: parseFloat(resp.data.currentFee || 0),
             prizes: Array.isArray(resp.data.prizes) ? resp.data.prizes : [] };
  }
  let state = await fetchState();
  if (!state) return ["AI豆兑换：查询余额失败"];
  const lines = ["AI豆余额 " + state.balance];
  for (let round = 0; round < 8; round++) {
    state = await fetchState();
    if (!state) break;
    let target = null;
    for (let i = 0; i < TIERS.length && !target; i++) {
      const p = state.prizes.filter(function (x) { return x.name === TIERS[i]; })[0];
      if (p && p.status === "WITHOUT" && parseFloat(p.stock || 0) > 100 &&
          parseFloat(p.cost || 0) <= state.balance) target = p;
    }
    if (!target) break;
    const stock = await post("/checkStock", { prizeId: target.id });
    const left = stock && stock.data ? stock.data.stock : null;
    if (typeof left !== "number" || left <= 100) {
      lines.push("AI豆兑换：" + target.name + " 库存不足，跳过");
      break;
    }
    const resp = await post("/exchange", { prizeId: target.id });
    if (resp && resp.code === "SUCCESS") {
      lines.push("AI豆兑换：" + target.name + " 成功（" + target.cost + " 豆），去 App 我的奖品核销");
    } else {
      const err = resp ? resp.data : "?";
      const reason = err === 1 ? "内部员工不在兑换范围"
        : (err === 2 || err === 3) ? "今日已抢光" : "错误码 " + err;
      lines.push("AI豆兑换：" + target.name + " 失败：" + reason);
      break;
    }
  }
  if (lines.length === 1) lines.push("AI豆兑换：本次无可兑档位（豆不足/已兑过/已抢光）");
  return lines;
}

// ---- AI豆苗养成记 ----
const SEED_BASE = "https://dev.coc.10086.cn/coc3/coc3-market-activity";
const SEED_PAGE = "https://dev.coc.10086.cn/coc3/canvas/rightsmarket-h5-canvas/online/2026dmycj?pageRecorded=true";
const SEED_CHANNEL = "P00000011939";

async function runSeed(ticket) {
  const headers = {
    "User-Agent": UA,
    "Accept": "application/json, text/plain, */*",
    "Content-Type": "application/json;charset=utf-8",
    "Origin": "https://dev.coc.10086.cn",
    "Referer": SEED_PAGE,
    "Accept-Language": "zh-CN,zh-Hans;q=0.9"
  };
  const login = await http({ method: "POST",
    url: "https://dev.coc.10086.cn/coc3/gr/login/ssoRights/userLoginV2",
    headers: headers, timeout: 15,
    body: JSON.stringify({ ticket: ticket, ticketType: 11, businessType: "RIGHTS_MARKET",
      wxoaType: "", m1: "", m2: "", s1: "", s2: "", from: "", jsid: ticket }) });
  if (login.err) return ["豆苗：登录请求失败 " + login.err];
  let token = null;
  try { token = (JSON.parse(login.data).data || {}).token; } catch (e) { /* 下方报错 */ }
  if (!token) return ["豆苗：凭证失效，进中国移动 App 首页刷新后重新抓取"];
  headers.phone = token;

  async function post(path, payload) {
    const r = await http({ method: "POST", url: SEED_BASE + path,
      headers: headers, body: JSON.stringify(payload), timeout: 15 });
    if (r.err) return { resultCode: "NET", msg: String(r.err) };
    try { return JSON.parse(r.data); }
    catch (e) { return { resultCode: "PARSE", msg: "响应非 JSON" }; }
  }
  const lines = [];
  const today = todayStr();
  let state = {};
  try { state = JSON.parse($persistentStore.read(KEY_SEED_STATE) || "{}"); } catch (e) { state = {}; }

  // 每日签到
  const info = await post("/cmpp-manage/task/getTaskSignInfo",
    { taskId: 3115, needQyCredits: 1, needLimit: 0 });
  if (info.resultCode !== 0) {
    lines.push("豆苗签到：信息获取失败 " + info.resultCode + " " + (info.msg || ""));
  } else {
    const count = parseInt((info.data || {}).accumulateCount || 0, 10);
    if (state.lastDate === today) {
      lines.push("豆苗签到：今日已签（本地记录）");
    } else if (state.lastCount != null && count > state.lastCount) {
      state = { lastDate: today, lastCount: count };
      lines.push("豆苗签到：今日已签（天数已增加）");
    } else if (state.lastCount == null && count > 0) {
      state = { lastDate: today, lastCount: count };
      lines.push("豆苗签到：已有签到记录，今日不重复签");
    } else {
      const resp = await post("/cmpp-manage/task/accumulateSign",
        { taskId: 3115, channelCode: SEED_CHANNEL, needLimit: 0,
          wtAc: "P00000008211_",
          wtAcId: "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
            const r = Math.random() * 16 | 0;
            return (c === "x" ? r : (r & 0x3 | 0x8)).toString(16);
          }) });
      const awards = resp.data;
      if (resp.resultCode === 0 && Array.isArray(awards) && awards.length) {
        state = { lastDate: today, lastCount: count + 1 };
        lines.push("豆苗签到：成功 " + awards.map(function (a) {
          return a.awardName || "奖励"; }).join("、"));
      } else if (resp.resultCode === 500 || resp.resultCode === 502 ||
                 String(resp.msg || "").indexOf("已签") !== -1) {
        state = { lastDate: today, lastCount: count };
        lines.push("豆苗签到：今日已签");
      } else {
        lines.push("豆苗签到：失败 " + resp.resultCode + " " + (resp.msg || ""));
      }
    }
    $persistentStore.write(JSON.stringify(state), KEY_SEED_STATE);
  }

  // 浏览/分享任务（订购、邀请类跳过）
  const taskResp = await post("/cmpp-manage/task/getGrowthTaskList", { taskListId: 55 });
  if (taskResp.resultCode !== 0) {
    lines.push("豆苗任务：清单获取失败 " + taskResp.resultCode);
  } else {
    const todo = (taskResp.data || []).filter(function (t) { return t.isFinish === 0; });
    let done = 0;
    for (let i = 0; i < todo.length; i++) {
      const t = todo[i];
      const title = t.taskMainTitle || ("任务" + t.taskId);
      if (t.taskType === 3 || t.taskType === 6) continue;
      if ([1, 2, 4, 5].indexOf(t.taskType) === -1) continue;
      const km = /\/online\/([^/?#]+)/.exec(String(t.unfinishRedirectUrl || ""));
      if (t.taskType !== 2 && !km) continue;
      const resp = t.taskType === 2
        ? await post("/cmpp-manage/task/share",
            { channelCode: SEED_CHANNEL, visitUrl: "2026dmycj", taskId: t.taskId })
        : await post("/cmpp-manage/task/visit",
            { channelCode: SEED_CHANNEL, visitUrl: km[1], taskId: t.taskId });
      if (resp.resultCode === 0) { done++; }
      else lines.push("豆苗任务「" + title + "」：" + (resp.msg || resp.resultCode));
    }
    lines.push("豆苗任务：完成 " + done + " 个");
  }

  // 领阳光值
  const home = await post("/api/activity/slgCredits/getSlgCreditsHomePage",
    { activityId: 17692 });
  if (home.resultCode === 0) {
    const records = (home.data || {}).unreceivedCreditsVOList || [];
    let got = 0;
    for (let i = 0; i < records.length; i++) {
      const resp = await post("/api/activity/slgCredits/getGrowthBubble",
        { activityId: 17692, creditsRecordId: records[i].recordId,
          referer: "2026dmycj", channelNo: SEED_CHANNEL });
      if (resp.resultCode === 0) got += parseInt(records[i].showNum || 0, 10);
    }
    if (records.length) lines.push("豆苗阳光值：领取 +" + got);
  }
  const growth = await post("/api/activity/slgCredits/queryGrowthValue",
    { activityId: 17692 });
  if (growth.resultCode === 0 && growth.data) {
    lines.push("豆苗阳光值余额：" + growth.data.growthValue);
  }
  return lines;
}

if (typeof $request !== "undefined" && $request && $request.url) {
  // ---- 抓取模式 ----
  if ($request.url.indexOf("/biz-orange/") !== -1) {
    try {
      const plain = aesCbcDecrypt("tVkdaRWRY0ZkV1Vr", "VjFSQ1ZtVkQxRTlQ", $request.body || "");
      const tpl = plain ? JSON.parse(plain) : null;
      const cellNum = tpl && tpl.reqBody ? String(tpl.reqBody.cellNum || "") : "";
      if (tpl && tpl.xk && tpl.tel && cellNum.length > 50) {
        const h = $request.headers || {};
        const wrapped = JSON.stringify({
          plain: plain,
          src: $request.url.split("?")[0].replace("https://client.app.coc.10086.cn", ""),
          qen: h["x-qen"] || h["X-Qen"] || "14",
          ua: h["User-Agent"] || h["user-agent"] || ""
        });
        const oldRaw = $persistentStore.read(KEY_TEMPLATE);
        let oldPlain = oldRaw, oldSrc = "";
        try {
          const o = JSON.parse(oldRaw || "");
          if (o && o.plain) { oldPlain = o.plain; oldSrc = o.src || ""; }
        } catch (e) {}
        const newSrc = $request.url.split("?")[0];
        const downgrade = oldSrc.indexOf("autoLogin") !== -1 &&
          newSrc.indexOf("autoLogin") === -1;
        const srcPath = newSrc.replace("https://client.app.coc.10086.cn", "");
        if (!downgrade && (oldPlain !== plain || oldSrc !== srcPath)) {
          $persistentStore.write(wrapped, KEY_TEMPLATE);
          if (oldPlain !== plain || srcPath.indexOf("autoLogin") !== -1) {
            notify("一键登录模板已保存", "来源 " + srcPath +
              "，签到凭证过期时脚本可自动现签新会话");
          }
        }
      }
    } catch (e) { /* 解不开就忽略 */ }
    $done({});
  } else if ($request.url.indexOf("wx.10086.cn/qwhdhub/api/") !== -1) {
    // 活动接口探针：只记路径（不记参数和值），每个新路径通知一次
    const path = $request.url.split("?")[0].replace("https://wx.10086.cn", "");
    if (path.indexOf("mark31") === -1 && path.indexOf("mark/task") === -1) {
      let seen = [];
      try { seen = JSON.parse($persistentStore.read(KEY_PROBE) || "[]"); } catch (e) { seen = []; }
      if (seen.indexOf(path) === -1) {
        seen.push(path);
        while (seen.length > 50) seen.shift();
        $persistentStore.write(JSON.stringify(seen), KEY_PROBE);
        notify("活动接口探针", path);
      }
    }
    $done({});
  } else if ($request.url.indexOf("client.app.coc.10086.cn") !== -1) {
    const h = $request.headers || {};
    const cookie = h.Cookie || h.cookie || "";
    if (cookie.indexOf("Comment=SessionServer-unity") !== -1) {
      const oldCoc3 = $persistentStore.read(KEY_COC3);
      if (oldCoc3 !== cookie) {
        $persistentStore.write(cookie, KEY_COC3);
        notify("豆苗凭证已保存", "之后每天 8:20 签到时顺带跑豆苗任务");
      }
    }
    $done({});
  } else {
  try {
    const payload = JSON.parse($request.body || "{}");
    if (payload.token || payload.jwtToken) {
      const cred = {
        token: payload.token,
        provinceCode: payload.provinceCode || "",
        cityCode: payload.cityCode || "",
        userCheckId: payload.userCheckId || "",
        carrierOperator: payload.carrierOperator || "002",
        appVersionCode: payload.appVersionCode || "12.5.2"
      };
      const old = $persistentStore.read(KEY_CRED);
      const serialized = JSON.stringify(cred);
      // App 请求体里若带 jwtToken 一并存下：token 本身可能已过期，
      // App 靠 jwt 登录，脚本只存 token 会一直报登录状态已过期。
      const capJwt = payload.jwtToken || "";
      const fieldNames = Object.keys(payload).join(",");
      if (old !== serialized) {
        $persistentStore.write(serialized, KEY_CRED);
        $persistentStore.write(String(Date.now()), KEY_TS);
        $persistentStore.write(capJwt || null, KEY_JWT);
        notify("凭证已保存", "每天 8:20 自动签到，可在模块里手动运行「中国移动签到」测试" +
          (capJwt ? "（含 jwt）" : "（无 jwt）") + " 字段：" + fieldNames);
      } else {
        // 抓到的与本地相同也报一声，确认抓取确实触发了（60 秒内只报一次）
        const lastTs = parseInt($persistentStore.read(KEY_TS) || "0", 10);
        $persistentStore.write(String(Date.now()), KEY_TS);
        if (capJwt) $persistentStore.write(capJwt, KEY_JWT);
        if (Date.now() - lastTs > 10000) {
          notify("凭证已确认", "抓到的凭证与本地相同" +
            (capJwt ? "，jwt 已更新" : "（无 jwt）") + " 字段：" + fieldNames);
        }
      }
    }
  } catch (e) { /* 不是目标请求体，忽略 */ }
  $done({});
  }
} else {
  // ---- 定时签到模式 ----
  const args = parseArgument();
  if (args.mode === "keepalive" && args.keepalive !== "1") { $done(); }
  else if (args.mode === "keepalive") {
    const rawK = $persistentStore.read(KEY_CRED);
    let credK = null;
    try { credK = JSON.parse(rawK || "null"); } catch (e) { credK = null; }
    if ((!credK || !credK.token) && !$persistentStore.read(KEY_JWT) &&
        !$persistentStore.read(KEY_TEMPLATE)) { $done(); }
    else {
      runCheckin(credK || {}).then(function (r) {
        if (!r.session) notify("保活失败", r.lines.join("\n"));
        $done();
      }).catch(function () { $done(); });
    }
  } else if (args.probe === "1") {
    let seen = [];
    try { seen = JSON.parse($persistentStore.read(KEY_PROBE) || "[]"); } catch (e) { seen = []; }
    notify("活动探针清单", seen.length ? seen.join("\n") : "暂无，先进 App 各个活动页逛一圈");
    $done();
  } else if (args.clear === "1") {
    clearAll();
    notify("已清空", "凭证和时间戳已删除，之后可安全删除模块");
    $done();
  } else {
    const raw = $persistentStore.read(KEY_CRED);
    const ts = parseInt($persistentStore.read(KEY_TS) || "0", 10);
    if (!raw && !$persistentStore.read(KEY_JWT) && !$persistentStore.read(KEY_TEMPLATE)) {
      notify("未配置凭证", "先开着模块进中国移动 App → 我的 → 签到领流量，看到「凭证已保存」即可");
      $done();
    } else if (raw && ts && Date.now() - ts > EXPIRE_MS) {
      clearAll();
      notify("凭证已过期并自动清空", "进中国移动 App 签到页重新抓取一次");
      $done();
    } else {
      let cred = null;
      try { cred = JSON.parse(raw); } catch (e) { /* 落到下方报错 */ }
      if ((!cred || !cred.token) && !$persistentStore.read(KEY_JWT) &&
          !$persistentStore.read(KEY_TEMPLATE)) {
        notify("凭证损坏", "面板「清空数据」填 1 清掉后，进 App 签到页重新抓取");
        $done();
      } else {
        cred = cred || {};
        (async function () {
          const result = await runCheckin(cred);
          const lines = result.lines.slice();
          if (result.session) {
            try { lines.push.apply(lines, await runGold(result.session)); }
            catch (e) { lines.push("AI豆兑换：运行异常 " + (e && e.message || e)); }
          }
          if (result.session) {
            try { lines.push.apply(lines, await runWed(cred)); }
            catch (e) { lines.push("周三充值日：运行异常 " + (e && e.message || e)); }
            try { lines.push.apply(lines, await runRate(cred)); }
            catch (e) { lines.push("评价有礼：运行异常 " + (e && e.message || e)); }
          }
          // 豆苗凭证：先用抓取的 coc3；失效或没抓到时，用 autoLogin
          // 现签会话直接当 ticket（与 App 冷启动 cache_server 那串同构，
          // 参考 cmcc_seed.py 实测可换 userLoginV2 token），不用进 App。
          // 现签走 mintCookie 的 8 小时缓存/冷却/风控静默，不额外连打。
          let seedLines = null;
          const coc3 = $persistentStore.read(KEY_COC3);
          if (coc3) {
            try { seedLines = await runSeed(coc3); }
            catch (e) { seedLines = ["豆苗：运行异常 " + (e && e.message || e)]; }
          }
          if (!seedLines || (seedLines.length === 1 &&
              seedLines[0].indexOf("豆苗：凭证失效") === 0)) {
            const mint = await mintCookie();
            if (mint.cookie) {
              try { seedLines = await runSeed(mint.cookie); }
              catch (e) { seedLines = ["豆苗：运行异常 " + (e && e.message || e)]; }
            } else if (!seedLines) {
              seedLines = ["豆苗：未抓到凭证且现签不可用（" + mint.error + "）"];
            }
          }
          lines.push.apply(lines, seedLines);
          return lines.join("\n");
        })().then(function (text) {
          notify("", text);
          $done();
        }).catch(function (e) {
          notify("运行异常", String(e && e.message || e));
          $done();
        });
      }
    }
  }
}
