// 网易云音乐每日签到 v4.3（2026-12-29）
// 三条线分开签、分开报，互不冒充：
// 1) 经验签到：dailyTask type=0 / type=1。
// 2) 云贝签到：pointmall/user/sign，先试免加密 api/ 镜像，不行走 weapi 加密。
// 3) 黑胶乐签（月历打卡）：v4.2 只发 sign 一条、打的还是 interface3 变体，
//    服务端回 data=true 但日历没落记录（2026-12-28 干净验证灰着，实锤）。
//    v4.3 按参考实现（heybox-checkin / chaunsin）改三步，全部走 music.163.com：
//    sign → 拉当日详情（缺这步乐签不生效）→ 回查乐签卡片今日 sign 状态。
//    通知报回查结果，不再只报 sign 返回值。
// 凭证只保存/发送必需的 MUSIC_U 与 __csrf 两个 Cookie，其余不落盘；
// 出站只有 music.163.com（网易官方域名）。

const KEY = "ncm_cookie_v1";
const NAME = "网易云签到";

function notify(sub, body) { $notification.post(NAME, sub || "", body || ""); }

// ---------- weapi 加密（纯 JS） ----------
function gfMul(a, b) {
  let r = 0;
  while (b) { if (b & 1) r ^= a; a = (a << 1) ^ (a & 0x80 ? 0x1b : 0); a &= 0xff; b >>= 1; }
  return r;
}
const SBOX = (() => {
  const s = new Array(256); s[0] = 0x63;
  for (let a = 1; a < 256; a++) {
    let inv = 1;
    for (let b = 1; b < 256; b++) if (gfMul(a, b) === 1) { inv = b; break; }
    const rot = (x, n) => ((x << n) | (x >> (8 - n))) & 0xff;
    s[a] = (inv ^ rot(inv, 1) ^ rot(inv, 2) ^ rot(inv, 3) ^ rot(inv, 4) ^ 0x63) & 0xff;
  }
  return s;
})();

function aesEncryptBlock(block, roundKeys) {
  const s = block.slice();
  const addRK = (round) => { for (let i = 0; i < 16; i++) s[i] ^= roundKeys[round * 16 + i]; };
  addRK(0);
  for (let round = 1; round <= 10; round++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    const t = s.slice();
    for (let r = 0; r < 4; r++)
      for (let c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
    if (round < 10) {
      for (let c = 0; c < 4; c++) {
        const a = s.slice(4 * c, 4 * c + 4);
        s[4 * c]     = gfMul(a[0], 2) ^ gfMul(a[1], 3) ^ a[2] ^ a[3];
        s[4 * c + 1] = a[0] ^ gfMul(a[1], 2) ^ gfMul(a[2], 3) ^ a[3];
        s[4 * c + 2] = a[0] ^ a[1] ^ gfMul(a[2], 2) ^ gfMul(a[3], 3);
        s[4 * c + 3] = gfMul(a[0], 3) ^ a[1] ^ a[2] ^ gfMul(a[3], 2);
      }
    }
    addRK(round);
  }
  return s;
}

function aesCbcEncryptBase64(text, keyStr) {
  const key = []; for (let i = 0; i < 16; i++) key.push(keyStr.charCodeAt(i) & 0xff);
  const w = key.slice();
  const rcon = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54];
  for (let i = 4; i < 44; i++) {
    let temp = w.slice(4 * (i - 1), 4 * i);
    if (i % 4 === 0) {
      temp = [SBOX[temp[1]] ^ rcon[i / 4 - 1], SBOX[temp[2]], SBOX[temp[3]], SBOX[temp[0]]];
    }
    for (let j = 0; j < 4; j++) w.push(w[4 * (i - 4) + j] ^ temp[j]);
  }
  const utf8 = unescape(encodeURIComponent(text));
  const bytes = []; for (let i = 0; i < utf8.length; i++) bytes.push(utf8.charCodeAt(i) & 0xff);
  const pad = 16 - (bytes.length % 16);
  for (let i = 0; i < pad; i++) bytes.push(pad);
  let prev = []; const iv = "0102030405060708";
  for (let i = 0; i < 16; i++) prev.push(iv.charCodeAt(i));
  const out = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const block = [];
    for (let i = 0; i < 16; i++) block.push(bytes[off + i] ^ prev[i]);
    prev = aesEncryptBlock(block, w);
    for (let i = 0; i < 16; i++) out.push(prev[i]);
  }
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let b64 = "";
  for (let i = 0; i < out.length; i += 3) {
    const a = out[i], b = out[i + 1], c = out[i + 2];
    b64 += chars[a >> 2] + chars[((a & 3) << 4) | (b >> 4)];
    b64 += b === undefined ? "=" : chars[((b & 15) << 2) | (c >> 6)];
    b64 += c === undefined ? "=" : chars[c & 63];
  }
  return b64;
}

function weapiEncrypt(payloadObj) {
  const chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let secret = "";
  for (let i = 0; i < 16; i++) secret += chars[Math.floor(Math.random() * chars.length)];
  const params = aesCbcEncryptBase64(
    aesCbcEncryptBase64(JSON.stringify(payloadObj), "0CoJUm6Qyw8W8jud"), secret);
  const modulus = BigInt("0x00e0b509f6259df8642dbc35662901477df22677ec152b5ff68ace615bb7b725152b3ab17a876aea8a5aa76d2e417629ec4ee341f56135fccf695280104e0312ecbda92557c93870114af6c9d05c4f7f0c3685b7a46bee255932575cce10b424d813cfe4875d3e82047b97ddef52741d546b8e289dc6935b3ece0462db0a22b8e7");
  const reversed = secret.split("").reverse().join("");
  let hex = "";
  for (let i = 0; i < reversed.length; i++) hex += reversed.charCodeAt(i).toString(16).padStart(2, "0");
  let base = BigInt("0x" + hex), exp = 65537n, result = 1n;
  base %= modulus;
  while (exp > 0n) { if (exp & 1n) result = (result * base) % modulus; base = (base * base) % modulus; exp >>= 1n; }
  let encSecKey = result.toString(16);
  while (encSecKey.length < 256) encSecKey = "0" + encSecKey;
  if (encSecKey.length > 256) encSecKey = encSecKey.slice(encSecKey.length - 256);
  return { params: params, encSecKey: encSecKey };
}
// ---------- 加密结束 ----------

function trimCookie(raw) {
  const keep = {};
  String(raw || "").split(";").forEach((pair) => {
    const eq = pair.indexOf("=");
    if (eq === -1) return;
    const name = pair.slice(0, eq).trim();
    if (name === "MUSIC_U" || name === "__csrf") keep[name] = pair.slice(eq + 1).trim();
  });
  if (!keep.MUSIC_U) return "";
  return "MUSIC_U=" + keep.MUSIC_U + (keep.__csrf ? "; __csrf=" + keep.__csrf : "");
}

if (typeof $request !== "undefined" && $request && $request.headers) {
  const headers = $request.headers;
  const cookie = trimCookie(headers.Cookie || headers.cookie || "");
  if (cookie) {
    const old = $persistentStore.read(KEY);
    if (old !== cookie) {
      $persistentStore.write(cookie, KEY);
      notify("凭证已保存", "每天 8:10 自动签到，可在模块里手动运行一次测试");
    }
  }
  $done({});
} else {
  const stored = $persistentStore.read(KEY);
  const cookie = trimCookie(stored);
  if (cookie && cookie !== stored) $persistentStore.write(cookie, KEY);
  if (!cookie) {
    notify("未配置凭证", "先用 Safari 打开 music.163.com 并登录，再刷新一次页面");
    $done();
  } else {
    const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
    const csrfMatch = cookie.match(/__csrf=([^;]+)/);
    const csrf = csrfMatch ? csrfMatch[1] : "";
    const H = { Cookie: cookie, "User-Agent": UA, Referer: "https://music.163.com/" };
    const results = [];
    let apiSigned = false;
    const signParse = (j) => "code=" + j.code + " sign=" + (j.data ? j.data.sign : j.sign);
    const mkBody = (payload) => {
      try {
        const enc = weapiEncrypt(payload);
        return "params=" + encodeURIComponent(enc.params) +
               "&encSecKey=" + encodeURIComponent(enc.encSecKey);
      } catch (e) { return null; }
    };
    const weapiBody = mkBody({ csrf_token: csrf });
    const detailBody = mkBody({ signDayTime: String(Date.now()), type: "1", csrf_token: csrf });
    const cardBody = mkBody({ type: "1", csrf_token: csrf });
    const steps = [
      { label: "经验移动", method: "get", url: "https://music.163.com/api/point/dailyTask?type=0",
        parse: (j) => j.code === 200 ? ((j.point || 0) > 0 ? "成功 +" + j.point + "经验" : "code=200 +0经验(未加)") : j.code === -2 ? "今日已签" : "code=" + j.code },
      { label: "经验网页", method: "get", url: "https://music.163.com/api/point/dailyTask?type=1",
        parse: (j) => j.code === 200 ? ((j.point || 0) > 0 ? "成功 +" + j.point + "经验" : "code=200 +0经验(未加)") : j.code === -2 ? "今日已签" : "code=" + j.code },
      { label: "黑胶乐签sign", method: "post",
        url: "https://music.163.com/weapi/vip-center-bff/task/sign?csrf_token=" + csrf,
        body: weapiBody, skipIf: () => !weapiBody,
        skipNote: () => "加密失败(环境不支持BigInt)",
        parse: (j) => "code=" + j.code + " data=" + j.data + (j.message ? " " + j.message : "") },
      { label: "乐签详情", method: "post",
        url: "https://music.163.com/weapi/vipnewcenter/app/level/user/checkin/history/detail?csrf_token=" + csrf,
        body: detailBody, skipIf: () => !detailBody,
        skipNote: () => "加密失败(环境不支持BigInt)",
        parse: (j) => "code=" + j.code +
          (j.data && j.data.monthCheckInTotalDay !== undefined ? " 本月已打" + j.data.monthCheckInTotalDay + "天" : "") },
      { label: "乐签回查", method: "post",
        url: "https://music.163.com/weapi/vipnewcenter/app/minidesk/music/sign/pc?csrf_token=" + csrf,
        body: cardBody, skipIf: () => !cardBody,
        skipNote: () => "加密失败(环境不支持BigInt)",
        parse: (j) => {
          const list = (j.data && j.data.signInfoList) || [];
          const today = list.filter((x) => x && x.today)[0];
          if (!today) return "code=" + j.code + " 无今日项";
          return today.sign ? "今日已打卡(真成功)" : "今日未打卡(没打上)";
        } },
      { label: "云贝(api)", method: "get", url: "https://music.163.com/api/pointmall/user/sign",
        parse: (j) => { if (j.data && j.data.sign) apiSigned = true; return signParse(j); } },
      { label: "云贝(weapi)", method: "post",
        url: "https://music.163.com/weapi/pointmall/user/sign?csrf_token=" + csrf,
        body: weapiBody, skipIf: () => apiSigned || !weapiBody,
        skipNote: () => apiSigned ? "跳过(api已成功)" : "加密失败(环境不支持BigInt)",
        parse: signParse },
      { label: "今日云贝", method: "get", url: "https://music.163.com/api/point/today/get",
        parse: (j) => "code=" + j.code + " shells=" + (j.data ? j.data.shells : j.shells) },
    ];
    let idx = 0;
    const next = () => {
      if (idx >= steps.length) { notify("v4.3 " + results.join("；"), "黑胶乐签以回查为准；云贝 sign=false 为今日已签"); $done(); return; }
      const s = steps[idx++];
      if (s.skipIf && s.skipIf()) { results.push(s.label + " " + s.skipNote()); next(); return; }
      const opt = { url: s.url, headers: Object.assign({}, H) };
      if (s.method === "post") { opt.headers["Content-Type"] = "application/x-www-form-urlencoded"; opt.body = s.body || ""; }
      const cb = (error, response, data) => {
        if (error) results.push(s.label + "网络失败");
        else {
          try { results.push(s.label + " " + s.parse(JSON.parse(data))); }
          catch (e) { results.push(s.label + "非JSON HTTP" + (response ? response.status : "?")); }
        }
        next();
      };
      if (s.method === "post") $httpClient.post(opt, cb); else $httpClient.get(opt, cb);
    };
    next();
  }
}
