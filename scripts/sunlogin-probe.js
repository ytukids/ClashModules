// 向日葵签到接口诊断 v2（临时，用完删）
// 只记录：方法、域名、脱敏路径、参数名、请求头名、Cookie 名、响应状态与顶层字段名。
// 不记录任何参数值、Cookie 值、请求头值、响应值，不向任何地方发送数据。
// 相同接口只通知一次，全部记录汇总在模块面板里，不怕通知一闪而过。

const STORE_KEY = "rachel.sunlogin-probe.v2";
const MAX_ENTRIES = 40;

function parseArgument() {
  const out = {};
  const raw = typeof $argument === "string" ? $argument : "";
  raw.split("&").forEach(function (pair) {
    const i = pair.indexOf("=");
    if (i > 0) out[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
  });
  return out;
}
const args = parseArgument();

function loadEntries() {
  try {
    const raw = $persistentStore.read(STORE_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch (e) { return []; }
}
function saveEntries(arr) {
  try { $persistentStore.write(JSON.stringify(arr.slice(-MAX_ENTRIES)), STORE_KEY); } catch (e) {}
}

// 路径里的数字 ID、长哈希、UUID 段一律脱敏，只留接口结构
function sanitizePath(path) {
  return path.split("/").map(function (seg) {
    if (!seg) return seg;
    let s = seg;
    try { s = decodeURIComponent(seg); } catch (e) {}
    if (/^\d{4,}$/.test(s)) return "{id}";
    if (/^[0-9a-fA-F]{12,}$/.test(s)) return "{hex}";
    if (/^[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}$/.test(s)) return "{uuid}";
    if (s.length >= 24 && /[0-9]/.test(s) && /[a-zA-Z]/.test(s)) return "{token}";
    if (s.indexOf("@") !== -1) return "{mail}";
    return s;
  }).join("/");
}

function parseUrl(u) {
  const m = String(u || "").match(/^https:\/\/([^\/]+)([^?]*)(?:\?(.*))?$/);
  if (!m) return null;
  return { host: m[1], path: sanitizePath(m[2] || "/"), qs: m[3] || "" };
}

function keyNamesFromPairs(str, sep) {
  if (!str) return [];
  const seen = {}, out = [];
  str.split(sep).forEach(function (p) {
    const k = p.split("=")[0].trim();
    if (k && !seen[k]) { seen[k] = 1; out.push(k); }
  });
  return out;
}

// JSON 体只取字段名，最多两层；数组只记长度档位
function bodyKeyNames(body) {
  if (!body || typeof body !== "string") return [];
  const s = body.trim();
  if (s.charAt(0) === "{") {
    try {
      const obj = JSON.parse(s);
      const out = [];
      Object.keys(obj).forEach(function (k) {
        const v = obj[k];
        if (v && typeof v === "object" && !Array.isArray(v)) {
          out.push(k + "{" + Object.keys(v).join(",") + "}");
        } else if (Array.isArray(v)) {
          out.push(k + "[]");
        } else {
          out.push(k);
        }
      });
      return out;
    } catch (e) { return ["<json解析失败 len" + s.length + ">"]; }
  }
  if (s.indexOf("=") !== -1) return keyNamesFromPairs(s, "&");
  return ["<非表单 len" + s.length + ">"];
}

function headerInfo(headers) {
  const names = [], cookieNames = [];
  if (!headers || typeof headers !== "object") return { names: names, cookieNames: cookieNames };
  Object.keys(headers).forEach(function (k) {
    names.push(k.toLowerCase());
    if (k.toLowerCase() === "cookie") {
      keyNamesFromPairs(String(headers[k] || ""), ";").forEach(function (n) { cookieNames.push(n); });
    }
  });
  return { names: names, cookieNames: cookieNames };
}

function fmtTime(ts) {
  const d = new Date(ts);
  const p = function (n) { return (n < 10 ? "0" : "") + n; };
  return (d.getMonth() + 1) + "/" + d.getDate() + " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
}

function entryLine(e) {
  let line = fmtTime(e.t) + " " + e.method + " " + e.host + e.path;
  if (e.count > 1) line += " ×" + e.count;
  const parts = [];
  if (e.q && e.q.length) parts.push("query:" + e.q.join(","));
  if (e.b && e.b.length) parts.push("body:" + e.b.join(","));
  if (e.h && e.h.length) parts.push("头:" + e.h.join(","));
  if (e.c && e.c.length) parts.push("cookie名:" + e.c.join(","));
  if (e.status) parts.push("→" + e.status + (e.r && e.r.length ? " resp:" + e.r.join(",") : ""));
  if (parts.length) line += "\n  " + parts.join(" | ");
  return line;
}

// ---------- 面板模式 ----------
if (args.mode === "panel") {
  const entries = loadEntries();
  let content;
  if (!entries.length) {
    content = "还没有抓到请求。签到前确认本模块已启用，点完签到再回来看这里。";
  } else {
    content = "共 " + entries.length + " 个不同接口（只记结构，不记值）：\n" +
      entries.slice(-12).reverse().map(entryLine).join("\n");
  }
  $done({ title: "向日葵签到诊断", content: content });
} else if (typeof $response !== "undefined" && $response && typeof $request !== "undefined" && $request) {
  // ---------- 响应：只补状态码和顶层字段名 ----------
  try {
    const u = parseUrl($request.url);
    if (u) {
      const entries = loadEntries();
      const sig = ($request.method || "?") + " " + u.host + u.path;
      for (let i = entries.length - 1; i >= 0; i--) {
        if (entries[i].sig === sig) {
          entries[i].status = $response.status || $response.statusCode || "?";
          entries[i].r = bodyKeyNames(typeof $response.body === "string" ? $response.body : "");
          break;
        }
      }
      saveEntries(entries);
    }
  } catch (e) {}
  $done({});
} else if (typeof $request !== "undefined" && $request && $request.url) {
  // ---------- 请求：去重记录，新接口才通知 ----------
  try {
    const u = parseUrl($request.url);
    if (u) {
      const method = $request.method || "?";
      const sig = method + " " + u.host + u.path;
      const hi = headerInfo($request.headers);
      const entries = loadEntries();
      let found = null;
      for (let i = 0; i < entries.length; i++) {
        if (entries[i].sig === sig) { found = entries[i]; break; }
      }
      if (found) {
        found.count = (found.count || 1) + 1;
        found.t = Date.now();
        // 字段名取并集，避免第一次是空请求把结构记漏
        ["q", "b", "h", "c"].forEach(function (f) { found[f] = found[f] || []; });
        keyNamesFromPairs(u.qs, "&").forEach(function (k) { if (found.q.indexOf(k) === -1) found.q.push(k); });
        bodyKeyNames($request.body).forEach(function (k) { if (found.b.indexOf(k) === -1) found.b.push(k); });
        hi.names.forEach(function (k) { if (found.h.indexOf(k) === -1) found.h.push(k); });
        hi.cookieNames.forEach(function (k) { if (found.c.indexOf(k) === -1) found.c.push(k); });
      } else {
        found = {
          sig: sig, t: Date.now(), count: 1, method: method, host: u.host, path: u.path,
          q: keyNamesFromPairs(u.qs, "&"), b: bodyKeyNames($request.body),
          h: hi.names, c: hi.cookieNames
        };
        entries.push(found);
        $notification.post("向日葵诊断·新接口", method + " " + u.host + u.path,
          "已记入面板，签完看面板汇总即可");
      }
      saveEntries(entries);
    }
  } catch (e) {}
  $done({});
} else {
  $done();
}
