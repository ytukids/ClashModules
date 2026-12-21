// Clash 异常连接提醒
// 每分钟读取外部控制器的 /connections 快照，按信号打分，达到阈值才通知。
// 数据只存在本机 $persistentStore，不上传任何地方。

const STORE_KEY = "rachel.anomaly-monitor.v1";
const DAY = 24 * 60 * 60 * 1000;

// ---------- 参数解析 ----------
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
const CONTROLLER = (args.controller || "http://127.0.0.1:9090").replace(/\/+$/, "");
const SECRET = args.secret || "";
const LEARN_DAYS = Math.max(0, Number(args.learnDays || 5));
const THRESHOLD = Math.max(1, Number(args.threshold || 4));
const CLEAR_HISTORY = args.clearHistory === "1" || args.clearHistory === "true";
const WHITELIST = (args.whitelist || "")
  .split(/[;；\s]+/)
  .map(function (s) { return s.trim().toLowerCase(); })
  .filter(Boolean);

// 常见正常端口：网页、DNS、推送、邮件、NTP、QUIC 等
const NORMAL_PORTS = {
  53: 1, 80: 1, 123: 1, 443: 1, 465: 1, 587: 1, 853: 1, 993: 1,
  3478: 1, 5223: 1, 5228: 1, 8080: 1, 8443: 1
};
// 已知正常的主域名后缀（系统服务），不参与新域名计分
const SYSTEM_SUFFIXES = [
  "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
  "google.com", "gstatic.com", "googleapis.com"
];

// ---------- 状态 ----------
function loadState() {
  try {
    const raw = $persistentStore.read(STORE_KEY);
    if (raw) return JSON.parse(raw);
  } catch (e) { /* 状态损坏就重建 */ }
  return null;
}
function saveState(state) {
  $persistentStore.write(JSON.stringify(state), STORE_KEY);
}
function freshState(now) {
  return {
    startedAt: now,
    lastRun: 0,
    runs: 0,
    known: {},        // 主域名 -> 首次见到时间
    alerted: {},      // 主域名/IP -> 上次提醒时间
    sightings: {},    // 目标 -> 最近出现时间数组（心跳检测）
    history: [],      // 最近提醒记录，面板可翻看，7 天自动过期
    lastSummary: "还没有运行过"
  };
}

// ---------- 工具 ----------
function isIP(s) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || s.indexOf(":") >= 0;
}
// 取主域名（eTLD+1 的近似）：处理 com.cn 这类二级后缀
function registrableDomain(host) {
  const parts = host.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  const twoLevel = { "com.cn": 1, "net.cn": 1, "org.cn": 1, "gov.cn": 1, "co.uk": 1, "com.hk": 1, "com.tw": 1, "co.jp": 1 };
  const last2 = parts.slice(-2).join(".");
  if (twoLevel[last2]) return parts.slice(-3).join(".");
  return last2;
}
function endsWithSuffix(host, suffix) {
  return host === suffix || host.slice(-(suffix.length + 1)) === "." + suffix;
}
function isWhitelisted(host, main) {
  for (let i = 0; i < WHITELIST.length; i++) {
    if (endsWithSuffix(host, WHITELIST[i]) || main === WHITELIST[i]) return true;
  }
  for (let i = 0; i < SYSTEM_SUFFIXES.length; i++) {
    if (endsWithSuffix(host, SYSTEM_SUFFIXES[i])) return true;
  }
  return false;
}
function fmtBytes(n) {
  if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + "MB";
  if (n >= 1024) return (n / 1024).toFixed(0) + "KB";
  return n + "B";
}

function fmtTime(ts) {
  const d = new Date(ts);
  const p = function (n) { return (n < 10 ? "0" : "") + n; };
  return (d.getMonth() + 1) + "/" + d.getDate() + " " + p(d.getHours()) + ":" + p(d.getMinutes());
}

// ---------- 面板模式 ----------
if (args.mode === "panel") {
  const st = loadState();
  let content = st ? st.lastSummary : "还没有运行过，先确认外部控制器已开启";
  if (st && Array.isArray(st.history)) {
    const recent = st.history.filter(function (h) { return Date.now() - h.time < 7 * DAY; }).slice(-5).reverse();
    if (recent.length) {
      content += "\n— 最近提醒 —";
      recent.forEach(function (h) {
        content += "\n" + fmtTime(h.time) + " " + h.target + (h.port ? ":" + h.port : "") +
          "（" + h.score + "分）" + h.signals.join("、");
      });
    }
  }
  // 旧版没存提醒详情，但 alerted 里留有提醒过的主域名和时间，补显示出来
  if (st && st.alerted) {
    const inHistory = {};
    (st.history || []).forEach(function (h) { inHistory[registrableDomain(h.target)] = 1; inHistory[h.target] = 1; });
    const legacy = Object.keys(st.alerted)
      .filter(function (k) { return Date.now() - st.alerted[k] < 7 * DAY && !inHistory[k]; })
      .sort(function (a, b) { return st.alerted[b] - st.alerted[a]; })
      .slice(0, 5);
    if (legacy.length) {
      content += "\n— 旧版提醒（只存了主域名，无分数详情）—";
      legacy.forEach(function (k) {
        content += "\n" + fmtTime(st.alerted[k]) + " " + k;
      });
    }
  }
  $done({ title: "异常连接提醒", content: content });
} else {
  main();
}

function main() {
  const now = Date.now();
  const state = loadState() || freshState(now);
  if (!Array.isArray(state.history)) state.history = [];
  if (CLEAR_HISTORY) {
    const had = state.history.length;
    state.history = [];
    // 手动清时给反馈；忘了改回 0 时最多每小时提醒一次，不刷屏
    if (!state.clearWarnedAt || now - state.clearWarnedAt > 60 * 60 * 1000) {
      state.clearWarnedAt = now;
      saveState(state);
      $notification.post("异常连接提醒", had ? "提醒历史已清空" : "提醒历史本来就是空的", "记得把模块设置里的「清空历史」改回 0，不然新提醒也存不下来。");
    } else {
      saveState(state);
    }
  }
  const learning = now - state.startedAt < LEARN_DAYS * DAY;

  const headers = {};
  if (SECRET) headers["Authorization"] = "Bearer " + SECRET;

  $httpClient.get(
    { url: CONTROLLER + "/connections", headers: headers, timeout: 8 },
    function (error, response, data) {
      if (error || !response || response.status !== 200) {
        const msg = error ? String(error) : "HTTP " + (response && response.status);
        console.log("读取连接失败: " + msg);
        state.lastSummary = "上次运行失败：" + msg + "\n检查外部控制器是否开启、密钥是否正确";
        state.lastRun = now;
        saveState(state);
        // 连续失败只提醒一次，避免刷屏
        if (!state.failNotified) {
          state.failNotified = true;
          saveState(state);
          $notification.post("异常连接提醒", "连不上外部控制器", msg + "。到 Clash「更多 › 客户端设置 › 外部控制器」选“本机”，并核对模块设置里的密钥。");
        }
        $done();
        return;
      }
      state.failNotified = false;

      let snapshot;
      try { snapshot = JSON.parse(data); } catch (e) {
        console.log("连接数据解析失败");
        $done();
        return;
      }
      const conns = snapshot.connections || [];
      const hour = new Date(now).getHours();
      const night = hour >= 1 && hour < 6;
      const alerts = [];

      conns.forEach(function (c) {
        const meta = c.metadata || {};
        const host = (meta.host || "").toLowerCase();
        const destIP = meta.destinationIP || "";
        const port = Number(meta.destinationPort || 0);
        const upload = Number(c.upload || 0);
        const download = Number(c.download || 0);
        const rule = c.rule || "";

        const target = host || destIP;
        if (!target) return;
        // 本机和局域网不监控
        if (target === "127.0.0.1" || target === "localhost") return;
        if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(target)) return;

        const bareIP = !host && !!destIP;
        const main = host ? registrableDomain(host) : destIP;
        const knownBefore = !!state.known[main];
        const whitelisted = host ? isWhitelisted(host, main) : false;

        // 心跳检测：记录出现时间，间隔高度规律才算
        const seen = state.sightings[main] || [];
        if (!seen.length || now - seen[seen.length - 1] > 30000) {
          seen.push(now);
          if (seen.length > 12) seen.shift();
          state.sightings[main] = seen;
        }
        let heartbeat = false;
        if (seen.length >= 5) {
          const gaps = [];
          for (let i = 1; i < seen.length; i++) gaps.push(seen[i] - seen[i - 1]);
          const avg = gaps.reduce(function (a, b) { return a + b; }, 0) / gaps.length;
          const regular = gaps.every(function (g) { return Math.abs(g - avg) < avg * 0.25; });
          heartbeat = regular && avg >= 30000 && avg <= 15 * 60 * 1000;
        }

        // 打分
        let score = 0;
        const signals = [];
        if (!knownBefore && !whitelisted) { score += 1; signals.push(bareIP ? "新目标" : "新域名"); }
        if (bareIP) { score += 2; signals.push("裸IP直连"); }
        if (port && !NORMAL_PORTS[port]) { score += 1; signals.push("非标准端口" + port); }
        if (upload > 5 * 1024 * 1024 && upload > download * 3) {
          score += 2; signals.push("上传异常 " + fmtBytes(upload));
        }
        if (heartbeat && !knownBefore) { score += 3; signals.push("规律心跳"); }
        if (night && !knownBefore && (upload > 1024 * 1024 || heartbeat)) {
          score += 1; signals.push("深夜活动");
        }
        if (/REJECT/i.test(rule)) { score += 1; signals.push("命中拒绝规则仍在连接"); }

        // 学习期只记录；之后达到阈值且 24 小时内没提醒过才通知
        if (!learning && score >= THRESHOLD && !whitelisted) {
          const last = state.alerted[main] || 0;
          if (now - last > DAY) {
            state.alerted[main] = now;
            alerts.push({
              target: host || destIP,
              port: port,
              score: score,
              signals: signals,
              upload: upload,
              download: download
            });
          }
        }

        if (!knownBefore) state.known[main] = now;
      });

      // 清理过旧记录，防止状态无限膨胀
      const cutoff = now - 90 * DAY;
      Object.keys(state.known).forEach(function (k) {
        if (state.known[k] < cutoff) delete state.known[k];
      });
      Object.keys(state.sightings).forEach(function (k) {
        const arr = state.sightings[k];
        if (!arr.length || now - arr[arr.length - 1] > 7 * DAY) delete state.sightings[k];
      });

      state.runs += 1;
      state.lastRun = now;
      const learnLeft = learning
        ? Math.ceil((state.startedAt + LEARN_DAYS * DAY - now) / DAY)
        : 0;
      state.lastSummary =
        (learning ? "学习期，还剩约 " + learnLeft + " 天（只记录不提醒）" : "监控中") +
        "\n已知主域名 " + Object.keys(state.known).length + " 个" +
        "\n本次连接 " + conns.length + " 条，累计运行 " + state.runs + " 次";
      saveState(state);

      // 提醒存进历史，通知错过了也能在面板翻；7 天自动过期，最多留 50 条
      alerts.forEach(function (a) {
        state.history.push({
          time: now, target: a.target, port: a.port,
          score: a.score, signals: a.signals
        });
      });
      state.history = state.history
        .filter(function (h) { return now - h.time < 7 * DAY; })
        .slice(-50);
      saveState(state);

      alerts.slice(0, 3).forEach(function (a) {
        $notification.post(
          "异常连接提醒（" + a.score + "分）",
          a.target + (a.port ? ":" + a.port : ""),
          a.signals.join("、") + "；上传 " + fmtBytes(a.upload) + "，下载 " + fmtBytes(a.download) +
          "。确认是正常 App 的话，把域名加进模块设置的白名单。"
        );
      });
      if (alerts.length) console.log("本次提醒 " + alerts.length + " 条");
      $done();
    }
  );
}
