// 中国移动 App 每日签到 v1（Clash 模块脚本）
// 抓取模式：打开中国移动 App 签到页时，从 wx.10086.cn/qwhdsso/appTokenLogin
//   请求体里取 token/provinceCode/cityCode/userCheckId 存本地（不打日志、不外发）。
// 定时模式：每天用该凭证走 SSO 换活动会话，查签到状态，未签则签到，
//   再回查确认，并领取可领的累计/连签奖励，结果弹通知。
// 出站域名只有 wx.10086.cn。凭证是登录会话票据，只存 Clash 本地脚本存储。
// 接口链路依据社区抓包实现 mli84/cmcc-auto-checkin（2026-12-19 版）还原。
// 存储键：cmcc_cred_v1（凭证 JSON）、cmcc_ts_v1（抓取时间戳）。
// 清理：面板「清空数据」填 1 手动运行定时脚本即全清；凭证超过 35 天
//   定时脚本自动清空并通知重新抓取。删模块前先跑一次清空，不留孤儿键。

const KEY_CRED = "cmcc_cred_v1";
const KEY_TS = "cmcc_ts_v1";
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

async function runCheckin(cred) {
  // 1. 登录中转页取 sid
  const loginPage = await http({
    url: BASE + "/qwhdsso/login?dlwmh=true&actUrl=" + encodeURIComponent(ACT_URL),
    headers: { "User-Agent": UA, "Accept-Language": "zh-CN,zh-Hans;q=0.9" },
    timeout: 15
  });
  if (loginPage.err) return "登录页请求失败：" + loginPage.err;
  const m = /loginPath\s*=\s*'([^']+)'/.exec(loginPage.data);
  if (!m) return "登录页未返回 sid，SSO 入口可能已变更";
  const loginUrl = BASE + "/qwhdsso" + m[1];

  // 2. appTokenLogin 换活动页地址
  const body = {
    provinceCode: cred.provinceCode || "731",
    cityCode: cred.cityCode || "0731",
    userCheckId: cred.userCheckId || "",
    carrierOperator: cred.carrierOperator || "002",
    appVersionCode: cred.appVersionCode || "12.5.2",
    took: 120 + Math.floor(Math.random() * 780),
    jwtToken: null,
    token: cred.token
  };
  const login = await http({
    method: "POST",
    url: loginUrl,
    headers: {
      "User-Agent": UA,
      "Content-Type": "application/json;charset=UTF-8",
      "Accept-Language": "zh-CN,zh-Hans;q=0.9"
    },
    body: JSON.stringify(body),
    timeout: 15
  });
  if (login.err) return "登录请求失败：" + login.err;
  let loginJson;
  try { loginJson = JSON.parse(login.data); } catch (e) { return "登录响应不是 JSON"; }
  if (loginJson.code !== "SUCCESS" || !loginJson.data || !loginJson.data.url) {
    return "登录失败：" + (loginJson.code || "") + " " + (loginJson.msg || "") +
      "（凭证可能已过期，进 App 签到页重新抓取）";
  }
  const actUrl = loginJson.data.url;
  if (actUrl.indexOf(BASE + "/") !== 0) return "活动页地址域名异常，已中止";

  // 3. 访问活动页拿会话 Cookie
  const act = await http({
    url: actUrl,
    headers: { "User-Agent": UA, "Accept-Language": "zh-CN,zh-Hans;q=0.9" },
    timeout: 15
  });
  if (act.err) return "活动页请求失败：" + act.err;
  const setCookie = (act.resp.headers && (act.resp.headers["Set-Cookie"] || act.resp.headers["set-cookie"])) || "";
  const cm = /([A-Z_]*SESSION_TOKEN=[^;]+)/.exec(setCookie);
  if (!cm) return "未取得活动会话令牌，会话兑换失败";
  const cookie = cm[1];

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
  if (!status) return "查询签到状态失败";
  const acc = (status.userinfo && status.userinfo.accumulateTimes) || "?";
  const signedToday = (status.markstatus || []).some(function (d) {
    return d.date === today && d.status === "1";
  });

  const lines = [];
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
    if (mark.err) return "签到请求失败：" + mark.err;
    let mj;
    try { mj = JSON.parse(mark.data); } catch (e) { return "签到响应不是 JSON"; }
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
      return "签到失败：" + (mj.code || "") + " / " + (mj.status || "") + " / " + (mj.msg || "");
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
  return lines.join("\n");
}

if (typeof $request !== "undefined" && $request && $request.url) {
  // ---- 抓取模式 ----
  try {
    const payload = JSON.parse($request.body || "{}");
    if (payload.token) {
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
      if (old !== serialized) {
        $persistentStore.write(serialized, KEY_CRED);
        $persistentStore.write(String(Date.now()), KEY_TS);
        notify("凭证已保存", "每天 8:20 自动签到，可在模块里手动运行「中国移动签到」测试");
      }
    }
  } catch (e) { /* 不是目标请求体，忽略 */ }
  $done({});
} else {
  // ---- 定时签到模式 ----
  const args = parseArgument();
  if (args.clear === "1") {
    clearAll();
    notify("已清空", "凭证和时间戳已删除，之后可安全删除模块");
    $done();
  } else {
    const raw = $persistentStore.read(KEY_CRED);
    const ts = parseInt($persistentStore.read(KEY_TS) || "0", 10);
    if (!raw) {
      notify("未配置凭证", "先开着模块进中国移动 App → 我的 → 签到领流量，看到「凭证已保存」即可");
      $done();
    } else if (ts && Date.now() - ts > EXPIRE_MS) {
      clearAll();
      notify("凭证已过期并自动清空", "进中国移动 App 签到页重新抓取一次");
      $done();
    } else {
      let cred = null;
      try { cred = JSON.parse(raw); } catch (e) { /* 落到下方报错 */ }
      if (!cred || !cred.token) {
        notify("凭证损坏", "面板「清空数据」填 1 清掉后，进 App 签到页重新抓取");
        $done();
      } else {
        runCheckin(cred).then(function (result) {
          notify("", result);
          $done();
        }).catch(function (e) {
          notify("运行异常", String(e && e.message || e));
          $done();
        });
      }
    }
  }
}
