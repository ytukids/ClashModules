// 网易云音乐每日签到（试点 v1）
// 抓取模式：打开 music.163.com 网页版时，从 weapi 请求头里只取 Cookie 存本地（不打日志、不外发）。
// 定时模式：每天用该 Cookie 调官方 dailyTask 接口（type=0 App 端 / type=1 PC 端），结果弹通知。
// 出站域名只有 music.163.com。凭证是登录会话票据，只存 Clash 本地脚本存储。

const KEY = "ncm_cookie_v1";
const NAME = "网易云签到";

function notify(sub, body) {
  $notification.post(NAME, sub || "", body || "");
}

if (typeof $request !== "undefined" && $request && $request.headers) {
  // ---- 抓取模式 ----
  const headers = $request.headers;
  const cookie = headers.Cookie || headers.cookie || "";
  if (cookie.indexOf("MUSIC_U=") !== -1) {
    const old = $persistentStore.read(KEY);
    if (old !== cookie) {
      $persistentStore.write(cookie, KEY);
      notify("凭证已保存", "之后每天 8:10 自动签到，可在模块里手动运行一次测试");
    }
  }
  $done({});
} else {
  // ---- 定时签到模式 ----
  const cookie = $persistentStore.read(KEY);
  if (!cookie) {
    notify("未配置凭证", "先用 Safari 打开 music.163.com 并登录，再刷新一次页面");
    $done();
  } else {
    const tasks = [
      { label: "App端", type: 0, ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1" },
      { label: "PC端", type: 1, ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15" },
    ];
    const results = [];
    let idx = 0;
    const next = () => {
      if (idx >= tasks.length) {
        notify(results.join("，"), "");
        $done();
        return;
      }
      const t = tasks[idx++];
      $httpClient.get(
        {
          url: "https://music.163.com/api/point/dailyTask?type=" + t.type,
          headers: {
            Cookie: cookie,
            "User-Agent": t.ua,
            Referer: "https://music.163.com/",
          },
        },
        (error, response, data) => {
          if (error) {
            results.push(t.label + "网络失败");
          } else {
            let code = null, point = null;
            try {
              const j = JSON.parse(data);
              code = j.code;
              point = j.point;
            } catch (e) {}
            if (code === 200) results.push(t.label + "成功" + (point ? " +" + point + "云贝" : ""));
            else if (code === -2) results.push(t.label + "今日已签");
            else if (code === 301 || code === -462) results.push(t.label + "凭证失效，需重新登录网页版抓取");
            else results.push(t.label + "异常 code=" + code);
          }
          next();
        }
      );
    };
    next();
  }
}
