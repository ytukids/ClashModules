// 中国电信接口探针 v0.2（Clash 模块脚本；v0.2 模块侧排除登录域名解密，脚本逻辑不变）
// 只记录打开电信 App 时请求的 host+path（不记参数、不记凭证、不记响应），
// 用于摸清金豆/签到接口。存储上限 80 条，面板 clear=1 手动运行定时脚本清空，
// 记录 7 天自动过期。删模块前先清空，不留孤儿数据。
const KEY = "telecom_probe_v1";
const CAP = 80, TTL = 7 * 24 * 3600 * 1000;
function load() { try { return JSON.parse($persistentStore.read(KEY) || "{}"); } catch (e) { return {}; } }
function save(st) { $persistentStore.write(JSON.stringify(st), KEY); }
const arg = (typeof $argument !== "undefined" && $argument) ? String($argument) : "";
if (typeof $request !== "undefined" && $request.url) {
  const m = /^https:\/\/([^\/]+)(\/[^?#]*)?/.exec($request.url);
  if (m) {
    const item = m[1] + (m[2] || "/");
    const st = load(); const now = Date.now();
    st.items = (st.items || []).filter(function (x) { return now - x.t < TTL; });
    if (!st.items.some(function (x) { return x.u === item; })) {
      st.items.push({ u: item, t: now });
      if (st.items.length > CAP) st.items = st.items.slice(-CAP);
      save(st);
    }
  }
  $done({});
} else {
  const st = load();
  if (/clear=1/.test(arg)) {
    $persistentStore.write(null, KEY);
    $notification.post("中国电信探针", "", "已清空全部记录");
  } else {
    const items = (st.items || []).map(function (x) { return x.u; });
    $notification.post("中国电信探针", "共 " + items.length + " 条接口路径",
      items.length ? items.join("\n") : "暂无记录：导入模块后打开电信 App 进金豆/签到页");
  }
  $done({});
}
