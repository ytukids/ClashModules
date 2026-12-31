// 抓取 TestFlight 会话信息，只存手机本地 $persistentStore，不外发
const h = $request.headers || {};
const get = (n) => h[n] || h[n.toLowerCase()] || '';
const m = $request.url.match(/accounts\/([^/]+)\/apps/);
if (m) $persistentStore.write(m[1], 'tf_key');
$persistentStore.write(get('X-Session-Id'), 'tf_session_id');
$persistentStore.write(get('X-Session-Digest'), 'tf_session_digest');
$persistentStore.write(get('X-Request-Id'), 'tf_request_id');
$persistentStore.write(get('X-Apple-AMD-M'), 'tf_amd_m');
$persistentStore.write(get('User-Agent'), 'tf_ua');
$persistentStore.write(String(Date.now()), 'tf_ts');
if ($persistentStore.read('tf_request_id')) {
  $notification.post('TF 信息获取成功', '请关闭本模块的抓取脚本开关', '然后开启定时抢名额脚本');
} else {
  $notification.post('TF 信息获取失败', '确认已开启 HTTPS 解密且包含 testflight.apple.com', '');
}
$done({});
