// 自动加入 TestFlight：ID 从模块面板参数 $argument 传入，逗号分隔
// argument 格式: ids=VCIvwk2g,xxxx&clear=0  clear=1 时清空本地会话数据
const arg = {};
String($argument || '').split('&').forEach(p => {
  const i = p.indexOf('=');
  if (i > 0) arg[p.slice(0, i)] = p.slice(i + 1);
});
const KEYS = ['tf_key','tf_session_id','tf_session_digest','tf_request_id','tf_amd_m','tf_ua','tf_done','tf_ts'];
if (arg.clear === '1') {
  KEYS.forEach(k => $persistentStore.write('', k));
  $notification.post('TF 数据已清空', '本地会话信息已删除', '记得把面板里的清空开关改回 0');
  $done();
} else {
  run();
}
async function run() {
  const ts = Number($persistentStore.read('tf_ts') || 0);
  if (ts && Date.now() - ts > 7 * 24 * 3600 * 1000) {
    KEYS.forEach(k => $persistentStore.write('', k));
    $notification.post('TF 会话已过期', '超过7天未抢到，本地数据已自动清空', '想继续抢请重新抓一次会话');
    $done(); return;
  }
  const key = $persistentStore.read('tf_key');
  if (!key) { console.log('未抓到 TF 会话信息，先开抓取脚本打开一次 TestFlight'); $done(); return; }
  const done = ($persistentStore.read('tf_done') || '').split(',').filter(Boolean);
  const ids = (arg.ids || '').split(',').map(s => s.trim()).filter(s => s && !done.includes(s));
  if (!ids.length) { console.log('没有待加入的 TF ID（面板未填或已全部加入）'); $done(); return; }
  const header = {
    'X-Session-Id': $persistentStore.read('tf_session_id') || '',
    'X-Session-Digest': $persistentStore.read('tf_session_digest') || '',
    'X-Request-Id': $persistentStore.read('tf_request_id') || '',
    'X-Apple-AMD-M': $persistentStore.read('tf_amd_m') || '',
    'User-Agent': $persistentStore.read('tf_ua') || ''
  };
  const base = 'https://testflight.apple.com/v3/accounts/' + key + '/ru/';
  const req = (method, url) => new Promise(res => {
    $httpClient[method]({ url, headers: header }, (e, r, d) => res({ e, r, d }));
  });
  for (const id of ids) {
    const { e, r, d } = await req('get', base + id);
    if (e) { console.log(id + ' 请求失败: ' + e); continue; }
    if (r.status === 404) { console.log(id + ' 不存在或链接失效'); continue; }
    let json; try { json = JSON.parse(d); } catch (_) { console.log(id + ' 响应解析失败'); continue; }
    if (!json.data) { console.log(id + ': ' + ((json.messages || [])[0] || {}).message); continue; }
    if (json.data.status === 'FULL') { console.log(json.data.app.name + ' 已满，继续等'); continue; }
    const acc = await req('post', base + id + '/accept');
    let name = id; try { name = JSON.parse(acc.d).data.name; } catch (_) {}
    done.push(id);
    $persistentStore.write(done.join(','), 'tf_done');
    $notification.post('🎉 ' + name, 'TestFlight 加入成功', '可以关闭本模块了');
  }
  const remain = (arg.ids || '').split(',').map(x => x.trim()).filter(x => x && !done.includes(x));
  if (!remain.length) {
    KEYS.forEach(k => $persistentStore.write('', k));
    $notification.post('TF 全部加入完毕', '本地会话数据已自动清空', '可以删除本模块了，不留孤儿数据');
  }
  $done();
}
