export const escapeHtml = (s: string) => s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const shell = (body: string) => `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Cove · 安全连接</title><style>body{font:16px/1.7 system-ui,sans-serif;background:#eef4f3;color:#163532;margin:0;padding:24px}main{max-width:560px;margin:7vh auto;background:white;padding:30px;border-radius:20px;box-shadow:0 14px 48px #16353212}h1{font-size:26px}small,p{color:#506863}input,button{font:inherit;padding:11px 15px;border-radius:9px;border:1px solid #b4c7c0;box-sizing:border-box}input{width:100%;margin:10px 0}button{background:#176354;color:white;cursor:pointer;margin:6px 5px 6px 0}button:disabled{opacity:.5}button.secondary{background:white;color:#176354}img{display:block;width:240px;height:240px;margin:18px auto}a{color:#176354}.note{background:#f0f5f3;padding:14px;border-radius:10px}code{overflow-wrap:anywhere}</style><main>${body}</main></html>`;
export function loginHtml(csrf: string, request: string): string {
  return shell(`<small>COVE RESONANCE</small><h1>登录你的连接管理页</h1><p>输入你在 Render 中设置的管理密钥。这里不接收网易云密码或 Cookie。</p><form method="post" action="/admin/login"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="request" value="${escapeHtml(request)}"><label>管理密钥<input name="secret" type="password" autocomplete="current-password" minlength="32" maxlength="512" required></label><button>登录</button></form><p class="note">请只在自己的服务器页面输入管理密钥，不要发到聊天中。</p>`);
}
export function consentHtml(csrf: string, id: string, name: string, callback: string, remainingMinutes = 15): string {
  return shell(`<small>COVE RESONANCE / OAUTH</small><h1>允许 ChatGPT 连接？</h1><p>请求方名称（由客户端提供）：<strong>${escapeHtml(name)}</strong></p><p>回调地址：<code>${escapeHtml(callback)}</code></p><p>本次请求剩余约 ${remainingMinutes} 分钟，请在此页面完成确认。</p><p class="note">允许后，该连接可读取你的网易云歌单、听歌记录和一起听消息，也可修改歌单、控制播放及向聊天室发消息。仅同意你刚刚在 ChatGPT 中发起的连接。</p><form method="post" action="/admin/consent"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}"><input type="hidden" name="request" value="${escapeHtml(id)}"><button name="decision" value="allow">允许连接</button><button class="secondary" name="decision" value="deny">拒绝</button></form>`);
}
export function expiredConsentHtml(): string {
  return shell(`<small>COVE RESONANCE / OAUTH</small><h1>本次授权链接已失效</h1><p>授权页可能已超时、已提交过，或服务刚刚重启。本次请求不会再签发新的授权码。</p><p class="note">请关闭此页面，回到 ChatGPT 的“一起听歌”设置重新点击“关联”，再在新页面中点击“允许连接”。刷新旧页面不能恢复这次授权。</p><p>管理密钥不需要修改，也不需要绑定网易云。</p>`);
}
export function dashboardHtml(csrf: string, nonce: string): string {
  return shell(`<small>COVE RESONANCE</small><h1>网易云 · 安全扫码登录</h1><p id="status" role="status" aria-live="polite">正在检查状态…</p><p class="note">使用网易云官方 App 扫码并亲自确认。二维码和登录会话不会进入聊天。登录仅保留在服务器内存，免费服务休眠或重启后需重新扫码。</p><button id="qr">生成登录二维码</button><button id="disconnect" class="secondary">断开网易云并撤销 MCP 授权</button><img id="image" hidden alt="网易云登录二维码"><p id="message" role="status" aria-live="polite"></p><button id="revoke" class="secondary">撤销全部 ChatGPT 授权</button><button id="logout" class="secondary">退出管理页</button><script nonce="${nonce}">
const csrf=${JSON.stringify(csrf)};let timer=0,ended=true,polling=false,expires=0;const $=id=>document.getElementById(id);
async function api(path,body){const r=await fetch('/admin/'+path,{method:body===undefined?'GET':'POST',credentials:'same-origin',headers:{'content-type':'application/json','x-cove-csrf':csrf},body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok)throw Object.assign(Error(r.status===401?'管理登录已过期，请刷新页面重新登录。':'操作未完成，请稍后重试。'),{status:r.status});return r.json()}
async function status(){const s=await api('status');$('status').textContent=s.bound?'已保存本次扫码登录会话；一起听连接需在 ChatGPT 中单独验证。':'尚未登录网易云。';return s.bound}
function finish(message){ended=true;clearTimeout(timer);$('image').hidden=true;$('image').removeAttribute('src');$('qr').disabled=false;$('message').textContent=message}
async function poll(){
  if(ended||polling||document.hidden)return;
  clearTimeout(timer);polling=true;
  try{
    const s=await api('qr/check',{});
    if(ended)return;
    if(s.code===803||s.code===800){
      const bound=await status();
      finish(bound?'已登录。现在可以回到 ChatGPT 验证一起听连接。':'二维码已过期，请重新生成。');
    }else{
      $('message').textContent=s.code===802?'已扫码，请在网易云 App 中确认。':'等待扫码…';
    }
  }catch(e){
    if(ended)return;
    if(e.status===401||e.status===403)finish('管理登录已失效，请刷新页面重新登录。');
    else if(Date.now()>=expires)finish('暂时无法确认扫码结果，请刷新查看登录状态。');
    else $('message').textContent=e.status===502?'服务器暂时无法查询网易云，正在重试…':e.status===503?'服务器暂时无法保存登录，正在重试…':'连接暂时中断，正在重新检查扫码结果…';
  }finally{
    polling=false;
    if(!ended&&!document.hidden)timer=setTimeout(poll,3000);
  }
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void poll()});
window.addEventListener('online',()=>void poll());
$('qr').onclick=async()=>{clearTimeout(timer);$('qr').disabled=true;try{const s=await api('qr/start',{});expires=Date.now()+(s.pending?s.remainingMs:180000);ended=false;if(s.pending){$('message').textContent='正在继续检查之前的扫码…';void poll();return;}$('image').src=s.image;$('image').hidden=false;$('message').textContent='请用网易云 App 扫码。';timer=setTimeout(poll,3000)}catch(e){$('message').textContent=e.message;$('qr').disabled=false}};
$('disconnect').onclick=async()=>{if(!confirm('停止本服务器连接，并撤销全部 ChatGPT 授权？这不会撤销网易云已签发的登录会话。'))return;ended=true;clearTimeout(timer);try{await api('disconnect',{});location.assign('/admin')}catch(e){$('message').textContent=e.message}};
$('revoke').onclick=async()=>{if(!confirm('撤销全部 ChatGPT 授权？之后需要重新连接。'))return;try{await api('revoke',{});$('message').textContent='已撤销全部 ChatGPT 授权。'}catch(e){$('message').textContent=e.message}};
$('logout').onclick=async()=>{try{await api('logout',{});location.assign('/admin')}catch(e){$('message').textContent=e.message}};status().catch(e=>$('message').textContent=e.message);
</script>`);
}
