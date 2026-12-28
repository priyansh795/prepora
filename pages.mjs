import {createHash} from 'node:crypto'

const submitGuard = `
const form = document.querySelector('form')
if (form) {
  const button = form.querySelector('button')
  const label = button.textContent
  form.addEventListener('submit', event => {
    if (button.disabled) return event.preventDefault()
    button.disabled = true
    button.textContent = 'Please wait…'
    button.setAttribute('aria-busy','true')
  })
  window.addEventListener('pageshow', () => {
    button.disabled = false
    button.textContent = label
    button.removeAttribute('aria-busy')
  })
}`
export const formScriptHash = createHash('sha256').update(submitGuard).digest('base64')
const escapeHTML = s => String(s || '').replace(/[&<>"']/g, c=>'&#'+c.charCodeAt(0)+';')
function shell(title,body){
return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} · Prepora</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#fff8f0;color:#1c1c1e;font:16px/1.5 system-ui;display:grid;place-items:center;min-height:100svh;padding:18px}main{width:min(440px,100%);min-width:0;background:white;padding:clamp(18px,5vw,34px);border:1px solid #fed7aa;border-radius:24px;box-shadow:0 12px 38px #6a33100d}
a{color:#a13d09;font-weight:650}header{font-weight:850;font-size:21px}header b{background:#f97316;border-radius:10px;padding:4px 10px;margin-right:7px}
h1{font-size:26px;letter-spacing:-.8px;margin:20px 0 14px}input,button,.btn{font:inherit;display:block;width:100%;padding:12px;border-radius:12px;border:1px solid #d3d3d5;background:white;color:inherit}input{margin:5px 0 14px}button,.btn{text-align:center;cursor:pointer;font-weight:700;text-decoration:none}button{background:#f97316;color:#19120a;border:0;margin:14px 0}small{display:block;margin:12px 0;text-align:center;color:#656569}article{border-top:1px solid #ddd;padding:12px 0;overflow-wrap:anywhere}p{font-size:14px}nav{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;font-size:14px}
@media(prefers-color-scheme:dark){body{background:#19191b;color:white}main,input,.btn{background:#252528;border-color:#59595e}a{color:#ffb578}small{color:#ddd}}
</style><main><header><b>P</b> Prepora</header><h1>${title}</h1>${body}</main></html>`
}
export function form(mode,next,message=''){
 const signup=mode==='signup', update=mode==='update', forgot=mode==='forgot', logout=mode==='logout'
 const title=({signup:'Create account',login:'Sign in',forgot:'Reset password',update:'Choose a new password',logout:'Sign out'})[mode]
 const url='?return_to='+encodeURIComponent(next)
 if(mode==='sent')return shell('Check your email',`<p role="status">If this email is registered, a password reset link is on its way.</p><p>Check spam too. Open the newest link in this same browser. On a phone, you can copy the unopened link from your email and paste it into this browser’s address bar.</p><nav><a href="/login${url}&mode=forgot">Request another link</a><a href="/login${url}">Back to sign in</a></nav><script>${submitGuard}</script>`)
 const alt=!(forgot||update||logout)
 return shell(title,`${message?'<p role="alert">'+escapeHTML(message)+'</p>':''}
 ${forgot?'<p>Enter your account email. Open the reset link in this browser, on this device.</p>':''}
 <form action="/auth/${mode}${url}" method="post">
 ${signup?'<label>Full name<input name="name" required maxlength="80" autocomplete="name"></label>':''}
 ${update||logout?'':'<label>Email<input type="email" name="email" required autocomplete="email"></label>'}
 ${forgot||logout?'':'<label>Password<input type="password" name="password" required '+(mode==='login'?'':'minlength="8" maxlength="128" ')+'autocomplete="'+(mode==='login'?'current':'new')+'-password"></label>'}
 ${update?'<label>Confirm new password<input type="password" name="confirm" required minlength="8" maxlength="128" autocomplete="new-password"></label>':''}
 ${alt?'<p>Prepora’s owner can see your name and email in the login dashboard.</p>':''}
 <button>${forgot?'Send reset link':title}</button></form>
 <nav>${mode==='login'?'<a href="/login'+url+'&mode=signup">Create account</a><a href="/login'+url+'&mode=forgot">Forgot password?</a>':'<a href="'+(logout?'/home':'/login'+url)+'">'+(logout?'Cancel':'Back to sign in')+'</a>'}</nav><script>${submitGuard}</script>`)
}
export function dashboard(rows){
 return shell('Unique logins · '+rows.length,rows.map(r=>'<article><strong>'+escapeHTML(r.name||'Student')+'</strong><br>'+escapeHTML(r.email)+'</article>').join('')+'<a href="/home">Back to Prepora</a>')
}
