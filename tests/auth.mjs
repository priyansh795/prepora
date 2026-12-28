import handler from '../api/prepora.mjs'
import assert from 'node:assert/strict'
import papers from '../papers.mjs'
process.env.SUPABASE_URL='https://sample.supabase.co'
process.env.SUPABASE_PUBLISHABLE_KEY='test'
process.env.PREPORA_OWNER_EMAIL='owner@example.org'
let user={id:'123',email:'student@example.org',email_confirmed_at:'2026-01-01',user_metadata:{full_name:'Student'}}
const records=new Set()
let redirect,location,updates=0,reporting=true,limited=false
global.fetch=async function(input,params){
 const url=new URL(input.url||input)
 if(url.hostname==='drive.google.com')return new Response('%PDF-1.5')
 switch(url.pathname){
 case '/auth/v1/recover':
  redirect=new URL(url.searchParams.get('redirect_to'))
  if(limited)return Response.json({code:'over_email_send_rate_limit',msg:'limit'},{status:429})
  return Response.json({})
 case '/auth/v1/user':
  if(params.method==='PUT')updates++
  return Response.json(user)
 case '/auth/v1/token':return Response.json({access_token:'token',refresh_token:'r',expires_in:3600,token_type:'bearer',user})
 case '/rest/v1/rpc/prepora_record_login':if(!reporting)return new Response(null,{status:403});records.add(user.id);return new Response(null,{status:204})
 case '/rest/v1/rpc/prepora_owner_list':return Response.json([...records].map(id=>({name:'<img>',email:'test@example.org'})))
 default:throw Error(url.pathname)
 }
}
let cookie=''
async function run(url,status,body){
 const res={statusCode:200,setHeader(k,v){if(k==='Location')location=v;if(k==='Set-Cookie')cookie=v.map(s=>s.split(';')[0]).join('; ')},end(d){this.data=d}}
 await handler({url,method:body?'POST':'GET',headers:{cookie,origin:'https://prepora-pyq.vercel.app'},body},res)
 console.log(url.split("?")[0],res.statusCode)
 assert.equal(res.statusCode,status)
 return res.data
}
const pdf='/api/pyq-download/'+[...papers][0]
await run(pdf,401)
await run('/login',200)
const login=()=>run('/auth/login',303,{email:user.email,password:'testfixture'})
await login()
await run('/api/student-identity',200)
await run('/admin/login-stats',403)
await run(pdf,200)
user={...user,id:'456',email:process.env.PREPORA_OWNER_EMAIL}
await login()
await run('/api/student-identity',200)
await login()
const html=await run('/admin/login-stats',200)
assert(html.includes('Unique logins · 2')&&!html.includes('<img>'))
cookie=''
const email='reset@example.org'
const password='new-test-password'
assert.match(await run('/auth/forgot?return_to=%2Fhome',200,{email}),/Check your email/)
assert.equal(redirect.pathname,'/auth/callback')
assert.ok(cookie.includes('code-verifier'))
redirect.searchParams.set('code','test-code')
await run(redirect.pathname+redirect.search,303)
assert.equal(location,'/auth/update?return_to=%2Fhome')
assert.match(await run(location,200),/Confirm new password/)
assert.match(await run(location,200,{password,confirm:'wrong'}),/do not match/)
assert.equal(updates,0)
await run(location,303,{password,confirm:password})
assert.equal(location,'/home')
assert.equal(updates,1)
limited=true
assert.match(await run('/auth/forgot',200,{email}),/Too many requests/)
reporting=false
await login()
assert.ok(JSON.parse(await run('/api/student-identity',200)).name)
assert.match(await run('/auth/callback?reset=1',200),/expired/)
