import {createServerClient} from '@supabase/ssr'
import {parse,serialize} from 'cookie'
import papers from '../papers.mjs'
import {form,dashboard} from '../pages.mjs'

const origin='https://prepora-pyq.vercel.app'
const fallback='/pyq-library/first-year'
export default async function handle(req,res){
 const url=new URL(req.url,origin)
 const path=url.pathname
 const dest=url.searchParams.get('return_to')
 const next=['/home',fallback,'/pyq-library','/profile'].includes(dest)||papers.has(dest?.replace(/^\/pyq-library\//,''))&&dest.startsWith('/pyq-library/')?dest:fallback
 const send=(status,data,type='text/plain')=>{
  res.statusCode=status
  res.setHeader('Content-Type',type+'; charset=utf-8')
  res.end(data)
 }
 const html=body=>send(200,body,'text/html')
 const go=to=>{res.setHeader('Location',to);send(303,'')}
 res.setHeader('Cache-Control','private, no-store')
 // no-referrer makes browsers send Origin: null on form POSTs. Keep same-site forms verifiable.
 res.setHeader('Referrer-Policy','same-origin')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
 const post=req.method==='POST'
 if(post && req.headers.origin!==origin)return send(403,'Invalid origin')
 if(!post&&req.method!=='GET')return send(405,'Unsupported method')
 const {SUPABASE_URL,SUPABASE_PUBLISHABLE_KEY}=process.env
 if(!SUPABASE_URL||!SUPABASE_PUBLISHABLE_KEY)return send(503,'Authentication unavailable')
 try{
 const jar=parse(req.headers.cookie||'')
 const pending=new Map()
 const db=createServerClient(SUPABASE_URL,SUPABASE_PUBLISHABLE_KEY,{cookies:{
  getAll:()=>Object.entries(jar).map(([name,value])=>({name,value})),
  setAll:list=>{
   for(const {name,value,options} of list){
    jar[name]=value
    pending.set(name,serialize(name,value,{...options,secure:true,httpOnly:true,sameSite:'lax',path:'/'}))
   }
   res.setHeader('Set-Cookie',[...pending.values()])
  }
 }})
 const auth=db.auth
 const callback=origin+'/auth/callback?return_to='+encodeURIComponent(next)
 if(!post){
  if(path==='/login')return html(form(['signup','forgot'].includes(url.searchParams.get('mode'))?url.searchParams.get('mode'):'login',next))
  if(path==='/logout')return html(form('logout',next))
  if(path==="/auth/google")return go("/login")
  if(path==='/auth/callback'){
    const code=url.searchParams.get('code')
    if(!code||(await auth.exchangeCodeForSession(code)).error)return html(form('login',next,'Link expired or invalid. Open the link in the browser you started with.'))
    return go(url.searchParams.get('reset')==='1'?'/auth/update':next)
  }
 }
 if(post){
  const mode=path.slice(6)
  if(!path.startsWith('/auth/')||!['login','signup','forgot','update','logout'].includes(mode))return send(404,'Not found')
  if(mode==='logout'){
    const {error}=await auth.signOut({scope:'local'})
    return error?send(503,'Sign out failed. Try again.'):go('/')
  }
  const body=new URLSearchParams(typeof req.body==='string'?req.body:req.body||{})
  const email=body.get('email')?.trim(),password=body.get('password'),name=body.get('name')?.trim()
  if(mode==='forgot'){
    const {error}=await auth.resetPasswordForEmail(email,{redirectTo:callback+'&reset=1'})
    return html(form('login',next,error?'Unable to send a link. Try again later.':'If registered, check your email. Open the reset link in this browser.'))
  }
  if(!password||password.length<8||password.length>128)return html(form(mode,next,'Use 8–128 characters.'))
  if(mode==='update'){
    const {error}=await auth.updateUser({password})
    return error?html(form(mode,next,'Request a new link or choose a different password.')):go(next)
  }
  if(mode==='signup'&&!name)return html(form(mode,next,'Enter your name.'))
  const {data,error}=mode==='signup'?await auth.signUp({email,password,options:{data:{full_name:name.slice(0,80)},emailRedirectTo:callback}}):await auth.signInWithPassword({email,password})
  if(error)return html(form(mode,next,mode==='signup'?'Could not create account. Check your details or try signing in.':'Check your email and password and confirm your email first.'))
  return data.session?go(next):html(form('login',next,'Check your email to confirm your account in this browser.'))
 }
 const {data:{user}}=await auth.getUser()
 if(!user?.email_confirmed_at){
  if(path==='/api/student-identity')return send(200,'null','application/json')
  return path==='/admin/login-stats'?go('/login'):send(401,'Sign in required')
 }
 if(path==='/auth/update')return html(form('update',next))
 if(path==='/api/student-identity'||path==='/admin/login-stats'){
  const record=await db.rpc('prepora_record_login')
  if(record.error)return send(503,'Login database unavailable')
  const owner=user.email?.toLowerCase()===process.env.PREPORA_OWNER_EMAIL
  if(path==='/admin/login-stats'){
    if(!owner)return send(403,'Owner access required')
    const rows=[]
    for(;;){
     const {data,error}=await db.rpc('prepora_owner_list').range(rows.length,rows.length+499)
     if(error)return send(503,'Dashboard unavailable')
     rows.push(...data)
     if(data.length<500)break
    }
    return html(dashboard(rows))
  }
  const name=String(user.user_metadata?.full_name||user.user_metadata?.name||user.email.split('@')[0])
  return send(200,JSON.stringify({name,owner}),'application/json')
 }
 const id=path.split('/').pop()
 if(path==='/api/pyq-download/'+id&&papers.has(id)){
  const pdf=await fetch('https://drive.google.com/uc?export=download&id='+id,{signal:AbortSignal.timeout(20000)})
  if(!pdf.ok)return send(502,'Paper unavailable')
  const bytes=Buffer.from(await pdf.arrayBuffer())
  if(bytes.subarray(0,5).toString()!=='%PDF-')return send(502,'Paper unavailable')
  res.setHeader('Content-Type','application/pdf')
  res.setHeader('Content-Disposition','inline; filename="Prepora-'+id+'.pdf"')
  return res.end(bytes)
 }
 return send(404,'Not found')
 }catch{return send(503,'Service unavailable. Try again shortly.')}
}
