// PULSART | Briefing — Cloudflare Worker + R2
// Bindings: R2 bucket = BUCKET ; Secret = ADMIN_KEY (senha do painel e chave de assinatura)
const LIM={foto:{n:10,b:15e6},video:{n:5,b:300e6},audio:{n:5,b:25e6},logo:{n:1,b:8e6}};
const TOTAL=1e9,SIMPLE=95e6;
const OK={foto:/^image\//,logo:/^image\//,video:/^video\//,audio:/^audio\//};
const CORS={'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'content-type,x-admin','access-control-max-age':'86400'};
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{...CORS,'content-type':'application/json'}});
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
async function sign(env,id){const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(env.ADMIN_KEY),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(id))).slice(0,32)}
async function okTok(env,id,t){return /^[a-z0-9]{12}$/.test(id||'')&&t&&t===await sign(env,id)}
const isAdm=(r,env)=>env.ADMIN_KEY&&r.headers.get('x-admin')===env.ADMIN_KEY;
const safe=n=>String(n||'arquivo').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-zA-Z0-9._-]+/g,'_').slice(-60)||'arquivo';
const S=(v,n)=>String(v==null?'':v).trim().slice(0,n);
async function listAll(env,prefix){let out=[],cursor;do{const r=await env.BUCKET.list({prefix,cursor,limit:1000});out=out.concat(r.objects);cursor=r.truncated?r.cursor:null}while(cursor);return out}

// ---------- Web Push (avisos no celular) ----------
const b64u=b=>{let s='';for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const ub64=s=>{s=String(s).replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};
const enc=new TextEncoder();
const cat=(...a)=>{const n=a.reduce((x,y)=>x+y.length,0),o=new Uint8Array(n);let i=0;for(const y of a){o.set(y,i);i+=y.length}return o};
async function vapid(env){
 const o=await env.BUCKET.get('push/vapid.json');if(o){try{return await o.json()}catch(e){}}
 const kp=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign']);
 const v={priv:await crypto.subtle.exportKey('jwk',kp.privateKey),pub:b64u(await crypto.subtle.exportKey('raw',kp.publicKey))};
 await env.BUCKET.put('push/vapid.json',JSON.stringify(v),{httpMetadata:{contentType:'application/json'}});return v}
async function sha(s){return hex(await crypto.subtle.digest('SHA-256',enc.encode(s))).slice(0,24)}
async function hk(salt,ikm,info,len){const k=await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);return new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt,info},k,len*8))}
async function encryptPush(sub,text){
 const ua=ub64(sub.keys.p256dh),auth=ub64(sub.keys.auth);
 const eph=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);
 const asPub=new Uint8Array(await crypto.subtle.exportKey('raw',eph.publicKey));
 const uaKey=await crypto.subtle.importKey('raw',ua,{name:'ECDH',namedCurve:'P-256'},false,[]);
 const secret=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:uaKey},eph.privateKey,256));
 const ikm=await hk(auth,secret,cat(enc.encode('WebPush: info\0'),ua,asPub),32);
 const salt=crypto.getRandomValues(new Uint8Array(16));
 const cek=await hk(salt,ikm,enc.encode('Content-Encoding: aes128gcm\0'),16);
 const nonce=await hk(salt,ikm,enc.encode('Content-Encoding: nonce\0'),12);
 const ak=await crypto.subtle.importKey('raw',cek,'AES-GCM',false,['encrypt']);
 const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},ak,cat(enc.encode(text),new Uint8Array([2]))));
 return cat(salt,new Uint8Array([0,0,16,0]),new Uint8Array([65]),asPub,ct)}
async function vapidAuth(env,endpoint){
 const v=await vapid(env),pk=await crypto.subtle.importKey('jwk',v.priv,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const head=b64u(enc.encode(JSON.stringify({typ:'JWT',alg:'ES256'}))),pay=b64u(enc.encode(JSON.stringify({aud:new URL(endpoint).origin,exp:Math.floor(Date.now()/1000)+43200,sub:'mailto:contato@pulsart.com.br'})));
 const sig=b64u(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pk,enc.encode(head+'.'+pay)));
 return `vapid t=${head}.${pay}.${sig}, k=${v.pub}`}
async function pushOne(env,sub,msg){
 const headers={TTL:'86400',Urgency:'high',Authorization:await vapidAuth(env,sub.endpoint)};let body;
 try{body=await encryptPush(sub,JSON.stringify(msg));headers['Content-Encoding']='aes128gcm';headers['Content-Type']='application/octet-stream'}catch(e){body=undefined}
 const r=await fetch(sub.endpoint,{method:'POST',headers,body});
 if(r.status===404||r.status===410)await env.BUCKET.delete('push/s-'+await sha(sub.endpoint)+'.json');
 return r.status}
async function notifyAll(env,msg){
 let n=0,ok=0;try{const all=await listAll(env,'push/s-');
 for(const o of all){const s=await env.BUCKET.get(o.key);if(!s)continue;let sub;try{sub=await s.json()}catch(e){continue}n++;try{const st=await pushOne(env,sub,msg);if(st>=200&&st<300)ok++}catch(e){}}}catch(e){}
 return {n,ok}}

export default{async fetch(req,env,ctx){
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:CORS});
 const u=new URL(req.url),p=u.pathname,q=u.searchParams;
 try{
 if(!env.ADMIN_KEY||!env.BUCKET)return J({erro:'config'},500);
 if(p==='/api/push/key'&&req.method==='GET')return J({key:(await vapid(env)).pub});
 if(p==='/api/pk/aviso'&&req.method==='POST'){
  /* aviso de pocket (vem do Worker de pagamento da K.Edu): confere no Firestore antes de avisar, e só avisa 1 vez */
  let b;try{b=await req.json()}catch(e){return J({erro:'json'},400)}
  const slug=S(b.slug,24),ev=b.ev==='pagou'?'pagou':b.ev==='cobranca'?'cobranca':'';
  if(!/^[a-z0-9]{3,24}$/.test(slug)||!ev)return J({erro:'dados'},400);
  const fr=await fetch('https://firestore.googleapis.com/v1/projects/kedu-ff626/databases/(default)/documents/pockets/'+slug+'?key=AIzaSyCY-kjvz0zSg6sEwFI_6CqIxft3q0bsn4g');
  if(!fr.ok)return J({ok:0,erro:'doc',st:fr.status});
  const f=((await fr.json().catch(()=>({}))).fields)||{},nome=(f.nome&&f.nome.stringValue)||slug,ativo=!!(f.ativo&&f.ativo.booleanValue);
  if(ev==='pagou'&&!ativo)return J({ok:0,erro:'naopago'});
  if(ev==='cobranca'&&ativo)return J({ok:0,erro:'japago'});
  const key='push/ev-'+ev+'-'+slug+'-'+(ev==='cobranca'?new Date().toISOString().slice(0,10):'1');
  if(await env.BUCKET.head(key))return J({ok:1,repetido:1});
  await env.BUCKET.put(key,'1');
  const msg=ev==='pagou'?{t:'Pocket pago e no ar',b:'#'+slug+' · '+nome,u:'https://pulsart.com.br/MANAGER/'}:{t:'Novo pocket: quer pagar',b:'#'+slug+' · '+nome+' · aguardando pagamento',u:'https://pulsart.com.br/MANAGER/'};
  {const r=await notifyAll(env,msg);return J({ok:1,enviados:r.ok,inscritos:r.n})}}
 if(p==='/api/new'&&req.method==='POST'){const a=crypto.getRandomValues(new Uint8Array(9));let id='';for(const x of a)id+='abcdefghijklmnopqrstuvwxyz0123456789'[x%36];id=(id+'abcdefghijkl').slice(0,12);return J({id,token:await sign(env,id)})}
 if(p==='/api/up'&&req.method==='PUT'){
  const id=q.get('id'),kind=q.get('kind');if(!await okTok(env,id,q.get('t')))return J({erro:'token'},403);
  const L=LIM[kind];if(!L)return J({erro:'tipo'},400);
  const ct=(req.headers.get('content-type')||'').split(';')[0];if(!OK[kind].test(ct))return J({erro:'formato'},415);
  const len=+req.headers.get('content-length')||0;if(!len)return J({erro:'tamanho'},411);if(len>L.b||len>SIMPLE)return J({erro:'grande',max:Math.min(L.b,SIMPLE)},413);
  const mine=await listAll(env,`b/${id}/`);if(mine.filter(o=>o.key.startsWith(`b/${id}/${kind}-`)).length>=L.n)return J({erro:'limite'},409);if(mine.reduce((a,o)=>a+o.size,0)+len>TOTAL)return J({erro:'total'},413);
  const idx=String(Date.now()%1e7).padStart(7,'0');const key=`b/${id}/${kind}-${idx}-${safe(q.get('name'))}`;
  await env.BUCKET.put(key,req.body,{httpMetadata:{contentType:ct}});
  const h=await env.BUCKET.head(key);if(!h||h.size>L.b){await env.BUCKET.delete(key);return J({erro:'grande'},413)}
  return J({key,size:h.size})}

 if(p==='/api/mp/start'&&req.method==='POST'){
  const id=q.get('id');if(!await okTok(env,id,q.get('t')))return J({erro:'token'},403);
  const kind=q.get('kind'),L=LIM[kind],size=+q.get('size')||0,ct=(q.get('type')||'').split(';')[0];
  if(kind!=='video'||!L||!OK[kind].test(ct))return J({erro:'formato'},415);
  if(size<1||size>L.b)return J({erro:'grande',max:L.b},413);
  const mine=await listAll(env,`b/${id}/`);if(mine.filter(o=>o.key.startsWith(`b/${id}/${kind}-`)).length>=L.n)return J({erro:'limite'},409);
  if(mine.reduce((a,o)=>a+o.size,0)+size>TOTAL)return J({erro:'total'},413);
  const key=`b/${id}/${kind}-${String(Date.now()%1e7).padStart(7,'0')}-${safe(q.get('name'))}`;
  const m=await env.BUCKET.createMultipartUpload(key,{httpMetadata:{contentType:ct}});return J({key,uploadId:m.uploadId})}
 if(p==='/api/mp/part'&&req.method==='PUT'){
  const id=q.get('id'),key=q.get('key')||'';if(!await okTok(env,id,q.get('t'))||!key.startsWith(`b/${id}/video-`))return J({erro:'token'},403);
  const len=+req.headers.get('content-length')||0,n=+q.get('n');if(!len||len>SIMPLE||!(n>=1&&n<=10000))return J({erro:'tamanho'},413);
  const part=await env.BUCKET.resumeMultipartUpload(key,q.get('uploadId')).uploadPart(n,req.body);return J({partNumber:part.partNumber,etag:part.etag})}
 if(p==='/api/mp/done'&&req.method==='POST'){
  const id=q.get('id'),key=q.get('key')||'';if(!await okTok(env,id,q.get('t'))||!key.startsWith(`b/${id}/video-`))return J({erro:'token'},403);
  let b;try{b=await req.json()}catch(e){return J({erro:'json'},400)}
  const parts=(b.parts||[]).map(x=>({partNumber:+x.partNumber,etag:String(x.etag)}));if(!parts.length)return J({erro:'partes'},400);
  await env.BUCKET.resumeMultipartUpload(key,q.get('uploadId')).complete(parts);
  const h=await env.BUCKET.head(key);if(!h||h.size>LIM.video.b){await env.BUCKET.delete(key);return J({erro:'grande'},413)}
  return J({key,size:h.size})}
 if(p==='/api/mp/abort'&&req.method==='POST'){
  const id=q.get('id'),key=q.get('key')||'';if(!await okTok(env,id,q.get('t'))||!key.startsWith(`b/${id}/video-`))return J({erro:'token'},403);
  try{await env.BUCKET.resumeMultipartUpload(key,q.get('uploadId')).abort()}catch(e){}return J({ok:1})}
 if(p==='/api/rm'&&req.method==='DELETE'){const id=q.get('id'),k=q.get('key')||'';if(!await okTok(env,id,q.get('t'))||!k.startsWith(`b/${id}/`)||k.endsWith('/data.json'))return J({erro:'token'},403);await env.BUCKET.delete(k);return J({ok:1})}
 if(p==='/api/submit'&&req.method==='POST'){
  const id=q.get('id');if(!await okTok(env,id,q.get('t')))return J({erro:'token'},403);
  let b;try{b=await req.json()}catch(e){return J({erro:'json'},400)}
  const d={nome:S(b.nome,80),insta:S(b.insta,80),zap:S(b.zap,30),desc:S(b.desc,4000),tema:S(b.tema,60),formatos:S(b.formatos,1500),spotify:(Array.isArray(b.spotify)?b.spotify:[b.spotify]).slice(0,5).map(x=>S(x,300)).filter(Boolean),redes:S(b.redes,600),yt:(Array.isArray(b.yt)?b.yt:[]).slice(0,5).map(x=>S(x,300)).filter(Boolean),email:S(b.email,120),criado:new Date().toISOString()};
  if(!d.nome||d.zap.replace(/\D/g,'').length<10||!d.desc)return J({erro:'campos'},400);
  await env.BUCKET.put(`b/${id}/data.json`,JSON.stringify(d),{httpMetadata:{contentType:'application/json'}});
  if(ctx&&ctx.waitUntil)ctx.waitUntil(notifyAll(env,{t:'Novo briefing PULSART',b:`${d.nome} · ${d.zap}${d.tema?' · '+d.tema:''}`,u:'https://pulsart.com.br/MANAGER/'}));
  if(env.NTFY_TOPIC){const msg=`${d.nome} | WhatsApp ${d.zap}${d.insta?' | '+d.insta:''} | Estilo: ${d.tema||'nao sabe'} | Codigo ${id}`;
   const job=fetch('https://ntfy.sh/'+encodeURIComponent(env.NTFY_TOPIC),{method:'POST',headers:{Title:'Novo briefing PULSART',Priority:'high',Tags:'bell,tada'},body:msg}).catch(()=>{});
   if(ctx&&ctx.waitUntil)ctx.waitUntil(job)}
  const em=S(b.email,120);if(em&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)&&env.MAIL&&ctx&&ctx.waitUntil)ctx.waitUntil(env.MAIL.fetch('https://mail/',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({tipo:'briefing-recebido',para:em,nome:d.nome})}).catch(()=>{}));
  return J({ok:1,id})}
 if(p.startsWith('/api/admin/')){
  if(!isAdm(req,env))return J({erro:'senha'},401);
  if(p==='/api/admin/push/sub'&&req.method==='POST'){let b;try{b=await req.json()}catch(e){return J({erro:'json'},400)}const s=b&&b.sub;if(!s||!s.endpoint||!s.keys||!s.keys.p256dh||!s.keys.auth||!/^https:\/\//.test(s.endpoint))return J({erro:'sub'},400);await env.BUCKET.put('push/s-'+await sha(s.endpoint)+'.json',JSON.stringify({endpoint:s.endpoint,keys:{p256dh:s.keys.p256dh,auth:s.keys.auth}}),{httpMetadata:{contentType:'application/json'}});return J({ok:1})}
  if(p==='/api/admin/push/unsub'&&req.method==='POST'){let b;try{b=await req.json()}catch(e){return J({erro:'json'},400)}if(!b||!b.endpoint)return J({erro:'sub'},400);await env.BUCKET.delete('push/s-'+await sha(b.endpoint)+'.json');return J({ok:1})}
  if(p==='/api/admin/push/test'&&req.method==='POST'){const r=await notifyAll(env,{t:'PULSART Manager',b:'Aviso de teste: está funcionando.',u:'https://pulsart.com.br/MANAGER/'});return J({ok:1,...r})}
  if(p==='/api/admin/list'){const all=await listAll(env,'b/');const g={};for(const o of all){const m=o.key.split('/');const id=m[1];(g[id]=g[id]||{id,arqs:[],bytes:0,data:null}).arqs.push({key:o.key,nome:m.slice(2).join('/'),size:o.size});g[id].bytes+=o.size}
   const ids=Object.keys(g);for(const id of ids){const o=await env.BUCKET.get(`b/${id}/data.json`);if(o)try{g[id].data=await o.json()}catch(e){}g[id].arqs=g[id].arqs.filter(a=>!a.nome.endsWith('data.json'))}
   const arr=ids.map(i=>g[i]).sort((a,b)=>String((b.data||{}).criado||'').localeCompare(String((a.data||{}).criado||'')));return J({itens:arr})}
  if(p==='/api/admin/file'){const k=q.get('key')||'';if(!k.startsWith('b/'))return J({erro:'key'},400);const o=await env.BUCKET.get(k);if(!o)return J({erro:'nao'},404);return new Response(o.body,{headers:{...CORS,'content-type':o.httpMetadata&&o.httpMetadata.contentType||'application/octet-stream'}})}
  if(p==='/api/admin/del'&&req.method==='DELETE'){const id=q.get('id');if(!/^[a-z0-9]{12}$/.test(id||''))return J({erro:'id'},400);const all=await listAll(env,`b/${id}/`);const ks=all.map(o=>o.key);for(let i=0;i<ks.length;i+=1000)await env.BUCKET.delete(ks.slice(i,i+1000));return J({ok:1,apagados:ks.length})}
 }
 return J({erro:'rota'},404);
 }catch(e){return J({erro:'interno'},500)}
}}