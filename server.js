const http=require('http'),tls=require('tls'),fs=require('fs'),crypto=require('crypto'),path=require('path');
const DIR=__dirname,DBF=path.join(process.env.DATA_DIR||DIR,'data.json');
const cfg=fs.existsSync(DIR+'/config.json')?JSON.parse(fs.readFileSync(DIR+'/config.json')):{};
const env={gmail:process.env.GMAIL||cfg.gmail,appPassword:process.env.APP_PASSWORD||cfg.appPassword,port:process.env.PORT||cfg.port||3000};
let db={users:[],msgs:[],sessions:{}};
if(fs.existsSync(DBF))db=JSON.parse(fs.readFileSync(DBF));
const save=()=>{fs.writeFileSync(DBF+'.tmp',JSON.stringify(db));fs.renameSync(DBF+'.tmp',DBF)};
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex');
const pending=new Map(),hits=new Map(),streams=new Map();
function limit(k,max,ms){const n=Date.now(),a=(hits.get(k)||[]).filter(t=>n-t<ms);if(a.length>=max)return true;a.push(n);hits.set(k,a);return false}
function mail(to,code){
 if(!env.gmail||!env.appPassword){console.log('OTP for '+to+': '+code);return Promise.resolve()}
 return new Promise((ok,no)=>{
  const s=tls.connect(465,'smtp.gmail.com',{servername:'smtp.gmail.com'});
  const b=x=>Buffer.from(x).toString('base64');
  const steps=[['220','EHLO aura'],['250','AUTH LOGIN'],['334',b(env.gmail)],['334',b(env.appPassword.replace(/ /g,''))],['235',`MAIL FROM:<${env.gmail}>`],['250',`RCPT TO:<${to}>`],['250','DATA'],['354',`From: AURA-APPS <${env.gmail}>\r\nTo: <${to}>\r\nSubject: AURA code\r\n\r\nYour AURA code is ${code}. It expires in 5 minutes.\r\n.`],['250','QUIT']];
  let i=0,buf='';
  const fail=e=>{s.destroy();no(e)};
  s.setTimeout(15000,()=>fail(Error('timeout')));s.on('error',fail);
  s.on('data',d=>{buf+=d;if(!/(^|\n)\d{3} [^\n]*\n$/.test(buf))return;
   const st=steps[i++];if(!buf.trim().split('\n').pop().startsWith(st[0]))return fail(Error('SMTP '+buf));
   buf='';s.write(st[1]+'\r\n');if(i===steps.length){s.end();ok()}});
 });
}
const phoneOf=p=>{p=String(p||'').replace(/[\s-]/g,'');if(/^01\d{9}$/.test(p))p='+88'+p;return /^\+\d{8,15}$/.test(p)?p:null};
const pub=u=>({id:u.id,name:u.name,phone:u.phone});
function login(res,u){const t=crypto.randomBytes(32).toString('hex');db.sessions[t]=u.id;save();res.setHeader('Set-Cookie',`s=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000`);return {me:pub(u)}}
class E extends Error{}
const need=(c,m)=>{if(!c)throw new E(m)};
const api={
 async register(b,req,res){
  const name=String(b.name||'').trim().slice(0,40),phone=phoneOf(b.phone),email=String(b.email||'').trim().toLowerCase(),pw=String(b.password||'');
  need(name&&phone,'নাম আর সঠিক ফোন নম্বর দিন');
  const mailOn=!!(env.gmail&&env.appPassword);
  if(mailOn||email)need(/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(email),'সঠিক ইমেইল দিন');
  need(pw.length>=8,'পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে');
  need(!db.users.some(u=>u.phone===phone||(email&&u.email===email)),'এই নম্বর বা ইমেইলে অ্যাকাউন্ট আছে');
  const salt=crypto.randomBytes(16).toString('hex');
  if(!mailOn){need(!limit('r'+req.socket.remoteAddress,10,3600000),'একটু পরে আবার চেষ্টা করুন');
   const u={id:crypto.randomUUID(),name,phone,email,salt,hash:hash(pw,salt)};db.users.push(u);return login(res,u)}
  need(!limit('m'+email,1,60000)&&!limit('mail',100,3600000),'একটু পরে আবার চেষ্টা করুন');
  const code=String(crypto.randomInt(100000,1000000));
  try{await mail(email,code)}catch(e){console.error(e.message);throw new E('ইমেইল পাঠানো যায়নি')}
  pending.set(email,{code,tries:0,exp:Date.now()+300000,user:{name,phone,email,salt,hash:hash(pw,salt)}});
  return {ok:1};
 },
 async verify(b,req,res){
  const k=String(b.email||'').trim().toLowerCase(),p=pending.get(k);
  need(p&&p.exp>Date.now()&&p.tries++<5,'কোডের মেয়াদ শেষ, আবার শুরু করুন');
  need(b.code===p.code,'কোড ভুল');
  pending.delete(k);need(!db.users.some(u=>u.phone===p.user.phone),'এই নম্বরে অ্যাকাউন্ট আছে');
  const u={id:crypto.randomUUID(),...p.user};db.users.push(u);return login(res,u);
 },
 async login(b,req,res){
  const phone=phoneOf(b.phone);need(!limit('l'+phone,6,900000),'অনেকবার চেষ্টা হয়েছে, ১৫ মিনিট পরে আসুন');
  const u=db.users.find(u=>u.phone===phone);
  need(u&&hash(String(b.password||''),u.salt)===u.hash,'নম্বর বা পাসওয়ার্ড ভুল');return login(res,u);
 },
 async state(b,req,res,me){
  need(me,'login');const msgs=db.msgs.filter(m=>m.from===me.id||m.to===me.id);
  const ids=new Set(msgs.map(m=>m.from===me.id?m.to:m.from));
  return {me:pub(me),people:db.users.filter(u=>ids.has(u.id)).map(pub),msgs};
 },
 async find(b,req,res,me){need(me,'login');need(!limit('f'+me.id,20,60000),'একটু পরে চেষ্টা করুন');const u=db.users.find(u=>u.phone===phoneOf(b.phone)&&u!==me);need(u,'এই নম্বরে কেউ নেই');return {user:pub(u)}},
 async send(b,req,res,me){
  need(me,'login');const text=String(b.text||'').trim().slice(0,2000);
  need(text&&db.users.some(u=>u.id===b.to&&u!==me),'মেসেজ পাঠানো যায়নি');
  const m={from:me.id,to:b.to,text,at:Date.now()};db.msgs.push(m);save();
  for(const id of[m.from,m.to])for(const s of streams.get(id)||[])s.write('data: 1\n\n');return {ok:1};
 },
 async logout(b,req,res){delete db.sessions[token(req)];save();return {ok:1}}
};
const token=r=>(/(?:^|; )s=([a-f0-9]{64})/.exec(r.headers.cookie||'')||[])[1];
const files={'/':['index.html','text/html; charset=utf-8'],'/icon.png':['icon.png','image/png']};
http.createServer(async(req,res)=>{
 const me=db.users.find(u=>u.id===db.sessions[token(req)]);
 if(files[req.url]){const[f,t]=files[req.url];res.writeHead(200,{'Content-Type':t});return res.end(fs.readFileSync([path.join(DIR,f),path.join(DIR,'public',f)].find(p=>fs.existsSync(p))))}
 if(req.url==='/events'&&me){res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-cache'});res.write('\n');const set=streams.get(me.id)||new Set();streams.set(me.id,set.add(res));return req.on('close',()=>set.delete(res))}
 const fn=req.method==='POST'&&req.url.startsWith('/api/')&&api[req.url.slice(5)];
 if(!fn||!Object.hasOwn(api,req.url.slice(5))||!/^application\/json/.test(req.headers['content-type']||'')){res.writeHead(404);return res.end()}
 let body='';
 for await(const c of req){body+=c;if(body.length>20000)return req.destroy()}
 try{const out=await fn(JSON.parse(body||'{}')||{},req,res,me);res.writeHead(200,{'Content-Type':'application/json'});res.end(JSON.stringify(out))}
 catch(e){if(!(e instanceof E))console.error(e);res.writeHead(400,{'Content-Type':'application/json'});res.end(JSON.stringify({error:e instanceof E?e.message:'সমস্যা হয়েছে'}))}
}).listen(env.port||3000,()=>console.log('AURA-APPS: http://localhost:'+(env.port||3000)));
