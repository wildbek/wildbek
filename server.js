const express=require('express'),multer=require('multer'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const DATA=process.env.DATA_DIR||path.join(__dirname,'data'),UP=path.join(DATA,'uploads'),DBF=path.join(DATA,'db.json');
fs.mkdirSync(UP,{recursive:true});
let db=fs.existsSync(DBF)?JSON.parse(fs.readFileSync(DBF,'utf8')):[];
const save=()=>fs.writeFileSync(DBF,JSON.stringify(db));
const up=multer({
  storage:multer.diskStorage({destination:UP,filename:(r,f,cb)=>cb(null,Date.now()+'-'+Math.random().toString(36).slice(2,8)+({'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp','image/gif':'.gif'})[f.mimetype])}),
  fileFilter:(r,f,cb)=>cb(null,/^image\/(jpeg|png|webp|gif)$/.test(f.mimetype)),
  limits:{fileSize:10*1024*1024}
});
const UF=path.join(DATA,'users.json'),users=fs.existsSync(UF)?JSON.parse(fs.readFileSync(UF,'utf8')):[],sessions=new Map();
const hash=(p,salt)=>crypto.scryptSync(p,salt,32).toString('hex');
const isAdmin=r=>!!process.env.ADMIN_PASSWORD&&r.get('x-admin')===encodeURIComponent(process.env.ADMIN_PASSWORD);
const who=r=>sessions.get(r.get('x-token'));
const auth=(req,res,next)=>isAdmin(req)||who(req)?next():res.status(401).json({error:"Avval tizimga kiring"});
// Bob qo'shish faqat egasi yoki admin uchun (fayl yozilishidan oldin tekshiriladi)
const owner=(req,res,next)=>{const m=db.find(x=>x.id==req.params.id);if(!m)return res.status(404).json({error:'Topilmadi'});
  if(!isAdmin(req)&&!(m.u&&m.u===who(req)))return res.status(403).json({error:"Ruxsat yo'q"});next();};
const app=express();
app.use('/uploads',express.static(UP,{maxAge:'7d'}));
app.use(express.static(path.join(__dirname,'public')));
app.use(express.json({limit:'10kb'}));
const login=(res,name)=>{const t=crypto.randomBytes(24).toString('hex');sessions.set(t,name);res.json({token:t,name});};
app.post('/api/register',(q,s)=>{
  const name=String(q.body.name||'').trim(),p=String(q.body.password||'');
  if(name.length<3||name.length>20||p.length<6)return s.status(400).json({error:"Nom 3-20 belgi, parol kamida 6 belgi bo'lsin"});
  if(users.some(u=>u.name.toLowerCase()===name.toLowerCase()))return s.status(400).json({error:'Bu nom band'});
  const salt=crypto.randomBytes(16).toString('hex');users.push({name,salt,hash:hash(p,salt)});fs.writeFileSync(UF,JSON.stringify(users));login(s,name);
});
app.post('/api/login',(q,s)=>{
  const u=users.find(x=>x.name===String(q.body.name||'').trim());
  if(!u||hash(String(q.body.password||''),u.salt)!==u.hash)return s.status(401).json({error:"Nom yoki parol noto'g'ri"});login(s,u.name);
});
app.get('/api/me',(q,s)=>s.json({name:who(q)||null}));
app.post('/api/admin',(q,s)=>isAdmin(q)?s.json({ok:true}):s.status(401).json({error:"Parol noto'g'ri"}));
app.get('/api/manga',(q,s)=>s.json(db));
app.post('/api/manga',auth,up.single('cover'),(q,s)=>{
  const t=(q.body.title||'').trim();if(!t)return s.status(400).json({error:'Nomi kerak'});
  const m={id:Date.now(),title:t,genre:(q.body.genre||'Boshqa').trim(),desc:q.body.desc||'',cover:q.file?'/uploads/'+q.file.filename:'/cover.svg',chapters:[]};
  if(!(isAdmin(q)&&q.body.kind==='lib')){if(!who(q))return s.status(401).json({error:'Avval tizimga kiring'});m.u=who(q);}
  db.push(m);save();s.json(m);
});
app.post('/api/manga/:id/chapters',owner,up.array('pages',300),(q,s)=>{
  const m=db.find(x=>x.id==q.params.id);if(!m)return s.status(404).json({error:'Topilmadi'});
  const fs_=(q.files||[]).sort((a,b)=>a.originalname.localeCompare(b.originalname,undefined,{numeric:true}));
  if(!fs_.length)return s.status(400).json({error:'Rasm kerak'});
  const n=m.chapters.length?m.chapters[m.chapters.length-1].id+1:1;
  m.chapters.push({id:n,title:(q.body.title||'').trim()||n+'-bob',pages:fs_.map(f=>'/uploads/'+f.filename)});
  save();s.json(m);
});
app.listen(process.env.PORT||3000,()=>console.log('Manga World ishga tushdi'));
