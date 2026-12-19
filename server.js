'use strict';
const http=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const PORT=Number(process.env.PORT||3000);
const ADMIN_KEY=process.env.ADMIN_KEY||'';
if(ADMIN_KEY.length<20){console.error('ADMIN_KEY must be at least 20 characters');process.exit(1);}
const DATA=path.join(__dirname,'game-grants.json');
const HTML=path.join(__dirname,'index.html');
let state={players:{},grants:[],seq:0};
if(fs.existsSync(DATA))state=JSON.parse(fs.readFileSync(DATA,'utf8'));
function save(){const tmp=DATA+'.tmp';fs.writeFileSync(tmp,JSON.stringify(state,null,2),{mode:0o600});fs.renameSync(tmp,DATA);}
function json(res,code,obj){res.writeHead(code,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(JSON.stringify(obj));}
function hash(s){return crypto.createHash('sha256').update(s).digest('hex');}
function eq(a,b){const x=Buffer.from(a||''),y=Buffer.from(b||'');return x.length===y.length&&crypto.timingSafeEqual(x,y);}
function playerAuth(b){const p=state.players[b.playerId];return p&&typeof b.secret==='string'&&eq(p.hash,hash(b.secret));}
async function read(req){let s='';for await(const part of req){s+=part;if(s.length>10000)throw Error('too large');}return JSON.parse(s||'{}');}
const idPattern=/^HW-[A-F0-9]{8}-[A-F0-9]{8}$/;
http.createServer(async(req,res)=>{
 try{
  const url=new URL(req.url,'http://localhost');
  if(req.method==='GET'&&(url.pathname==='/'||url.pathname==='/index.html')){
   res.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-cache'});res.end(fs.readFileSync(HTML));return;
  }
  if(req.method!=='POST'||!url.pathname.startsWith('/api/'))return json(res,404,{error:'not found'});
  const b=await read(req);
  if(url.pathname==='/api/register'){
   if(!idPattern.test(b.playerId)||typeof b.secret!=='string'||!/^[a-f0-9]{64}$/.test(b.secret))return json(res,400,{error:'invalid ID or secret'});
   const old=state.players[b.playerId];
   if(old&&!playerAuth(b))return json(res,409,{error:'ID already registered with another browser. Restore the original browser data.'});
   if(!old){state.players[b.playerId]={hash:hash(b.secret),createdAt:new Date().toISOString()};save();}
   return json(res,200,{ok:true});
  }
  if(url.pathname==='/api/grant'){
   if(!eq(ADMIN_KEY,req.headers['x-admin-key']||''))return json(res,403,{error:'administrator key invalid'});
   if(!idPattern.test(b.playerId)||!state.players[b.playerId])return json(res,404,{error:'player not registered online'});
   if(!['coins','cash'].includes(b.currency)||!Number.isSafeInteger(b.amount)||b.amount<1||b.amount>100000000)return json(res,400,{error:'invalid currency or amount (1..100000000)'});
   const grant={id:crypto.randomUUID(),playerId:b.playerId,currency:b.currency,amount:b.amount,at:new Date().toISOString(),ack:false};
   state.grants.push(grant);save();return json(res,200,{ok:true,grantId:grant.id});
  }
  if(url.pathname==='/api/pending'){
   if(!playerAuth(b))return json(res,403,{error:'player verification failed'});
   return json(res,200,{grants:state.grants.filter(g=>g.playerId===b.playerId&&!g.ack).map(({id,currency,amount})=>({id,currency,amount}))});
  }
  if(url.pathname==='/api/ack'){
   if(!playerAuth(b))return json(res,403,{error:'player verification failed'});
   const g=state.grants.find(x=>x.id===b.grantId&&x.playerId===b.playerId);
   if(!g)return json(res,404,{error:'grant not found'});
   if(!g.ack){g.ack=true;g.ackAt=new Date().toISOString();save();}
   return json(res,200,{ok:true});
  }
  return json(res,404,{error:'not found'});
 }catch(e){console.error(e);json(res,400,{error:'request failed'});}
}).listen(PORT,()=>console.log(`Game grant server started on port ${PORT}`));
