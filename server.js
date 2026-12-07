const express=require('express'),helmet=require('helmet'),cookie=require('cookie-parser'),rl=require('express-rate-limit'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),{MongoClient,ObjectId}=require('mongodb');
const S=process.env.JWT_SECRET;if(!S||S.length<32){console.error('Set JWT_SECRET (32+ chars) in .env');process.exit(1)}
const app=express();let db;const C=n=>db.collection(n);
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],imgSrc:["'self'","data:"],styleSrc:["'self'","'unsafe-inline'"],scriptSrc:["'self'"]}}}));
app.use(express.json({limit:'20kb'}),cookie());
// CSRF defence: SameSite=Strict cookie + require JSON content type on writes
app.use('/api',(q,r,n)=>q.method!=='GET'&&!q.is('json')&&q.method!=='DELETE'?r.status(415).json({error:'JSON required.'}):n());
const BG=['A+','A-','B+','B-','AB+','AB-','O+','O-'];
const CAN={'O-':['O-'],'O+':['O+','O-'],'A-':['A-','O-'],'A+':['A+','A-','O+','O-'],'B-':['B-','O-'],'B+':['B+','B-','O+','O-'],'AB-':['AB-','A-','B-','O-'],'AB+':BG};
const MSG='As you have a blood-borne disease, you cannot donate blood through HemoDrop. Please consult a qualified healthcare professional about your eligibility.';
const A=f=>(q,r)=>f(q,r).catch(e=>{console.error(e);r.status(500).json({error:'Something went wrong. Please try again.'})});
const s=(x,m=200)=>typeof x==='string'?x.trim().slice(0,m):'';
const mask=t=>t.replace(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g,'[hidden]').replace(/\+?\d[\d\s().-]{5,}\d/g,m=>m.replace(/\D/g,'').length>=7?'[hidden]':m); // contact details go through admins only
const oid=x=>{try{return new ObjectId(String(x))}catch{return null}};
const km=(a,b,c,d)=>{const t=x=>x*Math.PI/180,q=Math.sin(t(c-a)/2)**2+Math.cos(t(a))*Math.cos(t(c))*Math.sin(t(d-b)/2)**2;return 12742*Math.asin(Math.sqrt(q))};
const geo=b=>{const a=Number(b.lat),o=Number(b.lng);return b.lat===''||b.lat==null||!(Math.abs(a)<=90&&Math.abs(o)<=180)?null:{lat:a,lng:o}};
const bad=(r,m)=>r.status(400).json({error:m});
const audit=(u,action,target,note)=>C('audit').insertOne({adminId:u._id,adminName:u.name,action,target:String(target),note:s(note,500),at:new Date()});
const notify=(userId,text,link)=>C('notifications').insertOne({userId,text,link:link||'',read:false,at:new Date()});
const val=(b,req)=>{const e=s(b.email,120).toLowerCase();
 if(!s(b.name,80))return'Enter your name.';if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e))return'Enter a valid email address.';
 if(typeof b.password!=='string'||b.password.length<10||b.password.length>100)return'Use a password of 10 to 100 characters.';
 if(!/^[+\d][\d\s-]{6,17}$/.test(s(b.phone,20)))return'Enter a valid phone number.';return null};
const auth=(roles,needApproved=true)=>async(q,r,n)=>{try{
 const t=jwt.verify(q.cookies.t,S),u=await C('users').findOne({_id:new ObjectId(t.id)});
 if(!u||['suspended','blocked'].includes(u.status))return r.status(403).json({error:'This account is unavailable. Contact HemoDrop support.'});
 if(roles&&!roles.includes(u.role))return r.status(403).json({error:'You do not have access to this.'});
 if(needApproved&&u.status!=='approved')return r.status(403).json({error:u.status==='rejected'?'Your registration was not approved.':'Your registration is pending admin review.'});
 q.u=u;n()}catch{r.status(401).json({error:'Please sign in.'})}};
const login=rl({windowMs:15*60e3,limit:20}),reg=rl({windowMs:60*60e3,limit:20});
async function mk(b,role,extra){const e=s(b.email,120).toLowerCase();
 if(await C('users').findOne({email:e}))return null;
 return (await C('users').insertOne({email:e,name:s(b.name,80),phone:s(b.phone,20),passHash:await bcrypt.hash(b.password,12),role,status:'pending',warnings:0,createdAt:new Date(),...extra})).insertedId}
// ---- registration
app.post('/api/register/donor',reg,A(async(q,r)=>{const b=q.body;
 if(b.bloodBorne===true)return r.json({ineligible:true,message:MSG}); // nothing stored, no account created
 if(b.bloodBorne!==false)return bad(r,'Answer the health screening question.');
 const err=val(b),g=geo(b);if(err)return bad(r,err);
 if(!BG.includes(b.bloodGroup))return bad(r,'Choose your blood group.');if(!g)return bad(r,'Choose a location or share your location.');
 if(!s(b.city,80))return bad(r,'Enter your city or area.');if(!(Number(b.age)>=18&&Number(b.age)<=65))return bad(r,'Donors must be 18 to 65. Final eligibility is decided by blood-bank staff.');
 if(b.consent!==true)return bad(r,'Please accept the privacy and consent notice.');
 const id=await mk(b,'donor');if(!id)return bad(r,'That email cannot be used. Try signing in.');
 await C('donors').insertOne({userId:id,bloodGroup:b.bloodGroup,age:Number(b.age),city:s(b.city,80),loc:g,available:true,lastDonation:b.lastDonation?new Date(b.lastDonation):null,screenedNoBloodBorne:true,createdAt:new Date()});
 for(const a of await C('users').find({role:'admin'}).toArray())await notify(a._id,'New donor registration awaiting review','#/admin');
 r.json({ok:true,message:'Thanks! Your registration is pending admin review. You can sign in to check its status.'})}));
app.post('/api/register/requester',reg,A(async(q,r)=>{const err=val(q.body);if(err)return bad(r,err);
 if(q.body.consent!==true)return bad(r,'Please accept the privacy and consent notice.');
 const id=await mk(q.body,'requester');if(!id)return bad(r,'That email cannot be used. Try signing in.');
 for(const a of await C('users').find({role:'admin'}).toArray())await notify(a._id,'New requester awaiting authorization','#/admin');
 r.json({ok:true,message:'Thanks! An admin must authorize your account before you can request blood or use matching and chat.'})}));
app.post('/api/login',login,A(async(q,r)=>{const u=await C('users').findOne({email:s(q.body.email,120).toLowerCase()});
 if(!u||!(await bcrypt.compare(String(q.body.password||''),u.passHash)))return r.status(401).json({error:'Email or password is incorrect.'});
 r.cookie('t',jwt.sign({id:u._id},S,{expiresIn:'8h'}),{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*3600e3});r.json({ok:true})}));
app.post('/api/logout',(q,r)=>{r.clearCookie('t');r.json({ok:true})});
app.get('/api/me',auth(null,false),(q,r)=>r.json({id:q.u._id,name:q.u.name,role:q.u.role,status:q.u.status}));
app.delete('/api/me',auth(['donor','requester'],false),A(async(q,r)=>{const id=q.u._id; // right to erasure
 const ms=await C('matches').find({$or:[{donorId:id},{requesterId:id}]}).project({_id:1}).toArray();
 await C('messages').deleteMany({matchId:{$in:ms.map(m=>m._id)}});await C('matches').deleteMany({_id:{$in:ms.map(m=>m._id)}});
 await C('requests').deleteMany({requesterId:id});await C('donors').deleteMany({userId:id});await C('supportMsgs').deleteMany({userId:id});await C('contacts').deleteMany({userId:id});await C('notifications').deleteMany({userId:id});
 await C('users').deleteOne({_id:id});r.clearCookie('t');r.json({ok:true})}));
app.get('/api/notifications',auth(null,false),A(async(q,r)=>r.json(await C('notifications').find({userId:q.u._id}).sort({at:-1}).limit(30).toArray())));
// ---- donor
app.get('/api/donor/profile',auth(['donor']),A(async(q,r)=>{const d=await C('donors').findOne({userId:q.u._id},{projection:{loc:0}});r.json(d)}));
app.post('/api/donor/availability',auth(['donor']),A(async(q,r)=>{await C('donors').updateOne({userId:q.u._id},{$set:{available:q.body.available===true}});r.json({ok:true})}));
// ---- requests & matching
app.post('/api/requests',auth(['requester']),A(async(q,r)=>{const b=q.body,g=geo(b),u=Number(b.units);
 if(!BG.includes(b.bloodGroup))return bad(r,'Choose the blood group needed.');if(!(u>=1&&u<=10))return bad(r,'Units must be between 1 and 10.');
 if(!['routine','urgent','critical'].includes(b.urgency))return bad(r,'Choose urgency.');if(!s(b.hospital,120))return bad(r,'Enter the hospital or care location.');
 if(!g)return bad(r,'Choose a location or share your location.');if(!/^[+\d][\d\s-]{6,17}$/.test(s(b.contact,20)))return bad(r,'Enter a valid contact number.');
 await C('requests').insertOne({requesterId:q.u._id,bloodGroup:b.bloodGroup,units:u,urgency:b.urgency,hospital:s(b.hospital,120),contact:s(b.contact,20),loc:g,status:'open',createdAt:new Date()});
 r.json({ok:true,message:'Request saved. Find potential matches from your dashboard.'})}));
app.get('/api/requests',auth(['requester']),A(async(q,r)=>r.json(await C('requests').find({requesterId:q.u._id},{projection:{loc:0}}).sort({createdAt:-1}).toArray())));
app.get('/api/requests/:id/matches',auth(['requester']),A(async(q,r)=>{const rq=await C('requests').findOne({_id:oid(q.params.id),requesterId:q.u._id});if(!rq)return r.status(404).json({error:'Request not found.'});
 const cutoff=new Date(Date.now()-90*864e5),ds=await C('donors').find({bloodGroup:{$in:CAN[rq.bloodGroup]},available:true,$or:[{lastDonation:null},{lastDonation:{$lt:cutoff}}]}).toArray();
 const us=await C('users').find({_id:{$in:ds.map(d=>d.userId)},status:'approved'}).project({_id:1}).toArray(),ok=new Set(us.map(u=>String(u._id)));
 const out=ds.filter(d=>ok.has(String(d.userId))).map(d=>({donorId:d.userId,bloodGroup:d.bloodGroup,area:d.city,approxKm:Math.max(5,Math.round(km(rq.loc.lat,rq.loc.lng,d.loc.lat,d.loc.lng)/5)*5)}))
 .sort((a,b)=>a.approxKm-b.approxKm).slice(0,20);
 r.json({label:'Potential matches only. Confirm compatibility and availability with qualified medical staff.',matches:out})}));
app.post('/api/requests/:id/connect',auth(['requester']),A(async(q,r)=>{const rq=await C('requests').findOne({_id:oid(q.params.id),requesterId:q.u._id,status:'open'}),did=oid(q.body.donorId);
 if(!rq||!did)return r.status(404).json({error:'Request or donor not found.'});
 const d=await C('donors').findOne({userId:did,available:true,bloodGroup:{$in:CAN[rq.bloodGroup]}}),du=await C('users').findOne({_id:did,status:'approved'});
 if(!d||!du)return r.status(404).json({error:'That donor is no longer available.'});
 if(await C('matches').findOne({requestId:rq._id,donorId:did}))return bad(r,'You already sent this donor a request.');
 await C('matches').insertOne({requestId:rq._id,requesterId:q.u._id,donorId:did,status:'pending',createdAt:new Date()});
 await notify(did,`A ${rq.urgency} request for ${rq.bloodGroup} needs you`,'#/home');r.json({ok:true,message:'Connection request sent. The donor decides whether to accept.'})}));
const mview=async(m,u)=>{const rq=await C('requests').findOne({_id:m.requestId}),o=await C('users').findOne({_id:String(u._id)===String(m.donorId)?m.requesterId:m.donorId});
 return{id:m._id,status:m.status,createdAt:m.createdAt,other:(o?.name||'User').split(' ')[0],request:rq&&{bloodGroup:rq.bloodGroup,units:rq.units,urgency:rq.urgency,hospital:rq.hospital}}};
app.get('/api/matches',auth(['donor','requester']),A(async(q,r)=>{const f=q.u.role==='donor'?{donorId:q.u._id}:{requesterId:q.u._id};
 r.json(await Promise.all((await C('matches').find(f).sort({createdAt:-1}).toArray()).map(m=>mview(m,q.u))))}));
app.post('/api/matches/:id/respond',auth(['donor']),A(async(q,r)=>{const m=await C('matches').findOne({_id:oid(q.params.id),donorId:q.u._id,status:'pending'});if(!m)return r.status(404).json({error:'Request not found.'});
 const st=q.body.accept===true?'accepted':'declined';await C('matches').updateOne({_id:m._id},{$set:{status:st}});
 await notify(m.requesterId,st==='accepted'?'A donor accepted. You can now chat.':'A donor declined your request.','#/home');r.json({ok:true})}));
const part=async(q,r,n)=>{const m=await C('matches').findOne({_id:oid(q.params.id)});
 if(!m||![m.donorId,m.requesterId].some(i=>String(i)===String(q.u._id)))return r.status(404).json({error:'Conversation not found.'});q.m=m;n()};
app.get('/api/matches/:id/messages',auth(['donor','requester']),part,A(async(q,r)=>{if(q.m.status!=='accepted'&&q.m.status!=='blocked')return r.json({status:q.m.status,messages:[]});
 r.json({status:q.m.status,messages:(await C('messages').find({matchId:q.m._id}).sort({at:1}).limit(500).toArray()).map(x=>({mine:String(x.from)===String(q.u._id),text:x.text,at:x.at}))})}));
app.post('/api/matches/:id/messages',auth(['donor','requester']),part,A(async(q,r)=>{if(q.m.status!=='accepted')return bad(r,'Chat is not open for this match.');
 const t0=s(q.body.text,1000);if(!t0)return bad(r,'Type a message first.');const t=mask(t0);await C('messages').insertOne({matchId:q.m._id,from:q.u._id,text:t,at:new Date()});r.json({ok:true,masked:t!==t0})}));
app.post('/api/matches/:id/block',auth(['donor','requester']),part,A(async(q,r)=>{await C('matches').updateOne({_id:q.m._id},{$set:{status:'blocked',blockedBy:q.u._id}});r.json({ok:true,message:'User blocked. This chat is closed.'})}));
app.post('/api/matches/:id/report',auth(['donor','requester']),part,A(async(q,r)=>{const reason=s(q.body.reason,1000);if(reason.length<10)return bad(r,'Describe what happened (at least 10 characters).');
 const other=String(q.m.donorId)===String(q.u._id)?q.m.requesterId:q.m.donorId,ev=await C('messages').find({matchId:q.m._id}).sort({at:-1}).limit(50).toArray(); // snapshot survives retention purge
 const id=(await C('reports').insertOne({matchId:q.m._id,reporterId:q.u._id,reportedId:other,reason,evidence:ev.reverse(),status:'open',createdAt:new Date()})).insertedId;
 for(const a of await C('users').find({role:'admin'}).toArray())await notify(a._id,'New misconduct report to review','#/admin');r.json({ok:true,message:'Report sent to admins. Thank you.',id})}));
// ---- support chat: donors/requesters <-> admins. Address and phone are collected here and are readable by admins only.
const supRl=rl({windowMs:60e3,limit:30}),usr=auth(['donor','requester'],false),PHONE=/^[+\d][\d\s-]{6,17}$/;
const smsgs=async(uid,who)=>(await C('supportMsgs').find({userId:uid}).sort({at:1}).limit(500).toArray()).map(x=>({mine:x.from===who,kind:x.kind,text:x.text,at:x.at}));
const asked=async uid=>(await C('supportMsgs').findOne({userId:uid,kind:{$in:['details_request','details']}},{sort:{at:-1}}))?.kind==='details_request';
const tellAdmins=async text=>{for(const a of await C('users').find({role:'admin'}).toArray())await notify(a._id,text,'#/dash')};
app.get('/api/support',usr,A(async(q,r)=>r.json({messages:await smsgs(q.u._id,'user'),needDetails:await asked(q.u._id)})));
app.post('/api/support',usr,supRl,A(async(q,r)=>{const t=s(q.body.text,1000);if(!t)return bad(r,'Type a message first.');
 await C('supportMsgs').insertOne({userId:q.u._id,from:'user',kind:'text',text:t,at:new Date(),seenByAdmin:false});await tellAdmins(`New message from ${q.u.name}`);r.json({ok:true})}));
app.post('/api/support/details',usr,supRl,A(async(q,r)=>{if(!(await asked(q.u._id)))return bad(r,'No admin has asked for your details.');
 const address=s(q.body.address,300),phone=s(q.body.phone,20);
 if(address.length<10)return bad(r,'Enter your full address (at least 10 characters).');if(!PHONE.test(phone))return bad(r,'Enter a valid phone number.');
 await C('contacts').updateOne({userId:q.u._id},{$set:{address,phone,updatedAt:new Date()}},{upsert:true}); // never returned by any user-facing API
 await C('supportMsgs').insertOne({userId:q.u._id,from:'user',kind:'details',text:'Address and phone number sent privately to admins.',at:new Date(),seenByAdmin:false});
 await tellAdmins(`${q.u.name} sent their address and phone number`);r.json({ok:true,message:'Sent. Only admins can see your address and phone number.'})}));
// ---- admin
const adm=auth(['admin']);
app.get('/api/admin/overview',adm,A(async(q,r)=>{const[users,reports,matches,requests]=await Promise.all([
 C('users').find({role:{$ne:'admin'}},{projection:{passHash:0}}).sort({createdAt:-1}).limit(200).toArray(),C('reports').find({},{projection:{evidence:0}}).sort({createdAt:-1}).limit(100).toArray(),
 C('matches').find().sort({createdAt:-1}).limit(100).toArray(),C('requests').find({},{projection:{loc:0}}).sort({createdAt:-1}).limit(100).toArray()]);
 const d=await C('donors').find({userId:{$in:users.map(u=>u._id)}}).project({userId:1,bloodGroup:1,city:1}).toArray(),dm=Object.fromEntries(d.map(x=>[x.userId,x]));
 r.json({users:users.map(u=>({...u,donor:dm[u._id]})),reports,matches,requests,audit:await C('audit').find().sort({at:-1}).limit(100).toArray()})}));
app.post('/api/admin/users/:id/status',adm,A(async(q,r)=>{const st=q.body.status,id=oid(q.params.id);if(!['approved','rejected','suspended','blocked'].includes(st)||!id)return bad(r,'Invalid action.');
 const u=await C('users').findOne({_id:id,role:{$ne:'admin'}});if(!u)return r.status(404).json({error:'User not found.'});
 await C('users').updateOne({_id:id},{$set:{status:st,statusNote:s(q.body.note,300)}});await audit(q.u,'user.'+st,id,q.body.note);
 await notify(id,st==='approved'?'Your registration was approved.':`Your account status is now ${st}.`,'#/home');r.json({ok:true})}));
app.get('/api/admin/reports/:id',adm,A(async(q,r)=>{const x=await C('reports').findOne({_id:oid(q.params.id)});if(!x)return r.status(404).json({error:'Report not found.'});
 await audit(q.u,'report.view',x._id,'Viewed evidence');r.json({...x,evidence:x.evidence.map(e=>({from:String(e.from)===String(x.reporterId)?'reporter':'reported',text:e.text,at:e.at}))})}));
app.post('/api/admin/reports/:id',adm,A(async(q,r)=>{const x=await C('reports').findOne({_id:oid(q.params.id)}),a=q.body.action;if(!x||!['warn','suspend','block','dismiss'].includes(a))return bad(r,'Invalid action.');
 const note=s(q.body.note,500);if(a==='warn'){await C('users').updateOne({_id:x.reportedId},{$inc:{warnings:1}});await notify(x.reportedId,'Admins issued a warning about your conduct: '+note)}
 if(a==='suspend'||a==='block')await C('users').updateOne({_id:x.reportedId},{$set:{status:a==='block'?'blocked':'suspended'}});
 await C('reports').updateOne({_id:x._id},{$set:{status:'resolved',resolution:a,note,resolvedAt:new Date(),resolvedBy:q.u._id}});
 await notify(x.reporterId,'Your report was reviewed. Thank you for helping keep HemoDrop safe.');await audit(q.u,'report.'+a,x._id,note);r.json({ok:true})}));
// ---- admin side of the support chat
app.get('/api/admin/support',adm,A(async(q,r)=>{const g=await C('supportMsgs').aggregate([{$sort:{at:1}},{$group:{_id:'$userId',last:{$last:'$$ROOT'},unread:{$sum:{$cond:[{$and:[{$eq:['$from','user']},{$eq:['$seenByAdmin',false]}]},1,0]}}}},{$sort:{'last.at':-1}},{$limit:100}]).toArray();
 const us=await C('users').find({_id:{$in:g.map(x=>x._id)}}).project({name:1,role:1}).toArray(),m=Object.fromEntries(us.map(u=>[u._id,u]));
 r.json(g.filter(x=>m[x._id]).map(x=>({userId:x._id,name:m[x._id].name,role:m[x._id].role,last:x.last.text.slice(0,80),at:x.last.at,unread:x.unread})))}));
const sUser=async(q,r)=>{const id=oid(q.params.id),u=id&&await C('users').findOne({_id:id,role:{$ne:'admin'}});if(!u)r.status(404).json({error:'User not found.'});return u||null};
app.get('/api/admin/support/:id',adm,A(async(q,r)=>{const u=await sUser(q,r);if(!u)return;
 await C('supportMsgs').updateMany({userId:u._id,from:'user',seenByAdmin:false},{$set:{seenByAdmin:true}});
 r.json({user:{name:u.name,role:u.role,status:u.status},messages:await smsgs(u._id,'admin'),needDetails:await asked(u._id),hasDetails:!!(await C('contacts').findOne({userId:u._id},{projection:{_id:1}}))})}));
app.post('/api/admin/support/:id',adm,supRl,A(async(q,r)=>{const u=await sUser(q,r);if(!u)return;
 const rd=q.body.requestDetails===true,text=rd?'Please send your address and phone number using the private form on this page. Only HemoDrop admins can see them.':s(q.body.text,1000);
 if(rd&&await asked(u._id))return bad(r,'Already requested. Waiting for the user to reply.');if(!text)return bad(r,'Type a message first.');
 await C('supportMsgs').insertOne({userId:u._id,from:'admin',fromId:q.u._id,kind:rd?'details_request':'text',text,at:new Date()});
 await notify(u._id,rd?'An admin asked for your address and phone number.':'You have a new message from an admin.','#/support');
 if(rd)await audit(q.u,'support.request_details',u._id,'Asked for address and phone');r.json({ok:true})}));
app.get('/api/admin/contacts/:id',adm,A(async(q,r)=>{const u=await sUser(q,r);if(!u)return;const c=await C('contacts').findOne({userId:u._id});
 if(!c)return r.status(404).json({error:'This user has not sent contact details yet.'});
 await audit(q.u,'contact.view',u._id,'Viewed address and phone');r.json({address:c.address,phone:c.phone,at:c.updatedAt})}));
app.use(express.static('public'));
async function purge(){const d=n=>new Date(Date.now()-n*864e5); // retention: chats 90d, rejected accounts 30d, notifications 60d
 await C('messages').deleteMany({at:{$lt:d(90)}});await C('supportMsgs').deleteMany({at:{$lt:d(90)}});
 const rej=(await C('users').find({status:'rejected',createdAt:{$lt:d(30)}}).project({_id:1}).toArray()).map(u=>u._id);await C('contacts').deleteMany({userId:{$in:rej}});await C('supportMsgs').deleteMany({userId:{$in:rej}});await C('users').deleteMany({_id:{$in:rej}});await C('notifications').deleteMany({at:{$lt:d(60)}})}
MongoClient.connect(process.env.MONGODB_URI||'mongodb://127.0.0.1:27017').then(async c=>{db=c.db(process.env.DB_NAME||'hemodrop');
 await C('users').createIndex({email:1},{unique:true});await C('donors').createIndex({bloodGroup:1,available:1});await C('messages').createIndex({matchId:1,at:1});await C('supportMsgs').createIndex({userId:1,at:1});await C('contacts').createIndex({userId:1},{unique:true});
 purge();setInterval(()=>purge().catch(console.error),864e5);app.listen(process.env.PORT||3000,()=>console.log('HemoDrop on http://localhost:'+(process.env.PORT||3000)))});
