// Fictional demo data only (example.test addresses, invented names, 555 numbers).
const{MongoClient}=require('mongodb'),bcrypt=require('bcryptjs');
(async()=>{const c=await MongoClient.connect(process.env.MONGODB_URI||'mongodb://127.0.0.1:27017'),db=c.db(process.env.DB_NAME||'hemodrop');
 for(const n of['users','donors','requests','matches','messages','reports','notifications','audit','supportMsgs','contacts'])await db.collection(n).deleteMany({});
 await db.collection('users').createIndex({email:1},{unique:true});const h=await bcrypt.hash('Demo#Pass123',12),now=new Date();
 const U=async(name,email,role,status)=>(await db.collection('users').insertOne({name,email,phone:'+91 555 010 0'+Math.floor(Math.random()*90+10),passHash:h,role,status,warnings:0,createdAt:now})).insertedId;
 await U('Demo Admin','admin@example.test','admin','approved');
 const P=[['Asha Demo','O-',12.97,77.59,'Bengaluru'],['Ravi Demo','A+',13.0,77.64,'Bengaluru'],['Meera Demo','O+',12.30,76.64,'Mysuru'],['Kabir Demo','B+',13.08,80.27,'Chennai']];
 for(const[i,p]of P.entries()){const id=await U(p[0],`donor${i+1}@example.test`,'donor','approved');await db.collection('donors').insertOne({userId:id,bloodGroup:p[1],age:30,city:p[4],loc:{lat:p[2],lng:p[3]},available:true,lastDonation:null,screenedNoBloodBorne:true,createdAt:now})}
 const pd=await U('Pending Demo','pending-donor@example.test','donor','pending');await db.collection('donors').insertOne({userId:pd,bloodGroup:'B-',age:28,city:'Bengaluru',loc:{lat:12.95,lng:77.6},available:true,lastDonation:null,screenedNoBloodBorne:true,createdAt:now});
 await U('Priya Requester','requester@example.test','requester','approved');await U('Pending Requester','pending-requester@example.test','requester','pending');
 console.log('Seeded. Admin: admin@example.test / Demo#Pass123 (all demo users share this password)');process.exit(0)})();
