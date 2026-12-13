require("dotenv").config();
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const isProd = process.env.NODE_ENV === "production";
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("Set SESSION_SECRET to a random value at least 32 characters long.");
}
if (!process.env.OWNER_SETUP_KEY || process.env.OWNER_SETUP_KEY.length < 24) {
  throw new Error("Set OWNER_SETUP_KEY to a separate random value at least 24 characters long.");
}
const db = new Database(path.join(dataDir, "chatblox.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE COLLATE NOCASE,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 avatar_url TEXT,
 is_owner INTEGER NOT NULL DEFAULT 0,
 premium_until TEXT,
 dm_privacy TEXT NOT NULL DEFAULT 'nobody',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS servers (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 description TEXT NOT NULL DEFAULT '',
 owner_id INTEGER NOT NULL REFERENCES users(id),
 is_main INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS memberships (
 server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 role TEXT NOT NULL DEFAULT 'member',
 joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(server_id,user_id)
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 body TEXT NOT NULL CHECK(length(body)<=1500),
 bot_label TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor_id INTEGER NOT NULL REFERENCES users(id),
 action TEXT NOT NULL,
 target TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const Store = SQLiteStoreFactory(session);
app.disable("x-powered-by");
app.set("trust proxy", isProd ? 1 : 0);
app.use(helmet({
 contentSecurityPolicy: {
  directives: {
   defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'","'unsafe-inline'"],
   imgSrc: ["'self'","https:","data:"], connectSrc: ["'self'"],
   objectSrc: ["'none'"], frameAncestors: ["'none'"]
  }
 },
 crossOriginEmbedderPolicy: false
}));
app.use(express.json({limit:"12kb"}));
app.use(session({
 name: isProd ? "__Host-chatblox.sid" : "chatblox.sid",
 store: new Store({db:"sessions.sqlite",dir:dataDir,concurrentDB:true}),
 secret:process.env.SESSION_SECRET,resave:false,saveUninitialized:false,rolling:true,
 cookie:{httpOnly:true,secure:isProd,sameSite:"lax",maxAge:7*24*60*60*1000,path:"/"}
}));
const authLimit = rateLimit({windowMs:15*60*1000,limit:12,standardHeaders:"draft-7",legacyHeaders:false});
const writeLimit = rateLimit({windowMs:60*1000,limit:15,standardHeaders:"draft-7",legacyHeaders:false});
const rand = () => crypto.randomBytes(32).toString("base64url");
const ownerEmail = (process.env.OWNER_EMAIL || "").trim().toLowerCase();

function csrf(req,res,next) {
 if (["GET","HEAD","OPTIONS"].includes(req.method)) return next();
 const origin=req.get("origin");
 if (origin && origin !== BASE_URL) return res.status(403).json({error:"Invalid origin."});
 if (!req.session.csrf || req.get("x-csrf-token") !== req.session.csrf) return res.status(403).json({error:"Session expired. Refresh and try again."});
 next();
}
function signedIn(req,res,next) {
 if (!req.session.userId) return res.status(401).json({error:"Sign in first."});
 next();
}
function ownerOnly(req,res,next) {
 const user=db.prepare("SELECT is_owner FROM users WHERE id=?").get(req.session.userId);
 if (!user || !user.is_owner) return res.status(404).json({error:"Not found."});
 next();
}
function logAction(actor,action,target="") {
 db.prepare("INSERT INTO audit_log(actor_id,action,target) VALUES(?,?,?)").run(actor,action,String(target).slice(0,200));
}
function safeUser(id) {
 return db.prepare("SELECT id,username,avatar_url,is_owner,premium_until,created_at FROM users WHERE id=?").get(id);
}
function canManage(serverId,userId) {
 const m=db.prepare("SELECT role FROM memberships WHERE server_id=? AND user_id=?").get(serverId,userId);
 const u=db.prepare("SELECT is_owner FROM users WHERE id=?").get(userId);
 return !!(m && ["owner","admin","moderator"].includes(m.role)) || !!(u && u.is_owner);
}
function seedMainServer() {
 let main=db.prepare("SELECT id FROM servers WHERE is_main=1").get();
 if (!main) {
  const owner=db.prepare("SELECT id FROM users WHERE is_owner=1 ORDER BY id LIMIT 1").get();
  // Server is created when the owner completes first-time setup; otherwise a clearly labelled setup placeholder is shown.
  if (owner) {
   const result=db.prepare("INSERT INTO servers(name,description,owner_id,is_main) VALUES(?,?,?,1)")
    .run("Chatblox","The official Chatblox community. Meet players, share games, and be respectful.",owner.id);
   main={id:result.lastInsertRowid};
   db.prepare("INSERT OR IGNORE INTO memberships(server_id,user_id,role) VALUES(?,?,'owner')").run(main.id,owner.id);
  }
 }
 return main;
}
seedMainServer();

app.get("/api/csrf",(req,res)=>{if(!req.session.csrf)req.session.csrf=rand();res.json({token:req.session.csrf});});
app.post("/api/register",authLimit,csrf,async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase();
 const username=String(req.body.username||"").trim();
 const password=String(req.body.password||"");
 const setupKey=String(req.body.ownerSetupKey||"");
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:"Enter a valid email."});
 if(!/^[A-Za-z0-9_]{3,20}$/.test(username))return res.status(400).json({error:"Username must be 3–20 letters, numbers, or underscores."});
 if(password.length<12||password.length>72)return res.status(400).json({error:"Password must be 12–72 characters."});
 const providedKey=Buffer.from(setupKey), expectedKey=Buffer.from(process.env.OWNER_SETUP_KEY);
 const claimOwner=!!ownerEmail && email===ownerEmail && providedKey.length===expectedKey.length && providedKey.length>0 && crypto.timingSafeEqual(providedKey,expectedKey);
 if(email===ownerEmail && !claimOwner)return res.status(403).json({error:"Owner setup key is required for the configured owner email."});
 if(claimOwner && username.toLowerCase()!=="chatblox")return res.status(400).json({error:"The configured owner account must use the Chatblox username."});
 try{
  const hash=await bcrypt.hash(password,12);
  const result=db.prepare("INSERT INTO users(email,username,password_hash,is_owner,premium_until) VALUES(?,?,?,?,?)")
   .run(email,username,hash,claimOwner?1:0,claimOwner?new Date(Date.now()+72*30.4375*86400000).toISOString():null);
  if(claimOwner){
   const server=db.prepare("INSERT INTO servers(name,description,owner_id,is_main) VALUES(?,?,?,1)")
    .run("Chatblox","The official Chatblox community. Meet players, share games, and be respectful.",result.lastInsertRowid);
   db.prepare("INSERT INTO memberships(server_id,user_id,role) VALUES(?,?,'owner')").run(server.lastInsertRowid,result.lastInsertRowid);
   logAction(result.lastInsertRowid,"owner_account_created","Chatblox");
  }
  req.session.regenerate(err=>{
   if(err)return res.status(500).json({error:"Could not create secure session."});
   req.session.userId=result.lastInsertRowid;req.session.csrf=rand();
   req.session.save(()=>res.status(201).json({user:safeUser(result.lastInsertRowid),csrf:req.session.csrf}));
  });
 }catch(e){if(String(e.message).includes("UNIQUE"))return res.status(409).json({error:"Email or username is already registered."});res.status(500).json({error:"Could not create account."});}
});
app.post("/api/login",authLimit,csrf,async(req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase(),password=String(req.body.password||"");
 const user=db.prepare("SELECT id,password_hash FROM users WHERE email=?").get(email);
 if(!user||!(await bcrypt.compare(password,user.password_hash)))return res.status(401).json({error:"Email or password is incorrect."});
 req.session.regenerate(err=>{
  if(err)return res.status(500).json({error:"Could not create secure session."});
  req.session.userId=user.id;req.session.csrf=rand();req.session.save(()=>res.json({user:safeUser(user.id),csrf:req.session.csrf}));
 });
});
app.get("/api/me",(req,res)=>res.json({user:req.session.userId?safeUser(req.session.userId):null}));
app.post("/api/logout",signedIn,csrf,(req,res)=>req.session.destroy(()=>res.clearCookie(isProd?"__Host-chatblox.sid":"chatblox.sid",{path:"/"}).json({ok:true})));

app.get("/api/servers",(req,res)=>{
 const userId=req.session.userId||0;
 const rows=db.prepare(`
 SELECT s.id,s.name,s.description,s.is_main,
 (SELECT COUNT(*) FROM memberships m2 WHERE m2.server_id=s.id) AS member_count,
 EXISTS(SELECT 1 FROM memberships m WHERE m.server_id=s.id AND m.user_id=?) AS joined
 FROM servers s ORDER BY s.is_main DESC,s.id DESC LIMIT 100
 `).all(userId);
 res.json({servers:rows});
});
app.post("/api/servers",signedIn,csrf,writeLimit,(req,res)=>{
 const name=String(req.body.name||"").trim(),description=String(req.body.description||"").trim().slice(0,240);
 if(name.length<3||name.length>40)return res.status(400).json({error:"Server name must be 3–40 characters."});
 const result=db.prepare("INSERT INTO servers(name,description,owner_id) VALUES(?,?,?)").run(name,description,req.session.userId);
 db.prepare("INSERT INTO memberships(server_id,user_id,role) VALUES(?,?,'owner')").run(result.lastInsertRowid,req.session.userId);
 res.status(201).json({id:result.lastInsertRowid});
});
app.post("/api/servers/:id/join",signedIn,csrf,writeLimit,(req,res)=>{
 const id=Number(req.params.id),server=db.prepare("SELECT id FROM servers WHERE id=?").get(id);
 if(!server)return res.status(404).json({error:"Server not found."});
 db.prepare("INSERT OR IGNORE INTO memberships(server_id,user_id,role) VALUES(?,?,'member')").run(id,req.session.userId);
 res.json({ok:true});
});
app.get("/api/servers/:id/messages",signedIn,(req,res)=>{
 const id=Number(req.params.id);
 const member=db.prepare("SELECT 1 FROM memberships WHERE server_id=? AND user_id=?").get(id,req.session.userId);
 if(!member)return res.status(403).json({error:"Join this server to view its chat."});
 const messages=db.prepare(`
 SELECT x.id,x.body,x.created_at,x.bot_label,u.id user_id,u.username,u.avatar_url,u.is_owner
 FROM messages x LEFT JOIN users u ON u.id=x.user_id
 WHERE x.server_id=? ORDER BY x.id DESC LIMIT 80
 `).all(id).reverse();
 res.json({messages});
});
app.post("/api/servers/:id/messages",signedIn,csrf,writeLimit,(req,res)=>{
 const id=Number(req.params.id),body=String(req.body.body||"").trim();
 if(body.length<1||body.length>1500)return res.status(400).json({error:"Message must be 1–1500 characters."});
 if(!db.prepare("SELECT 1 FROM memberships WHERE server_id=? AND user_id=?").get(id,req.session.userId))return res.status(403).json({error:"Join this server first."});
 const result=db.prepare("INSERT INTO messages(server_id,user_id,body) VALUES(?,?,?)").run(id,req.session.userId,body);
 res.status(201).json({id:result.lastInsertRowid});
});
app.get("/api/servers/:id/members",signedIn,(req,res)=>{
 const id=Number(req.params.id);
 if(!db.prepare("SELECT 1 FROM memberships WHERE server_id=? AND user_id=?").get(id,req.session.userId))return res.status(403).json({error:"Join this server first."});
 const members=db.prepare(`SELECT u.id,u.username,u.avatar_url,u.is_owner,m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.server_id=? ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 ELSE 3 END,u.username`).all(id);
 res.json({members});
});
app.post("/api/servers/:id/roles",signedIn,csrf,writeLimit,(req,res)=>{
 const id=Number(req.params.id),target=Number(req.body.userId),role=String(req.body.role||"");
 if(!canManage(id,req.session.userId))return res.status(403).json({error:"You do not have permission to manage roles."});
 if(!["member","moderator","admin"].includes(role))return res.status(400).json({error:"Role must be member, moderator, or admin."});
 const targetMembership=db.prepare("SELECT role FROM memberships WHERE server_id=? AND user_id=?").get(id,target);
 if(!targetMembership)return res.status(404).json({error:"Member not found."});
 if(targetMembership.role==="owner")return res.status(403).json({error:"Server ownership cannot be changed here."});
 db.prepare("UPDATE memberships SET role=? WHERE server_id=? AND user_id=?").run(role,id,target);
 logAction(req.session.userId,"role_changed",`${id}:${target}:${role}`);
 res.json({ok:true});
});
app.get("/api/settings",(req,res)=>{
 if(!req.session.userId)return res.status(401).json({error:"Sign in first."});
 const u=db.prepare("SELECT dm_privacy,avatar_url FROM users WHERE id=?").get(req.session.userId);res.json(u);
});
app.post("/api/settings",signedIn,csrf,(req,res)=>{
 const privacy=String(req.body.dmPrivacy||"nobody");
 const avatar=String(req.body.avatarUrl||"").trim();
 if(!["nobody","friends"].includes(privacy))return res.status(400).json({error:"Invalid message privacy setting."});
 if(avatar && (!/^https:\/\/[^\s]{1,400}$/.test(avatar)))return res.status(400).json({error:"Avatar must be an HTTPS image URL."});
 db.prepare("UPDATE users SET dm_privacy=?,avatar_url=? WHERE id=?").run(privacy,avatar||null,req.session.userId);
 res.json({ok:true});
});

// Owner-only admin API. Admin routes are authorized server-side; hiding the panel is not the security control.
app.get("/api/admin/overview",signedIn,ownerOnly,(req,res)=>{
 const counts={
  users:db.prepare("SELECT COUNT(*) n FROM users").get().n,
  servers:db.prepare("SELECT COUNT(*) n FROM servers").get().n,
  messages:db.prepare("SELECT COUNT(*) n FROM messages").get().n
 };
 const users=db.prepare("SELECT id,username,email,is_owner,premium_until,created_at FROM users ORDER BY id DESC LIMIT 100").all();
 const logs=db.prepare("SELECT a.action,a.target,a.created_at,u.username actor FROM audit_log a JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 30").all();
 res.json({counts,users,logs});
});
app.post("/api/admin/premium",signedIn,ownerOnly,csrf,(req,res)=>{
 const id=Number(req.body.userId),months=Number(req.body.months);
 if(!Number.isSafeInteger(id)||!Number.isInteger(months)||months<1||months>72)return res.status(400).json({error:"Choose a valid member and 1–72 months."});
 const user=db.prepare("SELECT id,premium_until FROM users WHERE id=?").get(id);
 if(!user)return res.status(404).json({error:"Member not found."});
 const base=user.premium_until&&new Date(user.premium_until)>new Date()?new Date(user.premium_until):new Date();
 base.setDate(base.getDate()+Math.round(months*30.4375));
 db.prepare("UPDATE users SET premium_until=? WHERE id=?").run(base.toISOString(),id);
 logAction(req.session.userId,"chatblox_plus_granted",`${id}:${months} months`);
 res.json({ok:true,premium_until:base.toISOString()});
});
app.post("/api/admin/owner-badge",signedIn,ownerOnly,csrf,(req,res)=>{
 const id=Number(req.body.userId);
 if(!Number.isSafeInteger(id))return res.status(400).json({error:"Invalid member."});
 const target=db.prepare("SELECT id FROM users WHERE id=?").get(id);
 if(!target)return res.status(404).json({error:"Member not found."});
 db.prepare("UPDATE users SET is_owner=1 WHERE id=?").run(id);
 logAction(req.session.userId,"owner_badge_granted",String(id));
 res.json({ok:true});
});
app.get("/api/admin/audit",signedIn,ownerOnly,(req,res)=>res.json({logs:db.prepare("SELECT a.*,u.username actor FROM audit_log a JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 100").all()}));

app.use(express.static(path.join(__dirname,"public"),{extensions:["html"]}));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Unexpected server error."});});
app.listen(PORT,()=>console.log(`Chatblox running at ${BASE_URL}`));
