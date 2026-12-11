require("dotenv").config();
const express = require("express");
const http = require("http");
const path = require("path");
const helmet = require("helmet");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const MicrosoftStrategy = require("passport-microsoft").Strategy;
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost")
    ? { rejectUnauthorized: false } : false
});
const PORT = process.env.PORT || 3000;
const OWNER_USERNAME = (process.env.OWNER_USERNAME || "").trim().toLowerCase();

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));
const sessionMiddleware = session({
  store: new PgSession({ pool, createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || "development-only-change-this",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*24*60*60*1000 }
});
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);
app.use(passport.initialize());
app.use(passport.session());

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => cb(null, /^image\/(png|jpeg|webp|gif)$/.test(file.mimetype))
});
const authLimit = rateLimit({ windowMs: 15*60*1000, limit: 30, standardHeaders: true, legacyHeaders: false });

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE,
      password_hash TEXT, display_name TEXT NOT NULL, avatar TEXT, provider TEXT DEFAULT 'email',
      provider_id TEXT, role TEXT DEFAULT 'member', banned BOOLEAN DEFAULT FALSE,
      permanent_ban BOOLEAN DEFAULT FALSE, suspended_until TIMESTAMPTZ, deleted BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW(), last_seen TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS servers (
      id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '',
      owner_id BIGINT REFERENCES users(id), banned BOOLEAN DEFAULT FALSE,
      permanent_ban BOOLEAN DEFAULT FALSE, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS memberships (
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      server_id BIGINT REFERENCES servers(id) ON DELETE CASCADE,
      role TEXT DEFAULT 'member', PRIMARY KEY(user_id, server_id)
    );
    CREATE TABLE IF NOT EXISTS channels (
      id BIGSERIAL PRIMARY KEY, server_id BIGINT REFERENCES servers(id) ON DELETE CASCADE,
      name TEXT NOT NULL, kind TEXT DEFAULT 'text', created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY, channel_id BIGINT REFERENCES channels(id) ON DELETE CASCADE,
      user_id BIGINT REFERENCES users(id), body TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS badges (
      id BIGSERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT DEFAULT '',
      image_data TEXT, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS user_badges (
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      badge_id BIGINT REFERENCES badges(id) ON DELETE CASCADE,
      PRIMARY KEY(user_id, badge_id)
    );
    CREATE TABLE IF NOT EXISTS audit_log (
      id BIGSERIAL PRIMARY KEY, actor_id BIGINT, action TEXT NOT NULL,
      target TEXT, details TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS friendships (
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      friend_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      status TEXT DEFAULT 'pending', PRIMARY KEY(user_id, friend_id)
    );
    CREATE TABLE IF NOT EXISTS direct_messages (
      id BIGSERIAL PRIMARY KEY, sender_id BIGINT REFERENCES users(id),
      recipient_id BIGINT REFERENCES users(id), body TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}
function safeUser(u) {
  return { id:u.id, username:u.username, displayName:u.display_name, avatar:u.avatar,
    role:u.role, badges:u.badges || [], createdAt:u.created_at };
}
async function currentUser(req) {
  if (!req.session.userId) return null;
  const { rows } = await pool.query("SELECT * FROM users WHERE id=$1 AND deleted=FALSE", [req.session.userId]);
  const u=rows[0];
  if (!u || u.banned || (u.suspended_until && new Date(u.suspended_until)>new Date())) return null;
  return u;
}
async function requireAuth(req,res,next) {
  try { const u=await currentUser(req); if(!u) return res.status(401).json({error:"Please sign in."}); req.user=u; next(); }
  catch(e){ next(e); }
}
function requireOwner(req,res,next) {
  if (!req.user || req.user.role !== "owner" || !OWNER_USERNAME || req.user.username.toLowerCase() !== OWNER_USERNAME)
    return res.status(403).json({error:"Owner access only."});
  next();
}
async function logAction(actor, action, target, details="") {
  await pool.query("INSERT INTO audit_log(actor_id,action,target,details) VALUES($1,$2,$3,$4)",[actor.id,action,String(target||""),details]);
}
async function ensureOwner() {
  if (!OWNER_USERNAME) return;
  await pool.query("UPDATE users SET role='owner' WHERE username=$1",[OWNER_USERNAME]);
}
passport.serializeUser((user,done)=>done(null,user.id));
passport.deserializeUser(async(id,done)=>{ try { const r=await pool.query("SELECT * FROM users WHERE id=$1 AND deleted=FALSE",[id]); done(null,r.rows[0]||false); } catch(e){done(e);} });

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  passport.use(new GoogleStrategy({
    clientID:process.env.GOOGLE_CLIENT_ID, clientSecret:process.env.GOOGLE_CLIENT_SECRET,
    callbackURL:process.env.GOOGLE_CALLBACK_URL
  }, async(access,refresh,profile,done)=>{
    try {
      const email=profile.emails?.[0]?.value?.toLowerCase();
      if(!email) return done(null,false);
      let r=await pool.query("SELECT * FROM users WHERE email=$1",[email]);
      let u=r.rows[0];
      if(!u) {
        const base=(profile.displayName||"member").toLowerCase().replace(/[^a-z0-9_]/g,"").slice(0,18)||"member";
        let username=base, n=1;
        while((await pool.query("SELECT id FROM users WHERE username=$1",[username])).rowCount) username=base+(n++);
        r=await pool.query("INSERT INTO users(username,email,display_name,provider,provider_id) VALUES($1,$2,$3,'google',$4) RETURNING *",
          [username,email,profile.displayName||username,profile.id]); u=r.rows[0];
      }
      done(null,u);
    } catch(e){done(e);}
  }));
}
if (process.env.MICROSOFT_CLIENT_ID && process.env.MICROSOFT_CLIENT_SECRET) {
  passport.use(new MicrosoftStrategy({
    clientID:process.env.MICROSOFT_CLIENT_ID, clientSecret:process.env.MICROSOFT_CLIENT_SECRET,
    callbackURL:process.env.MICROSOFT_CALLBACK_URL, scope:["user.read"]
  }, async(access,refresh,profile,done)=>{
    try {
      const email=(profile.emails?.[0]||profile._json?.mail||profile._json?.userPrincipalName||"").toLowerCase();
      if(!email) return done(null,false);
      let r=await pool.query("SELECT * FROM users WHERE email=$1",[email]); let u=r.rows[0];
      if(!u) {
        const base=(profile.displayName||"member").toLowerCase().replace(/[^a-z0-9_]/g,"").slice(0,18)||"member";
        let username=base,n=1;
        while((await pool.query("SELECT id FROM users WHERE username=$1",[username])).rowCount) username=base+(n++);
        r=await pool.query("INSERT INTO users(username,email,display_name,provider,provider_id) VALUES($1,$2,$3,'microsoft',$4) RETURNING *",
          [username,email,profile.displayName||username,profile.id]); u=r.rows[0];
      }
      done(null,u);
    } catch(e){done(e);}
  }));
}

app.get("/health",(req,res)=>res.json({ok:true,service:"FogChatLine"}));
app.get("/auth/google", (req,res,next)=>passport.authenticate("google",{scope:["profile","email"]})(req,res,next));
app.get("/auth/google/callback",passport.authenticate("google",{failureRedirect:"/?auth=failed"}),(req,res)=>{req.session.userId=req.user.id;res.redirect("/");});
app.get("/auth/microsoft",(req,res,next)=>passport.authenticate("microsoft")(req,res,next));
app.get("/auth/microsoft/callback",passport.authenticate("microsoft",{failureRedirect:"/?auth=failed"}),(req,res)=>{req.session.userId=req.user.id;res.redirect("/");});

app.post("/api/register",authLimit,async(req,res,next)=>{
  try {
    const {username,email,password,displayName}=req.body;
    if(!/^[a-zA-Z0-9_]{3,24}$/.test(username||"")) return res.status(400).json({error:"Username must be 3–24 letters, numbers or underscores."});
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email||"")) return res.status(400).json({error:"Enter a valid email."});
    if(typeof password!=="string"||password.length<10) return res.status(400).json({error:"Password must be at least 10 characters."});
    const hash=await bcrypt.hash(password,12);
    const r=await pool.query("INSERT INTO users(username,email,password_hash,display_name) VALUES($1,$2,$3,$4) RETURNING *",
      [username.toLowerCase(),email.toLowerCase(),hash,(displayName||username).slice(0,40)]);
    await ensureOwner(); req.session.userId=r.rows[0].id; res.json({user:safeUser(r.rows[0])});
  } catch(e){ if(e.code==="23505") return res.status(409).json({error:"That username or email is already registered."}); next(e); }
});
app.post("/api/login",authLimit,async(req,res,next)=>{
  try {
    const {identity,password}=req.body;
    const r=await pool.query("SELECT * FROM users WHERE (lower(username)=lower($1) OR lower(email)=lower($1)) AND deleted=FALSE",[identity||""]);
    const u=r.rows[0];
    if(!u||!u.password_hash||!(await bcrypt.compare(password||"",u.password_hash))) return res.status(401).json({error:"Incorrect sign-in details."});
    if(u.banned||u.permanent_ban) return res.status(403).json({error:"This account is banned."});
    if(u.suspended_until&&new Date(u.suspended_until)>new Date()) return res.status(403).json({error:"This account is suspended."});
    req.session.userId=u.id; res.json({user:safeUser(u)});
  } catch(e){next(e);}
});
app.post("/api/logout",(req,res)=>{req.session.destroy(()=>res.json({ok:true}));});
app.get("/api/me",async(req,res,next)=>{
  try { const u=await currentUser(req); if(!u)return res.json({user:null});
    const b=await pool.query("SELECT b.id,b.name,b.description,b.image_data FROM badges b JOIN user_badges ub ON ub.badge_id=b.id WHERE ub.user_id=$1",[u.id]);
    u.badges=b.rows; res.json({user:safeUser(u),owner:!!(u.role==="owner"&&u.username.toLowerCase()===OWNER_USERNAME)});
  }catch(e){next(e);}
});
app.patch("/api/profile",requireAuth,async(req,res,next)=>{
  try {
    const {displayName,about}=req.body;
    await pool.query("UPDATE users SET display_name=$1 WHERE id=$2",[(displayName||req.user.username).slice(0,40),req.user.id]);
    res.json({ok:true});
  }catch(e){next(e);}
});
app.get("/api/servers",requireAuth,async(req,res,next)=>{
  try { const r=await pool.query("SELECT s.*,m.role AS member_role FROM servers s JOIN memberships m ON m.server_id=s.id WHERE m.user_id=$1 AND s.banned=FALSE ORDER BY s.id DESC",[req.user.id]); res.json({servers:r.rows}); }catch(e){next(e);}
});
app.post("/api/servers",requireAuth,async(req,res,next)=>{
  try {
    const name=(req.body.name||"").trim().slice(0,48); if(name.length<2)return res.status(400).json({error:"Server name must be at least 2 characters."});
    const c=await pool.connect();
    try { await c.query("BEGIN"); const s=await c.query("INSERT INTO servers(name,description,owner_id) VALUES($1,$2,$3) RETURNING *",[name,(req.body.description||"").slice(0,300),req.user.id]);
      await c.query("INSERT INTO memberships(user_id,server_id,role) VALUES($1,$2,'owner')",[req.user.id,s.rows[0].id]);
      const ch=await c.query("INSERT INTO channels(server_id,name,kind) VALUES($1,'general','text') RETURNING *",[s.rows[0].id]);
      await c.query("COMMIT"); res.json({server:s.rows[0],channel:ch.rows[0]});
    }catch(e){await c.query("ROLLBACK");throw e;}finally{c.release();}
  }catch(e){next(e);}
});
app.post("/api/servers/:id/join",requireAuth,async(req,res,next)=>{
  try { const s=await pool.query("SELECT * FROM servers WHERE id=$1 AND banned=FALSE",[req.params.id]); if(!s.rowCount)return res.status(404).json({error:"Server not found."});
    await pool.query("INSERT INTO memberships(user_id,server_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[req.user.id,req.params.id]); res.json({ok:true});
  }catch(e){next(e);}
});
app.get("/api/servers/:id/channels",requireAuth,async(req,res,next)=>{
  try { const m=await pool.query("SELECT 1 FROM memberships WHERE user_id=$1 AND server_id=$2",[req.user.id,req.params.id]); if(!m.rowCount)return res.status(403).json({error:"Join this server first."});
    const r=await pool.query("SELECT * FROM channels WHERE server_id=$1 ORDER BY id",[req.params.id]);res.json({channels:r.rows});
  }catch(e){next(e);}
});
app.post("/api/servers/:id/channels",requireAuth,async(req,res,next)=>{
  try { const m=await pool.query("SELECT role FROM memberships WHERE user_id=$1 AND server_id=$2",[req.user.id,req.params.id]); if(!m.rowCount||!["owner","admin","moderator"].includes(m.rows[0].role))return res.status(403).json({error:"Moderator permission required."});
    const name=(req.body.name||"").toLowerCase().replace(/[^a-z0-9-]/g,"-").slice(0,40); if(!name)return res.status(400).json({error:"Channel name required."});
    const r=await pool.query("INSERT INTO channels(server_id,name,kind) VALUES($1,$2,$3) RETURNING *",[req.params.id,name,req.body.kind==="voice"?"voice":"text"]);res.json({channel:r.rows[0]});
  }catch(e){next(e);}
});
app.get("/api/channels/:id/messages",requireAuth,async(req,res,next)=>{
  try { const m=await pool.query("SELECT 1 FROM memberships m JOIN channels c ON c.server_id=m.server_id WHERE m.user_id=$1 AND c.id=$2",[req.user.id,req.params.id]); if(!m.rowCount)return res.status(403).json({error:"No access to this channel."});
    const r=await pool.query("SELECT x.id,x.body,x.created_at,u.username,u.display_name,u.role FROM messages x JOIN users u ON u.id=x.user_id WHERE x.channel_id=$1 ORDER BY x.id DESC LIMIT 100",[req.params.id]);res.json({messages:r.rows.reverse()});
  }catch(e){next(e);}
});
app.post("/api/channels/:id/messages",requireAuth,async(req,res,next)=>{
  try { const body=(req.body.body||"").trim().slice(0,4000);if(!body)return res.status(400).json({error:"Message cannot be empty."});
    const m=await pool.query("SELECT 1 FROM memberships m JOIN channels c ON c.server_id=m.server_id WHERE m.user_id=$1 AND c.id=$2",[req.user.id,req.params.id]);if(!m.rowCount)return res.status(403).json({error:"No access to this channel."});
    const r=await pool.query("INSERT INTO messages(channel_id,user_id,body) VALUES($1,$2,$3) RETURNING *",[req.params.id,req.user.id,body]);
    const message={...r.rows[0],username:req.user.username,display_name:req.user.display_name};io.to("channel:"+req.params.id).emit("message",message);res.json({message});
  }catch(e){next(e);}
});
app.get("/api/users/:username",requireAuth,async(req,res,next)=>{
  try { const r=await pool.query("SELECT id,username,display_name,avatar,role FROM users WHERE lower(username)=lower($1) AND deleted=FALSE AND banned=FALSE",[req.params.username]);
    if(!r.rowCount)return res.status(404).json({error:"No account found with that username."});
    if(String(r.rows[0].id)===String(req.user.id))return res.status(400).json({error:"That is your own account."});
    res.json({user:r.rows[0]});
  }catch(e){next(e);}
});
app.get("/api/dm/:username",requireAuth,async(req,res,next)=>{
  try { const u=await pool.query("SELECT id FROM users WHERE lower(username)=lower($1) AND deleted=FALSE AND banned=FALSE",[req.params.username]);if(!u.rowCount)return res.status(404).json({error:"User not found."});
    if(String(u.rows[0].id)===String(req.user.id))return res.status(400).json({error:"You cannot message yourself."});
    const r=await pool.query("SELECT d.id,d.sender_id,d.recipient_id,d.body,d.created_at,u.username,u.display_name FROM direct_messages d JOIN users u ON u.id=d.sender_id WHERE (d.sender_id=$1 AND d.recipient_id=$2) OR (d.sender_id=$2 AND d.recipient_id=$1) ORDER BY d.id DESC LIMIT 100",[req.user.id,u.rows[0].id]);res.json({messages:r.rows.reverse()});
  }catch(e){next(e);}
});
app.post("/api/dm/:username",requireAuth,async(req,res,next)=>{
  try { const u=await pool.query("SELECT id FROM users WHERE lower(username)=lower($1) AND deleted=FALSE AND banned=FALSE",[req.params.username]);if(!u.rowCount)return res.status(404).json({error:"User not found."});
    if(String(u.rows[0].id)===String(req.user.id))return res.status(400).json({error:"You cannot message yourself."});
    const body=(req.body.body||"").trim().slice(0,4000);if(!body)return res.status(400).json({error:"Message cannot be empty."});
    const r=await pool.query("INSERT INTO direct_messages(sender_id,recipient_id,body) VALUES($1,$2,$3) RETURNING *",[req.user.id,u.rows[0].id,body]);res.json({message:{...r.rows[0],username:req.user.username,display_name:req.user.display_name}});
  }catch(e){next(e);}
});

// Owner-only moderation API. Every action is checked on the server, never by a hidden browser tab.
app.use("/api/owner",requireAuth,requireOwner);
app.get("/api/owner/users",async(req,res,next)=>{
  try { const q=(req.query.q||"").trim();const r=await pool.query("SELECT id,username,email,display_name,role,banned,permanent_ban,suspended_until,deleted,created_at,last_seen FROM users WHERE username ILIKE $1 OR email ILIKE $1 ORDER BY id DESC LIMIT 50",["%"+q+"%"]);res.json({users:r.rows});}catch(e){next(e);}
});
app.post("/api/owner/users/:username/action",async(req,res,next)=>{
  try {
    const name=req.params.username.toLowerCase(), action=req.body.action;
    const target=await pool.query("SELECT * FROM users WHERE username=$1",[name]);if(!target.rowCount)return res.status(404).json({error:"Account not found."});
    if(target.rows[0].role==="owner")return res.status(400).json({error:"The owner account cannot be moderated here."});
    const id=target.rows[0].id;
    if(action==="ban") await pool.query("UPDATE users SET banned=TRUE,permanent_ban=FALSE WHERE id=$1",[id]);
    else if(action==="permanent-ban") await pool.query("UPDATE users SET banned=TRUE,permanent_ban=TRUE WHERE id=$1",[id]);
    else if(action==="unban") await pool.query("UPDATE users SET banned=FALSE,permanent_ban=FALSE WHERE id=$1",[id]);
    else if(action==="suspend") await pool.query("UPDATE users SET suspended_until=NOW()+INTERVAL '7 days' WHERE id=$1",[id]);
    else if(action==="unsuspend") await pool.query("UPDATE users SET suspended_until=NULL WHERE id=$1",[id]);
    else if(action==="delete") await pool.query("UPDATE users SET deleted=TRUE WHERE id=$1",[id]);
    else if(action==="staff") await pool.query("UPDATE users SET role='staff' WHERE id=$1",[id]);
    else if(action==="unrank") await pool.query("UPDATE users SET role='member' WHERE id=$1",[id]);
    else return res.status(400).json({error:"Unknown action."});
    await logAction(req.user,name+":"+action,name);res.json({ok:true});
  }catch(e){next(e);}
});
app.get("/api/owner/servers",async(req,res,next)=>{
  try {const q=(req.query.q||"").trim();const r=await pool.query("SELECT s.*,u.username AS owner_username FROM servers s LEFT JOIN users u ON u.id=s.owner_id WHERE s.name ILIKE $1 ORDER BY s.id DESC LIMIT 50",["%"+q+"%"]);res.json({servers:r.rows});}catch(e){next(e);}
});
app.post("/api/owner/servers/:id/action",async(req,res,next)=>{
  try {const a=req.body.action;if(!["ban","permanent-ban","unban"].includes(a))return res.status(400).json({error:"Unknown action."});
    await pool.query("UPDATE servers SET banned=$1,permanent_ban=$2 WHERE id=$3",[a!=="unban",a==="permanent-ban",req.params.id]);await logAction(req.user,"server:"+a,req.params.id);res.json({ok:true});
  }catch(e){next(e);}
});
app.get("/api/owner/badges",async(req,res,next)=>{try{const r=await pool.query("SELECT * FROM badges ORDER BY id DESC");res.json({badges:r.rows});}catch(e){next(e);}});
app.post("/api/owner/badges",upload.single("image"),async(req,res,next)=>{
  try {const name=(req.body.name||"").trim().slice(0,40);if(!name)return res.status(400).json({error:"Badge name required."});
    const data=req.file?`data:${req.file.mimetype};base64,${req.file.buffer.toString("base64")}`:null;
    const r=await pool.query("INSERT INTO badges(name,description,image_data) VALUES($1,$2,$3) ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description,image_data=COALESCE(EXCLUDED.image_data,badges.image_data) RETURNING *",[name,(req.body.description||"").slice(0,200),data]);await logAction(req.user,"badge:create-or-edit",name);res.json({badge:r.rows[0]});
  }catch(e){next(e);}
});
app.delete("/api/owner/badges/:id",async(req,res,next)=>{try{await pool.query("DELETE FROM badges WHERE id=$1",[req.params.id]);await logAction(req.user,"badge:delete",req.params.id);res.json({ok:true});}catch(e){next(e);}});
app.post("/api/owner/users/:username/badges",async(req,res,next)=>{
  try {const u=await pool.query("SELECT id FROM users WHERE username=$1 AND deleted=FALSE",[req.params.username.toLowerCase()]);if(!u.rowCount)return res.status(404).json({error:"Account not found."});
    if(req.body.action==="remove")await pool.query("DELETE FROM user_badges WHERE user_id=$1 AND badge_id=$2",[u.rows[0].id,req.body.badgeId]);
    else await pool.query("INSERT INTO user_badges(user_id,badge_id) VALUES($1,$2) ON CONFLICT DO NOTHING",[u.rows[0].id,req.body.badgeId]);
    await logAction(req.user,"badge:"+req.body.action,req.params.username,String(req.body.badgeId));res.json({ok:true});
  }catch(e){next(e);}
});
app.get("/api/owner/audit",async(req,res,next)=>{try{const r=await pool.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 100");res.json({logs:r.rows});}catch(e){next(e);}});

io.use(async(socket,next)=>{try{const sid=socket.request.headers.cookie||"";next();}catch(e){next(e);}});
io.on("connection",socket=>{socket.on("join-channel",id=>{if(/^\d+$/.test(String(id)))socket.join("channel:"+id);});});

app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Server error. Check deployment logs."});});

initDb().then(ensureOwner).then(()=>server.listen(PORT,()=>console.log(`FogChatLine running on ${PORT}`)))
.catch(e=>{console.error("Database initialization failed:",e);process.exit(1);});
