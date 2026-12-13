import os, time, logging
from collections import defaultdict
import bcrypt
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware
from .db import SessionLocal, init_db, User, Router, Log, ROLES

log = logging.getLogger("urmp")
SECRET = os.getenv("SECRET_KEY")
if not SECRET:
    SECRET = "dev-only-change-me"; log.warning("SECRET_KEY সেট নেই — শুধু লোকাল টেস্টের জন্য")
PROD = bool(os.getenv("RENDER"))

app = FastAPI(title="URMP", docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=SECRET, https_only=PROD,
                   same_site="lax", max_age=60 * 60 * 12, session_cookie="urmp_session")

@app.middleware("http")
async def csrf_guard(request: Request, call_next):
    # CSRF: SameSite=Lax কুকি + কাস্টম হেডার বাধ্যতামূলক (ক্রস-সাইট ফর্ম এটা পাঠাতে পারে না)
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api") \
            and request.headers.get("x-requested-with") != "urmp":
        return JSONResponse({"detail": "CSRF check failed"}, status_code=403)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp

def hash_pw(p: str) -> str: return bcrypt.hashpw(p.encode()[:72], bcrypt.gensalt()).decode()
def check_pw(p: str, h: str) -> bool: return bcrypt.checkpw(p.encode()[:72], h.encode())

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def audit(db, kind, actor, msg):
    db.add(Log(kind=kind, actor=actor, message=msg)); db.commit()

@app.on_event("startup")
def startup():
    init_db()
    with SessionLocal() as db:
        if not db.scalar(select(func.count(User.id))):
            u, p = os.getenv("ADMIN_USERNAME", "admin"), os.getenv("ADMIN_PASSWORD", "")
            if len(p) < 10:
                log.error("ADMIN_PASSWORD (১০+ অক্ষর) সেট করো, নইলে প্রথম অ্যাডমিন তৈরি হবে না"); return
            db.add(User(username=u, password_hash=hash_pw(p), role="super_admin")); db.commit()
            audit(db, "security", "system", f"প্রথম super_admin তৈরি: {u}")

def need(min_role: str):
    def dep(request: Request, db: Session = Depends(get_db)) -> User:
        uid = request.session.get("uid")
        user = db.get(User, uid) if uid else None
        if not user or not user.active: raise HTTPException(401, "Login required")
        if ROLES[user.role] < ROLES[min_role]: raise HTTPException(403, "Permission denied")
        return user
    return dep

attempts: dict[str, list[float]] = defaultdict(list)
def rate_limit(ip: str):
    now = time.time(); attempts[ip] = [t for t in attempts[ip] if now - t < 300]
    if len(attempts[ip]) >= 5: raise HTTPException(429, "Too many attempts. Try again in 5 minutes.")
    attempts[ip].append(now)

class LoginIn(BaseModel):
    username: str = Field(max_length=50); password: str = Field(max_length=128)
class UserIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,50}$")
    password: str = Field(min_length=10, max_length=128)
    role: str = "viewer"
class UserPatch(BaseModel):
    role: str | None = None; active: bool | None = None
    password: str | None = Field(default=None, min_length=10, max_length=128)

@app.get("/api/health")
def health(): return {"ok": True}

@app.post("/api/login")
def login(d: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "?"
    rate_limit(request.headers.get("x-forwarded-for", ip).split(",")[0].strip())
    u = db.scalar(select(User).where(User.username == d.username))
    if not u or not u.active or not check_pw(d.password, u.password_hash):
        audit(db, "security", d.username[:50], "লগইন ব্যর্থ"); raise HTTPException(401, "Invalid username or password")
    request.session.clear(); request.session["uid"] = u.id
    audit(db, "security", u.username, "লগইন সফল")
    return {"username": u.username, "role": u.role}

@app.post("/api/logout")
def logout(request: Request): request.session.clear(); return {"ok": True}

@app.get("/api/me")
def me(u: User = Depends(need("viewer"))): return {"username": u.username, "role": u.role}

@app.get("/api/dashboard")
def dashboard(db: Session = Depends(get_db), u: User = Depends(need("viewer"))):
    total = db.scalar(select(func.count(Router.id))) or 0
    online = db.scalar(select(func.count(Router.id)).where(Router.status == "online")) or 0
    # ডিভাইস/CPU/মেমোরি: Phase 5–6 পর্যন্ত None = "সমর্থিত নয়/তথ্য নেই" (ভুয়া সংখ্যা নয়)
    return {"routers_total": total, "routers_online": online, "routers_offline": total - online,
            "devices": None, "cpu": None, "memory": None}

@app.get("/api/users")
def users(db: Session = Depends(get_db), u: User = Depends(need("admin"))):
    return [{"id": x.id, "username": x.username, "role": x.role, "active": x.active}
            for x in db.scalars(select(User).order_by(User.id))]

def can_assign(actor: User, role: str):
    if role not in ROLES: raise HTTPException(400, "Unknown role")
    if actor.role != "super_admin" and ROLES[role] >= ROLES[actor.role]:
        raise HTTPException(403, "You can only manage roles below your own")

@app.post("/api/users", status_code=201)
def create_user(d: UserIn, db: Session = Depends(get_db), a: User = Depends(need("admin"))):
    can_assign(a, d.role)
    if db.scalar(select(User).where(User.username == d.username)): raise HTTPException(409, "Username taken")
    db.add(User(username=d.username, password_hash=hash_pw(d.password), role=d.role)); db.commit()
    audit(db, "activity", a.username, f"ইউজার তৈরি: {d.username} ({d.role})")
    return {"ok": True}

@app.patch("/api/users/{uid}")
def patch_user(uid: int, d: UserPatch, db: Session = Depends(get_db), a: User = Depends(need("admin"))):
    t = db.get(User, uid)
    if not t: raise HTTPException(404, "Not found")
    if a.role != "super_admin" and ROLES[t.role] >= ROLES[a.role]: raise HTTPException(403, "Permission denied")
    if t.id == a.id and (d.active is False or (d.role and d.role != t.role)):
        raise HTTPException(400, "You cannot change your own role or disable yourself")
    if d.role: can_assign(a, d.role); t.role = d.role
    if d.active is not None: t.active = d.active
    if d.password: t.password_hash = hash_pw(d.password)
    db.commit(); audit(db, "activity", a.username, f"ইউজার আপডেট: {t.username}")
    return {"ok": True}

@app.delete("/api/users/{uid}")
def delete_user(uid: int, db: Session = Depends(get_db), a: User = Depends(need("admin"))):
    t = db.get(User, uid)
    if not t: raise HTTPException(404, "Not found")
    if t.id == a.id: raise HTTPException(400, "You cannot delete yourself")
    if a.role != "super_admin" and ROLES[t.role] >= ROLES[a.role]: raise HTTPException(403, "Permission denied")
    db.delete(t); db.commit(); audit(db, "activity", a.username, f"ইউজার মুছেছে: {t.username}")
    return {"ok": True}

@app.get("/api/logs")
def logs(kind: str | None = None, db: Session = Depends(get_db), u: User = Depends(need("admin"))):
    q = select(Log).order_by(Log.id.desc()).limit(100)
    if kind in ("activity", "security"): q = q.where(Log.kind == kind)
    return [{"at": l.at.isoformat() + "Z", "kind": l.kind, "actor": l.actor, "message": l.message}
            for l in db.scalars(q)]

@app.get("/")
def index(): return FileResponse("static/index.html")
@app.get("/sw.js")
def sw(): return FileResponse("static/sw.js", media_type="application/javascript")
app.mount("/static", StaticFiles(directory="static"), name="static")
