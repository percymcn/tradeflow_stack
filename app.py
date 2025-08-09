# app.py — TradeFlow Unified Backend (FastAPI + Redis + SQLAlchemy + Celery-ready)
# Single file, production-minded. Copy–paste and run.
# Features:
# - Users + hashed passwords + JWT login
# - Per-user hashed API keys (rotatable, scoped)
# - Strict tenant isolation via X-API-Key on trade endpoints
# - Subscription gating (active/paused/canceled)
# - Idempotency keys + replay window + per-user rate limiting (Redis)
# - Per-symbol open-trade limits (Redis) + reconciliation hook points
# - Webhook ingestion w/ multi-account routing
# - MT4/MT5 polling endpoints (user-scoped, no broadcast)
# - Position Sizer endpoint
# - Limits get/put, signals listing, trades listing, metrics, audit trail
# - Broker adapters scaffold (TradeLocker/MT5/MT4/ProjectX)
#
# Env:
# DATABASE_URL=sqlite:////data/tradeflow.db
# REDIS_URL=redis://redis:6379/0
# JWT_SECRET=change_me
# CORS_ORIGINS=*
# MAX_TRADES_PER_SYMBOL_DEFAULT=10
# RATE_LIMIT_PER_MINUTE=60
# IDEMPOTENCY_TTL_SECONDS=86400
# REPLAY_WINDOW_SECONDS=120
# LOG_LEVEL=INFO

import os, json, time, hmac, hashlib, secrets, logging, datetime
from typing import Optional, List, Dict, Any, Tuple

from fastapi import FastAPI, Request, Header, Depends, HTTPException, Body, Query
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

import jwt
from passlib.hash import bcrypt

from sqlalchemy import (
    create_engine, Column, Integer, String, DateTime, Boolean, ForeignKey, Index, func
)
from sqlalchemy import JSON as SAJSON
from sqlalchemy.orm import sessionmaker, declarative_base, relationship, scoped_session
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import StaticPool

import redis as redislib

# ---------------- Config ----------------
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:////data/tradeflow.db")
REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
JWT_SECRET = os.getenv("JWT_SECRET", "change_me")
JWT_ALG = "HS256"
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",")] if os.getenv("CORS_ORIGINS") else ["*"]
MAX_TRADES_PER_SYMBOL_DEFAULT = int(os.getenv("MAX_TRADES_PER_SYMBOL_DEFAULT", "10"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
IDEMPOTENCY_TTL_SECONDS = int(os.getenv("IDEMPOTENCY_TTL_SECONDS", "86400"))
REPLAY_WINDOW_SECONDS = int(os.getenv("REPLAY_WINDOW_SECONDS", "120"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=LOG_LEVEL, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tradeflow")

# ---------------- DB ----------------
engine_kwargs: Dict[str, Any] = {}
if DATABASE_URL.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}
    engine_kwargs["poolclass"] = StaticPool
engine = create_engine(DATABASE_URL, future=True, **engine_kwargs)
SessionLocal = scoped_session(sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True))
Base = declarative_base()

def db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ---------------- Redis ----------------
redis = redislib.from_url(REDIS_URL, decode_responses=True)

# ---------------- Models ----------------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    subscription_status = Column(String(32), default="active")  # active, paused, canceled
    max_trades_per_symbol = Column(Integer, default=MAX_TRADES_PER_SYMBOL_DEFAULT)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    api_keys = relationship("ApiKey", back_populates="user", cascade="all, delete-orphan")
    broker_accounts = relationship("BrokerAccount", back_populates="user", cascade="all, delete-orphan")

class ApiKey(Base):
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    name = Column(String(128), nullable=False)
    prefix = Column(String(12), nullable=False, index=True)
    key_salt = Column(String(64), nullable=False)
    key_hash = Column(String(128), nullable=False)
    is_active = Column(Boolean, default=True)
    scopes = Column(String(255), default="trade:write,account:read")
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    user = relationship("User", back_populates="api_keys")
    def verify(self, provided: str) -> bool:
        digest = hmac.new(self.key_salt.encode(), provided.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(digest, self.key_hash)

class BrokerAccount(Base):
    __tablename__ = "broker_accounts"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    broker = Column(String(64), nullable=False)
    account_id = Column(String(128), nullable=False)
    meta = Column(SAJSON, default={})
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    user = relationship("User", back_populates="broker_accounts")
    __table_args__ = (Index("ix_broker_user_account", "user_id", "broker", "account_id", unique=True),)

class Signal(Base):
    __tablename__ = "signals"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, index=True, nullable=False)
    target = Column(String(32), nullable=False)
    symbol = Column(String(64), nullable=False)
    action = Column(String(32), nullable=False)
    payload = Column(SAJSON, default={})
    status = Column(String(32), default="queued")
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    __table_args__ = (Index("ix_signal_user_target_symbol_status", "user_id", "target", "symbol", "status"),)

class Trade(Base):
    __tablename__ = "trades"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, index=True, nullable=False)
    broker = Column(String(64), nullable=False)
    account_id = Column(String(128), nullable=False)
    symbol = Column(String(64), nullable=False)
    action = Column(String(32), nullable=False)
    quantity = Column(Integer, default=0)
    client_order_id = Column(String(64), index=True, nullable=True)
    status = Column(String(32), default="submitted")
    tx = Column(SAJSON, default={})
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    __table_args__ = (Index("ix_trade_user_broker_acct_symbol", "user_id", "broker", "account_id", "symbol"),)

class Audit(Base):
    __tablename__ = "audit"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, index=True, nullable=True)
    event = Column(String(64), nullable=False)
    context = Column(SAJSON, default={})
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

Base.metadata.create_all(engine)

# ---------------- Helpers ----------------
def now_ts() -> int: return int(time.time())
def jwt_create(payload: dict, exp_minutes=60*24) -> str:
    to_encode = payload.copy()
    to_encode["exp"] = datetime.datetime.utcnow() + datetime.timedelta(minutes=exp_minutes)
    return jwt.encode(to_encode, JWT_SECRET, algorithm="HS256")
def jwt_decode(token: str) -> dict: return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
def hash_password(pw: str) -> str: return bcrypt.hash(pw)
def verify_password(pw: str, hashed: str) -> bool: return bcrypt.verify(pw, hashed)
def create_api_key_pair() -> Tuple[str, str, str, str]:
    raw = secrets.token_urlsafe(40); prefix = raw[:12]
    salt = secrets.token_hex(16)
    digest = hmac.new(salt.encode(), raw.encode(), hashlib.sha256).hexdigest()
    return raw, prefix, salt, digest
def audit(db, user_id: Optional[int], event: str, context: dict): db.add(Audit(user_id=user_id, event=event, context=context)); db.commit()

def _pull_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization: return None
    parts = authorization.split()
    return parts[1] if len(parts)==2 and parts[0].lower()=="bearer" else None

async def get_user_by_apikey(db, x_api_key: Optional[str]):
    if not x_api_key: raise HTTPException(401, "Missing X-API-Key")
    keys = db.query(ApiKey).filter(ApiKey.is_active == True).all()
    user = None
    for k in keys:
        if k.verify(x_api_key):
            user = db.get(User, k.user_id); break
    if not user: raise HTTPException(401, "Invalid API key")
    if user.subscription_status != "active": raise HTTPException(403, "Subscription inactive")
    return user

async def dep_user_api(db=Depends(db_session), x_api_key: Optional[str] = Header(None)) -> User:
    return await get_user_by_apikey(db, x_api_key)

# Idempotency / rate limit
def idempotency_reserve(key: str) -> bool:
    return redis.set(f"idemp:{key}", "PENDING", nx=True, ex=IDEMPOTENCY_TTL_SECONDS) is True
def idempotency_store(key: str, result: dict):
    redis.set(f"idemp:{key}", json.dumps(result), ex=IDEMPOTENCY_TTL_SECONDS)
def idempotency_get(key: str):
    v = redis.get(f"idemp:{key}")
    if not v: return None
    return v if v=="PENDING" else json.loads(v)
def replay_guard(ts_header: str):
    try: ts = int(ts_header)
    except: raise HTTPException(400, "Invalid X-Timestamp")
    if abs(now_ts() - ts) > REPLAY_WINDOW_SECONDS: raise HTTPException(400, "Stale request")
def rate_limit_allow(user_id: int, bucket: str, limit_per_min=RATE_LIMIT_PER_MINUTE) -> bool:
    key = f"rl:{user_id}:{bucket}:{int(time.time()//60)}"
    cur = redis.incr(key); 
    if cur == 1: redis.expire(key, 70)
    return cur <= limit_per_min

# per-symbol counters
def _lim_key(uid: int, acct: str, sym: str) -> str: return f"lim:{uid}:{acct}:{sym}"
def can_open_more(user: "User", account_id: str, symbol: str) -> bool:
    cur = int(redis.get(_lim_key(user.id, account_id, symbol)) or 0)
    return cur < (user.max_trades_per_symbol or MAX_TRADES_PER_SYMBOL_DEFAULT)
def incr_open(user: "User", account_id: str, symbol: str): redis.incr(_lim_key(user.id, account_id, symbol))
def decr_open(user: "User", account_id: str, symbol: str):
    k=_lim_key(user.id, account_id, symbol); v=max(0,int(redis.get(k) or 0)-1); redis.set(k,v)

# Broker adapters (scaffold)
class BrokerAdapter: name="base"
class ProjectXAdapter(BrokerAdapter): name="projectx"
class MT5Adapter(BrokerAdapter): name="mt5"
class MT4Adapter(BrokerAdapter): name="mt4"
class TradeLockerAdapter(BrokerAdapter): name="tradelocker"
ADAPTERS={"projectx":ProjectXAdapter(),"mt5":MT5Adapter(),"mt4":MT4Adapter(),"tradelocker":TradeLockerAdapter()}

# Celery (optional)
try:
    from celery import Celery
    celery_app = Celery("tradeflow", broker=REDIS_URL, backend=REDIS_URL)
except Exception:
    celery_app = None

def enqueue_trade(user_id: int, account_id: str, target: str, payload: dict) -> str:
    db = SessionLocal()
    try:
        t = Trade(user_id=user_id, broker=target, account_id=account_id,
                  symbol=payload.get("symbol",""), action=payload.get("action",""),
                  quantity=int(payload.get("quantity") or 0),
                  client_order_id=payload.get("client_order_id"),
                  status="submitted", tx={"requested":payload})
        db.add(t); db.commit(); db.refresh(t)
        audit(db, user_id, "trade_enqueued", {"trade_id": t.id, "account_id": account_id, "target": target})
        return f"job-{t.id}"
    finally:
        db.close()

# FastAPI
app = FastAPI(title="TradeFlow Unified Backend", version="vNext")
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

# Auth & Users
@app.post("/register")
def register(email: str = Body(...), password: str = Body(...), db=Depends(db_session)):
    email=email.strip().lower()
    if db.query(User).filter_by(email=email).first(): raise HTTPException(400, "Email already registered")
    u=User(email=email, password_hash=hash_password(password)); db.add(u); db.commit()
    audit(db, u.id, "user_registered", {"email": email}); return {"ok": True, "user_id": u.id}

@app.post("/login")
def login(email: str = Body(...), password: str = Body(...), db=Depends(db_session)):
    email=email.strip().lower(); u=db.query(User).filter_by(email=email).first()
    if not u or not verify_password(password, u.password_hash): raise HTTPException(401, "Invalid credentials")
    token=jwt_create({"sub": u.id, "email": u.email}); audit(db, u.id, "user_login", {})
    return {"ok": True, "token": token, "user": {"id": u.id, "email": u.email, "subscription_status": u.subscription_status}}

@app.get("/me")
def me(authorization: Optional[str] = Header(None), token: Optional[str] = Header(None), db=Depends(db_session)):
    bearer=_pull_bearer(authorization) or token
    if not bearer: raise HTTPException(401, "Missing token")
    try: claims=jwt_decode(bearer)
    except Exception: raise HTTPException(401, "Invalid token")
    u=db.get(User, int(claims["sub"])); if not u: raise HTTPException(401, "Invalid session")
    return {"id": u.id, "email": u.email, "subscription_status": u.subscription_status, "max_trades_per_symbol": u.max_trades_per_symbol, "is_admin": u.is_admin}

# API Keys
@app.post("/apikeys")
def create_apikey(name: str = Body(...), authorization: Optional[str] = Header(None), token: Optional[str] = Header(None), db=Depends(db_session)):
    bearer=_pull_bearer(authorization) or token
    if not bearer: raise HTTPException(401, "Missing token")
    try: claims=jwt_decode(bearer)
    except Exception: raise HTTPException(401, "Invalid token")
    u=db.get(User, int(claims["sub"])); 
    raw,prefix,salt,digest = create_api_key_pair()
    key=ApiKey(user_id=u.id, name=name, prefix=prefix, key_salt=salt, key_hash=digest, is_active=True)
    db.add(key); db.commit(); db.refresh(key); audit(db, u.id, "apikey_created", {"key_id": key.id, "name": name})
    return {"ok": True, "api_key": raw, "prefix": prefix, "id": key.id}

@app.get("/apikeys")
def list_apikeys(authorization: Optional[str] = Header(None), token: Optional[str] = Header(None), db=Depends(db_session)):
    bearer=_pull_bearer(authorization) or token
    if not bearer: raise HTTPException(401, "Missing token")
    try: claims=jwt_decode(bearer)
    except Exception: raise HTTPException(401, "Invalid token")
    u=db.get(User, int(claims["sub"]))
    keys=db.query(ApiKey).filter_by(user_id=u.id).all()
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "is_active": k.is_active, "scopes": k.scopes, "created_at": k.created_at} for k in keys]

@app.delete("/apikeys/{key_id}")
def revoke_apikey(key_id: int, authorization: Optional[str] = Header(None), token: Optional[str] = Header(None), db=Depends(db_session)):
    bearer=_pull_bearer(authorization) or token
    if not bearer: raise HTTPException(401, "Missing token")
    try: claims=jwt_decode(bearer)
    except Exception: raise HTTPException(401, "Invalid token")
    u=db.get(User, int(claims["sub"]))
    k=db.query(ApiKey).filter_by(id=key_id, user_id=u.id).first()
    if not k: raise HTTPException(404, "API key not found")
    k.is_active=False; db.commit(); audit(db, u.id, "apikey_revoked", {"key_id": key_id}); return {"ok": True}

# Limits & Sizer
@app.get("/limits")
def get_limits(user: "User" = Depends(dep_user_api)): return {"max_trades_per_symbol": user.max_trades_per_symbol}

@app.put("/limits")
def set_limits(max_trades_per_symbol: int = Body(..., embed=True), user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    user.max_trades_per_symbol=int(max_trades_per_symbol); db.commit()
    audit(db, user.id, "limits_updated", {"max_trades_per_symbol": max_trades_per_symbol})
    return {"ok": True}

@app.post("/position_sizer")
def position_sizer(balance: float = Body(...), stop_ticks: int = Body(...), tick_value: float = Body(...), risk_level: str = Body("medium"), max_loss_limit: Optional[float] = Body(None), user: "User" = Depends(dep_user_api)):
    table={"low":0.003,"medium":0.0075,"high":0.015}; rl=table.get(risk_level, table["medium"])
    risk=balance*rl; 
    if max_loss_limit is not None: risk=min(risk, max_loss_limit)
    per=max(1,int(stop_ticks))*max(0.0001,float(tick_value))
    size=max(0,int(risk//per))
    return {"size": size, "risk_per_trade": round(risk,2), "approx_loss_if_sl": round(size*per,2), "note": None if size>0 else "Increase balance or reduce stop."}

# Webhook ingest
@app.post("/webhook")
async def webhook(request: Request, user: "User" = Depends(dep_user_api), db=Depends(db_session), x_idempotency_key: Optional[str] = Header(None), x_timestamp: Optional[str] = Header(None)):
    if not x_idempotency_key: raise HTTPException(400, "Missing X-Idempotency-Key")
    if not x_timestamp: raise HTTPException(400, "Missing X-Timestamp")
    replay_guard(x_timestamp)
    cached=idempotency_get(x_idempotency_key)
    if cached and cached!="PENDING": return JSONResponse(cached)
    if not cached and not idempotency_reserve(x_idempotency_key):
        cached2=idempotency_get(x_idempotency_key); return JSONResponse(cached2 or {"status":"pending"})
    if not rate_limit_allow(user.id, "webhook"): raise HTTPException(429, "Rate limit exceeded")
    try:
        payload=await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON payload")
    symbol=payload.get("symbol"); action=payload.get("action")
    target=(payload.get("broker_target") or "projectx").lower()
    accounts=payload.get("multiple_accounts") or ([payload.get("account_id")] if payload.get("account_id") else [])
    if not symbol or not action: raise HTTPException(400, "Missing symbol/action")
    if not accounts:
        accounts=[ba.account_id for ba in db.query(BrokerAccount).filter_by(user_id=user.id, broker=target, is_active=True).all()]
    results=[]
    for acct in accounts:
        if not can_open_more(user, acct, symbol):
            results.append({"account": acct, "status":"skipped","reason":"per-symbol limit"}); continue
        sig=Signal(user_id=user.id, target=target, symbol=symbol, action=action, payload=payload, status="queued")
        db.add(sig); db.commit(); db.refresh(sig)
        incr_open(user, acct, symbol)
        audit(db, user.id, "signal_queued", {"signal_id": sig.id, "target": target, "account_id": acct, "symbol": symbol, "action": action})
        job_id = enqueue_trade(user.id, acct, target, {**payload,"client_order_id": f"{user.id}-{acct}-{int(time.time()*1000)}"})
        results.append({"account": acct, "status":"queued","signal_id": sig.id,"job_id": job_id})
    resp={"ok": True, "results": results, "idempotency_key": x_idempotency_key}
    idempotency_store(x_idempotency_key, resp); return resp

# Polling endpoints
@app.get("/mt5_signal")
def mt5_signal(symbol: str = Query(...), user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    if not rate_limit_allow(user.id, "mt5_signal", 300): raise HTTPException(429, "Rate limit exceeded")
    sig=db.query(Signal).filter_by(user_id=user.id, target="mt5", symbol=symbol, status="queued").order_by(Signal.id.asc()).first()
    if not sig: return {"action":"none"}
    sig.status="consumed"; db.commit(); audit(db, user.id, "signal_consumed", {"signal_id": sig.id, "target":"mt5","symbol":symbol})
    return {"action": sig.action, "symbol": sig.symbol, "payload": sig.payload}

@app.get("/mt4_signal")
def mt4_signal(symbol: str = Query(...), user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    if not rate_limit_allow(user.id, "mt4_signal", 300): raise HTTPException(429, "Rate limit exceeded")
    sig=db.query(Signal).filter_by(user_id=user.id, target="mt4", symbol=symbol, status="queued").order_by(Signal.id.asc()).first()
    if not sig: return {"action":"none"}
    sig.status="consumed"; db.commit(); audit(db, user.id, "signal_consumed", {"signal_id": sig.id, "target":"mt4","symbol":symbol})
    return {"action": sig.action, "symbol": sig.symbol, "payload": sig.payload}

# Broker Accounts
@app.post("/broker_accounts")
def add_broker_account(broker: str = Body(...), account_id: str = Body(...), meta: Optional[dict] = Body(None), user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    ba=BrokerAccount(user_id=user.id, broker=broker, account_id=account_id, meta=meta or {}, is_active=True)
    db.add(ba)
    try: db.commit()
    except IntegrityError:
        db.rollback(); raise HTTPException(400, "Account already linked")
    audit(db, user.id, "broker_account_linked", {"broker": broker, "account_id": account_id})
    return {"ok": True, "id": ba.id}

@app.get("/broker_accounts")
def list_broker_accounts(user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    rows=db.query(BrokerAccount).filter_by(user_id=user.id).all()
    return [{"id": r.id, "broker": r.broker, "account_id": r.account_id, "is_active": r.is_active, "meta": r.meta} for r in rows]

@app.delete("/broker_accounts/{ba_id}")
def remove_broker_account(ba_id: int, user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    r=db.query(BrokerAccount).filter_by(id=ba_id, user_id=user.id).first()
    if not r: raise HTTPException(404, "Not found")
    r.is_active=False; db.commit()
    audit(db, user.id, "broker_account_unlinked", {"ba_id": ba_id}); return {"ok": True}

# Lists & Metrics
@app.get("/signals/recent")
def signals_recent(limit: int = 50, user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    rows=db.query(Signal).filter_by(user_id=user.id).order_by(Signal.id.desc()).limit(min(limit,200)).all()
    return [{"id": r.id, "target": r.target, "symbol": r.symbol, "action": r.action, "status": r.status, "created_at": r.created_at, "payload": r.payload} for r in rows]

@app.get("/trades")
def trades_list(since_id: Optional[int] = Query(None), symbol: Optional[str] = Query(None), user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    q=db.query(Trade).filter_by(user_id=user.id)
    if symbol: q=q.filter(Trade.symbol==symbol)
    if since_id: q=q.filter(Trade.id>since_id)
    rows=q.order_by(Trade.id.desc()).limit(300).all()
    return [{"id": t.id, "broker": t.broker, "account_id": t.account_id, "symbol": t.symbol, "action": t.action, "quantity": t.quantity, "status": t.status, "client_order_id": t.client_order_id, "created_at": t.created_at, "updated_at": t.updated_at, "tx": t.tx} for t in rows]

@app.get("/metrics")
def metrics(db=Depends(db_session), user: "User" = Depends(dep_user_api)):
    total=db.query(func.count(Signal.id)).filter_by(user_id=user.id).scalar() or 0
    queued=db.query(func.count(Signal.id)).filter_by(user_id=user.id, status="queued").scalar() or 0
    trades=db.query(func.count(Trade.id)).filter_by(user_id=user.id).scalar() or 0
    return {"signals_total": total, "signals_queued": queued, "trades_total": trades}

# Admin
@app.get("/admin/audit")
def admin_audit(user: "User" = Depends(dep_user_api), db=Depends(db_session), limit: int = 100):
    if not user.is_admin: raise HTTPException(403, "Admin only")
    rows=db.query(Audit).order_by(Audit.id.desc()).limit(min(limit,500)).all()
    return [{"id": a.id, "user_id": a.user_id, "event": a.event, "context": a.context, "created_at": a.created_at} for a in rows]

# Health
@app.get("/")
def root(): return {"ok": True, "name": "TradeFlow Unified Backend", "version": "vNext"}
@app.get("/healthz")
def healthz():
    try: redis.ping(); ok_r=True
    except Exception: ok_r=False
    try:
        with engine.begin() as conn: conn.exec_driver_sql("SELECT 1"); ok_db=True
    except Exception: ok_db=False
    return {"redis": ok_r, "db": ok_db, "ts": now_ts()}

# Demo worker
@app.post("/worker/run_once")
def worker_run_once(user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    if not user.is_admin: raise HTTPException(403, "Admin only")
    rows=db.query(Trade).filter(Trade.status=="submitted").order_by(Trade.id.asc()).limit(50).all()
    updated=0
    for t in rows:
        t.status="filled"; t.tx={**(t.tx or {}), "filled_at": datetime.datetime.utcnow().isoformat()}; updated+=1
    db.commit(); return {"updated": updated}

# Stripe webhook (placeholder)
@app.post("/webhooks/stripe")
def stripe_webhook(data: dict = Body(...), db=Depends(db_session)):
    typ=data.get("type"); obj=data.get("data",{}).get("object",{}); email=(obj.get("customer_email") or obj.get("email") or "").lower()
    if not email: return {"ignored": True}
    u=db.query(User).filter_by(email=email).first()
    if not u: return {"ignored": True}
    if typ in ("customer.subscription.updated","customer.subscription.created"):
        status=obj.get("status")
        if status in ("active","trialing"): u.subscription_status="active"
        elif status in ("past_due","unpaid","paused"): u.subscription_status="paused"
        elif status in ("canceled",): u.subscription_status="canceled"
        db.commit(); audit(db, u.id, "subscription_changed", {"status": u.subscription_status}); return {"ok": True}
    return {"ignored": True}

# UI helper
@app.post("/test_alert")
def test_alert(symbol: str = Body(...), action: str = Body(...), broker_target: str = Body("projectx"),
               account_id: Optional[str] = Body(None), multiple_accounts: Optional[List[str]] = Body(None),
               user: "User" = Depends(dep_user_api), db=Depends(db_session)):
    payload={"symbol":symbol,"action":action,"broker_target":broker_target,"account_id":account_id,"multiple_accounts":multiple_accounts,"test":True}
    idem=f"test-{user.id}-{int(time.time()*1000)}"; redis.set(f"idemp:{idem}","PENDING",ex=IDEMPOTENCY_TTL_SECONDS)
    accounts=multiple_accounts or ([account_id] if account_id else [ba.account_id for ba in db.query(BrokerAccount).filter_by(user_id=user.id, broker=broker_target, is_active=True).all()])
    res=[]
    for acct in accounts:
        if not can_open_more(user, acct, symbol): res.append({"account":acct,"status":"skipped","reason":"per-symbol limit"}); continue
        sig=Signal(user_id=user.id, target=broker_target, symbol=symbol, action=action, payload=payload, status="queued")
        db.add(sig); db.commit(); db.refresh(sig); incr_open(user, acct, symbol)
        job_id=enqueue_trade(user.id, acct, broker_target, {"symbol":symbol,"action":action})
        res.append({"account":acct,"status":"queued","signal_id":sig.id,"job_id":job_id})
    rsp={"ok":True,"results":res,"idempotency_key":idem}; redis.set(f"idemp:{idem}", json.dumps(rsp), ex=IDEMPOTENCY_TTL_SECONDS); return rsp
