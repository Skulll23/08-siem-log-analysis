import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import JSON, DateTime, Integer, String, Text, create_engine, or_, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from .parsers import normalize, parse_content
from .rules import evaluate, load_rules


class Base(DeclarativeBase):
    pass


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source: Mapped[str] = mapped_column(String(30), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    category: Mapped[str] = mapped_column(String(60), index=True)
    action: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(20))
    event_code: Mapped[str | None] = mapped_column(String(40))
    user: Mapped[str | None] = mapped_column(String(255))
    process: Mapped[str | None] = mapped_column(String(255))
    command_line: Mapped[str | None] = mapped_column(Text)
    src_ip: Mapped[str | None] = mapped_column(String(64))
    dst_ip: Mapped[str | None] = mapped_column(String(64))
    dst_port: Mapped[int | None] = mapped_column(Integer)
    message: Mapped[str] = mapped_column(Text)
    classification: Mapped[str] = mapped_column(String(30))
    raw: Mapped[dict] = mapped_column(JSON)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    rule_id: Mapped[str] = mapped_column(String(80), index=True)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(20), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    group_value: Mapped[str] = mapped_column(String(255))
    event_count: Mapped[int] = mapped_column(Integer)
    event_ids: Mapped[list] = mapped_column(JSON)
    evidence: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    status: Mapped[str] = mapped_column(String(30), default="new")
    suppressed_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Update(BaseModel):
    status: str = Field(pattern="^(new|triaged|investigating|closed|false_positive|suppressed)$")
    suppress_minutes: int = Field(default=0, ge=0, le=10080)


DB = os.getenv("LOG_FORGE_DATABASE_URL", "sqlite:///./data/siem.db")
engine = create_engine(DB, connect_args={"check_same_thread": False} if DB.startswith("sqlite") else {})
Session = sessionmaker(bind=engine, expire_on_commit=False)
STATIC = Path(__file__).parent / "static"
RULES = os.getenv("LOG_FORGE_RULE_DIRECTORY", "config/rules")


def obj(x):
    return {c.name: getattr(x, c.name) for c in x.__table__.columns}


@asynccontextmanager
async def lifespan(_):
    Path("data").mkdir(exist_ok=True)
    Base.metadata.create_all(engine)
    yield


app = FastAPI(title="Log Forge SIEM", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def auth(req: Request, call_next):
    key = os.getenv("LOG_FORGE_API_KEY", "")
    if key and req.url.path.startswith("/api/") and req.headers.get("X-API-Key") != key:
        return JSONResponse({"detail": "invalid or missing API key"}, 401)
    return await call_next(req)


@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "rules": len(load_rules(RULES)), "independent_siem": True}


@app.post("/api/import", status_code=201)
async def import_logs(
    file: UploadFile = File(...), format: str = "jsonl", source: str = "json", simulated: bool = False
):
    raw = await file.read(int(os.getenv("LOG_FORGE_MAX_IMPORT_BYTES", "5242880")) + 1)
    if len(raw) > int(os.getenv("LOG_FORGE_MAX_IMPORT_BYTES", "5242880")):
        raise HTTPException(413, "import exceeds configured limit")
    try:
        records = parse_content(raw, format)
    except (ValueError, UnicodeDecodeError) as e:
        raise HTTPException(422, str(e)) from e
    with Session() as db:
        inserted = []
        for record in records:
            try:
                e = Event(**normalize(record, source, simulated))
            except (ValueError, TypeError) as exc:
                raise HTTPException(422, f"invalid record: {exc}") from exc
            db.add(e)
            db.flush()
            inserted.append(e)
        event_maps = [obj(x) for x in inserted]
        candidates = evaluate(event_maps, load_rules(RULES))
        now = datetime.now(timezone.utc)
        alerts = []
        for candidate in candidates:
            old = db.scalar(select(Alert).where(Alert.fingerprint == candidate["fingerprint"]))
            if old:
                old.updated_at = now
                old.event_count += candidate["event_count"]
                old.event_ids = (old.event_ids + candidate["event_ids"])[-100:]
                alerts.append(old)
            else:
                x = Alert(created_at=now, updated_at=now, **candidate)
                db.add(x)
                alerts.append(x)
        db.commit()
        for x in [*inserted, *alerts]:
            db.refresh(x)
        return {"events": len(inserted), "alerts": [obj(x) for x in alerts]}


@app.get("/api/events")
def events(q: str = "", host: str | None = None, category: str | None = None, limit: int = 200):
    limit = max(1, min(limit, 1000))
    with Session() as db:
        stmt = select(Event).order_by(Event.timestamp.desc()).limit(limit)
        if host:
            stmt = stmt.where(Event.host == host)
        if category:
            stmt = stmt.where(Event.category == category)
        if q:
            stmt = stmt.where(
                or_(
                    Event.message.contains(q),
                    Event.command_line.contains(q),
                    Event.user.contains(q),
                    Event.src_ip.contains(q),
                )
            )
        return [obj(x) for x in db.scalars(stmt)]


@app.get("/api/alerts")
def alerts():
    with Session() as db:
        return [obj(x) for x in db.scalars(select(Alert).order_by(Alert.updated_at.desc()))]


@app.patch("/api/alerts/{item_id}")
def update(item_id: int, p: Update):
    from datetime import timedelta

    with Session() as db:
        x = db.get(Alert, item_id)
        if not x:
            raise HTTPException(404, "alert not found")
        x.status = p.status
        x.suppressed_until = (
            datetime.now(timezone.utc) + timedelta(minutes=p.suppress_minutes) if p.suppress_minutes else None
        )
        db.commit()
        db.refresh(x)
        return obj(x)


@app.get("/api/metrics")
def metrics():
    with Session() as db:
        events = list(db.scalars(select(Event)))
        alerts = list(db.scalars(select(Alert)))
        return {
            "events": len(events),
            "alerts": len(alerts),
            "hosts": len({x.host for x in events}),
            "categories": {
                c: sum(x.category == c for x in events) for c in sorted({x.category for x in events})
            },
            "severities": {
                s: sum(x.severity == s for x in alerts) for s in ["critical", "high", "medium", "low"]
            },
            "rules": [{"id": r["id"], "title": r["title"]} for r in load_rules(RULES)],
        }
