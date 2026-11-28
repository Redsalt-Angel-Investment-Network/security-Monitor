"""Collector API - the heart of the pipeline.

Flow for each request:
    agent --POST /ingest--> authenticate (per-source API key)
        --> check the key may send these event types, and isn't over its rate
        --> store each event (append-only), stamped with the key's name
        --> detection rules  -> alerts   (attacks)
        --> posture rules    -> findings (misconfigurations: open / resolved)
        --> notify: instant for high/critical, the rest in the daily digest

Run it (from the project root):
    uvicorn collector.main:app --port 8000
"""
import asyncio
import hmac
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from . import config, db
from .alerting.notifier import notify_alert, notify_finding
from .detections.engine import run_detections, run_posture
from .digest import send_digest
from .models import IngestBatch


async def _digest_scheduler() -> None:
    """Send the digest once a day at DIGEST_HOUR_UTC."""
    last_sent = None
    while True:
        now = datetime.now(timezone.utc)
        if now.hour == config.DIGEST_HOUR_UTC and last_sent != now.date():
            last_sent = now.date()
            try:
                await asyncio.to_thread(send_digest)
            except Exception as exc:
                print(f"[digest] failed: {exc}", flush=True)
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    problems = config.config_problems()
    if problems:
        # Secure by default: refuse to run rather than run unprotected.
        raise RuntimeError("Refusing to start: " + "; ".join(problems))
    db.init_db()
    task = None
    if config.DIGEST_HOUR_UTC is not None:
        task = asyncio.create_task(_digest_scheduler())
    yield
    if task:
        task.cancel()


# The interactive API docs map every endpoint for anyone who can reach the
# port, so they are off unless SM_DEBUG=1 (THREAT_MODEL.md TM-12).
_docs = {} if config.DEBUG else {"docs_url": None, "redoc_url": None, "openapi_url": None}
app = FastAPI(title="Security Monitor Collector", version="0.3.0", lifespan=lifespan, **_docs)


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    """Refuse oversized uploads before reading them (THREAT_MODEL.md TM-15).
    Requiring Content-Length means a chunked upload can't sneak past the cap."""
    if request.method == "POST":
        length = request.headers.get("content-length")
        if length is None or not length.isdigit():
            return JSONResponse({"detail": "Content-Length required"}, status_code=411)
        if int(length) > config.MAX_BODY_BYTES:
            return JSONResponse({"detail": "request body too large"}, status_code=413)
    return await call_next(request)


class _RateLimiter:
    """Events per key per minute (fixed window). In memory: a restart resets
    it, which is fine - it is a flood guard, not an accounting system."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, tuple[int, int]] = {}

    def allow(self, source: str, n: int) -> bool:
        minute = int(time.time() // 60)
        with self._lock:
            start, used = self._windows.get(source, (minute, 0))
            if start != minute:
                start, used = minute, 0
            if used + n > config.MAX_EVENTS_PER_MINUTE:
                return False
            self._windows[source] = (start, used + n)
            return True


rate_limiter = _RateLimiter()


def require_api_key(x_api_key: str = Header(default="")) -> str:
    """Accept any configured per-source key; return that source's name.

    hmac.compare_digest takes the same time whether the first or the last
    character is wrong, so an attacker can't guess a key one character at a
    time by measuring response times (a "timing attack"). We also check every
    key rather than stopping at the first match, for the same reason.
    """
    matched: Optional[str] = None
    for name, key in config.API_KEYS.items():
        if hmac.compare_digest(x_api_key.encode(), key.encode()):
            matched = name
    if matched is None:
        raise HTTPException(status_code=401, detail="invalid or missing API key")
    return matched


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/ingest")
def ingest(batch: IngestBatch, source: str = Depends(require_api_key)) -> dict:
    # Check the WHOLE batch before storing any of it: a key may only send the
    # event types of the source it belongs to (THREAT_MODEL.md TM-01/TM-04).
    refused = sorted({e.event_type for e in batch.events if not config.may_send(source, e.event_type)})
    if refused:
        print(f"[ingest] REFUSED key '{source}' sending {refused}", flush=True)
        raise HTTPException(
            status_code=403,
            detail=f"key '{source}' may not send event type(s): {', '.join(refused)}",
        )
    if not rate_limiter.allow(source, len(batch.events)):
        raise HTTPException(status_code=429, detail="too many events this minute for this key")

    alerts, changes = [], []
    with db.connect() as conn:
        for event in batch.events:
            event_id = db.insert_event(conn, event, ingest_source=source)
            # The row we just inserted is visible to the rules' queries on this
            # same connection, so the current event counts toward thresholds.
            for alert in run_detections(event, conn):
                db.insert_alert(
                    conn, alert.rule_id, alert.technique, alert.severity,
                    alert.title, alert.detail, alert.entity, alert.fix,
                )
                alerts.append(alert)
            changes.extend(run_posture(event, conn, source=source, event_id=event_id))
    # Notify only after the commit: a slow or failing Slack/email must never
    # lose or roll back the evidence.
    for alert in alerts:
        notify_alert(alert)
    for change in changes:
        notify_finding(change)
    return {
        "stored": len(batch.events),
        "alerts": len(alerts),
        "findings_opened": sum(c.kind == "opened" for c in changes),
        "findings_resolved": sum(c.kind == "resolved" for c in changes),
    }


@app.get("/findings")
def findings(
    status: str = Query("open", pattern="^(open|resolved|all)$"),
    _source: str = Depends(require_api_key),
) -> list[dict]:
    """Current findings, worst first. Authenticated: the list of what's wrong
    with your systems is exactly what an attacker would like to read."""
    with db.connect() as conn:
        return db.list_findings(conn, None if status == "all" else status)
