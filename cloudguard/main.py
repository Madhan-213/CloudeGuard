"""FastAPI routes for a single-user, local audit dashboard."""
import json
import os
import sqlite3
from contextlib import closing
from importlib.util import find_spec
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, ConfigDict
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .checks import evaluate
from .demo import sample

ROOT = Path(__file__).resolve().parent
DATA = ROOT.parent / ".data"
REGION = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "ap-south-1"
LIVE = os.getenv("CLOUDGUARD_LIVE") == "1"
SDK = find_spec("boto3") is not None
templates = Environment(loader=FileSystemLoader(ROOT), autoescape=True)
app = FastAPI(title="CloudGuard", version="1.0.0")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
scan_lock = Lock()


class Scan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["demo", "aws"] = "demo"


def database():
    DATA.mkdir(exist_ok=True)
    db = sqlite3.connect(DATA / "history.sqlite3")
    db.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, report TEXT NOT NULL)")
    return db


def save(report):
    with closing(database()) as db, db:
        db.execute("INSERT INTO scans VALUES (?, ?)", (report["id"], json.dumps(report)))


def get_report(scan_id):
    with closing(database()) as db:
        row = db.execute("SELECT report FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Audit not found.")
    return json.loads(row[0])


@app.middleware("http")
async def local_access(request: Request, call_next):
    if request.method == "POST":
        origin = request.headers.get("origin")
        if (origin and origin != str(request.base_url).rstrip("/")) or (
            request.headers.get("content-type", "").split(";")[0].lower() != "application/json"
        ):
            return Response("Send same-origin JSON.", status_code=403)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(ROOT / "static/index.html")


@app.get("/api/scans")
def history():
    with closing(database()) as db:
        scans = []
        for (raw,) in db.execute("SELECT report FROM scans ORDER BY rowid DESC"):
            report = json.loads(raw)
            report.pop("findings")
            scans.append(report)
    return dict(scans=scans, live_enabled=LIVE, sdk_installed=SDK, region=REGION)


@app.post("/api/scans", status_code=201)
def scan(options: Scan):
    if not scan_lock.acquire(blocking=False):
        raise HTTPException(409, "An audit is running. Wait for it to finish and refresh the page.")
    try:
        if options.mode == "demo":
            inventory = sample()
        else:
            if not (LIVE and SDK):
                raise HTTPException(403, "Install Boto3 and start CloudGuard in live mode.")
            from .aws import Collector, ERRORS, error_code
            try:
                inventory = Collector(REGION).collect()
            except ERRORS as exc:
                raise HTTPException(502, f"AWS connection failed ({error_code(exc)}). Check your region, profile and sign-in.") from exc
        report = evaluate(inventory, options.mode)
        save(report)
        return report
    finally:
        scan_lock.release()


@app.get("/api/scans/{scan_id}")
def detail(scan_id: str):
    return get_report(scan_id)


@app.get("/api/scans/{scan_id}/report/{format}")
def download(scan_id: str, format: Literal["json", "html"]):
    report = get_report(scan_id)
    filename = f"cloudguard-{report['mode']}-{report['id'][:8]}.{format}"
    mime = "application/json" if format == "json" else "text/html"
    return Response(render(report, format), media_type=mime,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def render(report, format):
    if format == "json":
        return json.dumps(report, indent=2)
    return templates.get_template("report.html").render(r=report)
