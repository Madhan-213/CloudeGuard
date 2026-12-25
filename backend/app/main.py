"""CloudGuard FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from sqlalchemy import func, select

from app.api.limiter import limiter
from app.api.routes_aws import router as aws_router
from app.api.routes_findings import router as findings_router
from app.api.routes_scans import router as scans_router
from app.config import get_settings
from app.models.base import SessionLocal, init_db
from app.models.scan import Scan
from app.schemas.scan import CreateScanRequest
from app.services.scan_manager import scan_manager
from app.utils.logging import configure_logging, redact_secrets


logger = logging.getLogger(__name__)


def _seed_initial_demo_scan_if_empty() -> None:
    """Seed one clearly-labelled simulated demo scan on a brand-new database."""
    db = SessionLocal()
    try:
        count = db.scalar(select(func.count(Scan.id))) or 0
        if count == 0:
            logger.info("Empty database detected — running initial simulated demo scan.")
            scan_manager.run_sync(
                CreateScanRequest(
                    mode="demo",
                    regions=["us-east-1", "us-west-2", "ap-south-1"],
                ),
                db,
            )
    except Exception as exc:
        logger.warning("Could not seed initial demo scan: %s", redact_secrets(str(exc)))
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    init_db()
    if settings.env.lower() != "test":
        _seed_initial_demo_scan_if_empty()
    logger.info("CloudGuard v%s started (env=%s, auth=%s)", settings.app_version, settings.env, settings.auth_enabled)
    yield
    logger.info("CloudGuard shutting down.")


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="CloudGuard — AWS Security Configuration & IAM Auditor API",
        version=settings.app_version,
        description=(
            "Production-oriented, read-only AWS cloud security auditing API covering S3, EC2, "
            "IAM, CloudTrail, GuardDuty, AWS Config, Security Hub, RDS, and KMS."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # Rate Limiting
    app.state.limiter = limiter
    app.add_middleware(SlowAPIMiddleware)

    # Restricted CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        expose_headers=["Content-Disposition"],
    )

    # Security Headers Middleware
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Structured Exception Handlers
    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(_request: Request, _exc: RateLimitExceeded):
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"error": "rate_limit_exceeded", "detail": "Too many requests. Please slow down and try again."},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": "validation_error",
                "detail": "Request validation failed.",
                "errors": [
                    {"loc": list(err.get("loc", [])), "msg": err.get("msg", "")}
                    for err in exc.errors()
                ],
            },
        )

    @app.exception_handler(Exception)
    async def global_exception_handler(_request: Request, exc: Exception):
        logger.error("Unhandled exception: %s", redact_secrets(str(exc)))
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "internal_server_error", "detail": "An unexpected internal error occurred."},
        )

    app.include_router(aws_router)
    app.include_router(scans_router)
    app.include_router(findings_router)
    return app


app = create_app()
