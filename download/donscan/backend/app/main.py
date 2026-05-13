"""
DonScan — FastAPI Application Entry Point

Initializes the FastAPI application with all routers, middleware,
and lifecycle events.

Built by Cysec Don | cysecdon@gmail.com
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.core.middleware import AuditLoggingMiddleware, SecurityHeadersMiddleware
from app.api.v1.router import api_router

logger = logging.getLogger(__name__)

BANNER = r"""
  ____                        ____
 |  _ \  ___  _ __  ___ _ __ / ___|___  _ __ ___
 | | | |/ _ \| '_ \/ __| '_ \ |   / _ \| '__/ _ \
 | |_| | (_) | | | \__ \ |_) | |__| (_) | | |  __/
 |____/ \___/|_| |_|___/ .__/ \____\___/|_|  \___|
                        |_|
  Intelligent Vulnerability Discovery Platform
  Built by {creator} | {contact}
  Version {version}
""".format(
    creator=settings.APP_CREATOR,
    contact=settings.APP_CONTACT,
    version=settings.APP_VERSION,
)


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Application lifespan: startup and shutdown events."""
    # ── Startup ──────────────────────────────────────────────────
    print(BANNER)

    # Initialize database
    from app.core.database import init_db
    await init_db()
    logger.info("Database connection initialized")

    # Initialize Redis
    from app.core.redis import init_redis
    await init_redis()
    logger.info("Redis connection initialized")

    logger.info("DonScan backend started successfully")
    yield

    # ── Shutdown ─────────────────────────────────────────────────
    from app.core.redis import close_redis
    await close_redis()
    from app.core.database import close_db
    await close_db()
    logger.info("DonScan backend shut down")


def create_application() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    application = FastAPI(
        title=settings.APP_NAME,
        description=settings.APP_DESCRIPTION,
        version=settings.APP_VERSION,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    # ── Middleware ────────────────────────────────────────────────
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(AuditLoggingMiddleware)
    application.add_middleware(SecurityHeadersMiddleware)

    # ── Routers ──────────────────────────────────────────────────
    application.include_router(api_router, prefix="/api/v1")

    return application


app = create_application()
