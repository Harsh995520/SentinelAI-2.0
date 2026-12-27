"""Main FastAPI application entry point for SentinelAI 2.0."""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app import __version__
from app.api import (
    analytics,
    audit,
    auth,
    events,
    health,
    incidents,
    investigations,
    knowledge,
    mitre,
    responses,
    settings as settings_router,
)
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.rate_limit import RateLimitMiddleware
from app.db.base import Base, SessionLocal, engine
from app.db.seed import run_seed
from app.services.ws_manager import ws_manager

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = get_settings()
    configure_logging(debug=cfg.DEBUG)
    logger.info("Starting %s v%s (env=%s)", cfg.APP_NAME, __version__, cfg.APP_ENV)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        run_seed(db)
    except Exception:
        logger.exception("Error during startup database seeding")
    finally:
        db.close()
    yield
    logger.info("Shutting down %s", cfg.APP_NAME)


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title="SentinelAI 2.0 API",
        description="Enterprise AI-Powered Security Operations Center (SOC) Platform",
        version=__version__,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(
        RateLimitMiddleware,
        max_requests=cfg.RATE_LIMIT_REQUESTS,
        window_seconds=cfg.RATE_LIMIT_WINDOW_SECONDS,
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        logger.exception("Unhandled server exception: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal server error occurred. Please check server logs."},
        )

    @app.get("/")
    def root():
        return {
            "service": cfg.APP_NAME,
            "version": __version__,
            "docs": "/docs",
            "health": "/api/v1/health",
        }

    api_prefix = "/api/v1"
    app.include_router(health.router, prefix=api_prefix)
    app.include_router(health.router)
    app.include_router(auth.router, prefix=api_prefix)
    app.include_router(events.router, prefix=api_prefix)
    app.include_router(incidents.router, prefix=api_prefix)
    app.include_router(investigations.router, prefix=api_prefix)
    app.include_router(knowledge.router, prefix=api_prefix)
    app.include_router(mitre.router, prefix=api_prefix)
    app.include_router(responses.router, prefix=api_prefix)
    app.include_router(audit.router, prefix=api_prefix)
    app.include_router(analytics.router, prefix=api_prefix)
    app.include_router(settings_router.router, prefix=api_prefix)

    @app.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket):
        await ws_manager.connect(websocket)
        try:
            while True:
                data = await websocket.receive_text()
                if data == "ping":
                    await websocket.send_text('{"type":"pong"}')
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)
        except Exception:
            ws_manager.disconnect(websocket)

    return app


app = create_app()
