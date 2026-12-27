from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from app import __version__
from app.core.config import get_settings
from app.db.base import get_db
from app.services.rag import resolve_embedding_backend

router = APIRouter(tags=["System Health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    settings = get_settings()
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    return {
        "status": "healthy" if db_ok else "degraded",
        "service": settings.APP_NAME,
        "version": __version__,
        "environment": settings.APP_ENV,
        "database": "connected" if db_ok else "error",
        "llm_configured": settings.is_llm_configured,
        "llm_provider": settings.LLM_PROVIDER,
        "embedding_backend": resolve_embedding_backend(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
