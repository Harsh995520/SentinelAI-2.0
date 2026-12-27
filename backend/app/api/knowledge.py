from typing import List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session
from app.api.deps import get_current_user, require_roles
from app.db.base import get_db
from app.db.models import KnowledgeChunk, KnowledgeDocument, User
from app.schemas.knowledge import KnowledgeDocumentOut, KnowledgeSearchRequest, KnowledgeSearchResponse
from app.services.audit import write_audit_log
from app.services.rag import ingest_knowledge_document, search_knowledge

router = APIRouter(prefix="/knowledge", tags=["Knowledge Base & RAG"])


@router.get("/documents", response_model=List[KnowledgeDocumentOut])
def list_documents(
    category: Optional[str] = None,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(KnowledgeDocument)
    if category:
        q = q.filter(KnowledgeDocument.category == category)
    return q.order_by(KnowledgeDocument.created_at.desc()).all()


@router.post("/upload", response_model=KnowledgeDocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: Optional[str] = Form(default=None),
    category: str = Form(default="playbook"),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    try:
        doc = ingest_knowledge_document(
            db=db,
            title=title or file.filename or "Untitled Document",
            filename=file.filename or "document.txt",
            content_bytes=content,
            category=category,
            uploaded_by=user.id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    write_audit_log(
        db,
        action="knowledge.upload",
        resource_type="knowledge_document",
        resource_id=doc.id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details={"filename": doc.filename, "chunks": doc.chunk_count, "backend": doc.embedding_backend},
    )
    return doc


@router.delete("/documents/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    doc_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    doc = db.query(KnowledgeDocument).filter(KnowledgeDocument.id == doc_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Knowledge document not found.")
    db.delete(doc)
    db.commit()
    write_audit_log(
        db,
        action="knowledge.delete",
        resource_type="knowledge_document",
        resource_id=doc_id,
        user=user,
        ip_address=request.client.host if request.client else None,
        details={"filename": doc.filename},
    )
    return None


@router.post("/search", response_model=KnowledgeSearchResponse)
def semantic_search(
    payload: KnowledgeSearchRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    return KnowledgeSearchResponse(
        **search_knowledge(db, query=payload.query, top_k=payload.top_k, category=payload.category)
    )


@router.get("/stats")
def knowledge_stats(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    return {
        "document_count": db.query(KnowledgeDocument).count(),
        "chunk_count": db.query(KnowledgeChunk).count(),
    }
