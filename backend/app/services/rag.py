"""RAG knowledge base service with document parsing, chunking, and vector retrieval.

Supports:
- File types: TXT, Markdown (.md), PDF (.pdf via pypdf)
- Embedding backends:
  - 'tfidf_local' (default): Lightweight scikit-learn TF-IDF cosine similarity index (fast, zero GPU, tiny RAM footprint for 8GB laptops)
  - 'sentence_transformers': Optional dense embeddings via sentence-transformers (+ optional FAISS) when installed
Always transparently reports which embedding backend produced retrieval scores.
"""
import hashlib
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import numpy as np
from pypdf import PdfReader
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.db.models import KnowledgeChunk, KnowledgeDocument

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {".txt", ".md", ".markdown", ".pdf"}

_st_model_cache = None
_st_load_failed = False


def resolve_embedding_backend() -> str:
    global _st_load_failed
    settings = get_settings()
    requested = settings.EMBEDDING_BACKEND.lower().strip()
    if requested == "tfidf_local":
        return "tfidf_local"
    if requested in ("sentence_transformers", "auto") and not _st_load_failed:
        try:
            import sentence_transformers  # noqa: F401
            return "sentence_transformers"
        except ImportError:
            _st_load_failed = True
            return "tfidf_local"
    return "tfidf_local"


def _get_st_model():
    global _st_model_cache, _st_load_failed
    if _st_model_cache is not None:
        return _st_model_cache
    if _st_load_failed:
        return None
    try:
        from sentence_transformers import SentenceTransformer
        settings = get_settings()
        _st_model_cache = SentenceTransformer(settings.EMBEDDING_MODEL)
        return _st_model_cache
    except Exception as exc:
        logger.warning("Falling back to tfidf_local embeddings: %s", exc)
        _st_load_failed = True
        return None


def extract_text_from_file(file_path: Path, suffix: str) -> str:
    ext = suffix.lower()
    if ext in (".txt", ".md", ".markdown"):
        return file_path.read_text(encoding="utf-8", errors="replace")
    if ext == ".pdf":
        reader = PdfReader(str(file_path))
        pages = []
        for idx, page in enumerate(reader.pages):
            txt = page.extract_text() or ""
            if txt.strip():
                pages.append(f"[Page {idx + 1}]\n{txt.strip()}")
        return "\n\n".join(pages)
    raise ValueError(f"Unsupported file type: {ext}. Allowed: TXT, MD, PDF.")


def chunk_text(text: str, chunk_size: int = 750, overlap: int = 120) -> List[Dict[str, Any]]:
    """Split text into section-aware overlapping chunks preserving markdown headings."""
    cleaned = re.sub(r"\r\n", "\n", text).strip()
    if not cleaned:
        return []

    sections: List[Tuple[str, str]] = []
    current_title = "Overview"
    current_lines: List[str] = []

    for line in cleaned.split("\n"):
        heading = re.match(r"^(#{1,4})\s+(.*)$", line.strip())
        if heading:
            if current_lines:
                body = "\n".join(current_lines).strip()
                if body:
                    sections.append((current_title, body))
                current_lines = []
            current_title = heading.group(2).strip()[:200]
        else:
            current_lines.append(line)
    if current_lines:
        body = "\n".join(current_lines).strip()
        if body:
            sections.append((current_title, body))

    if not sections:
        sections = [("Document", cleaned)]

    chunks: List[Dict[str, Any]] = []
    idx = 0
    for title, body in sections:
        if len(body) <= chunk_size:
            chunks.append(
                {
                    "chunk_index": idx,
                    "section_title": title,
                    "content": body,
                    "token_estimate": max(1, len(body.split())),
                }
            )
            idx += 1
        else:
            start = 0
            while start < len(body):
                end = min(len(body), start + chunk_size)
                # Try breaking on whitespace
                if end < len(body):
                    ws = body.rfind(" ", start + chunk_size // 2, end)
                    if ws != -1:
                        end = ws
                piece = body[start:end].strip()
                if piece:
                    chunks.append(
                        {
                            "chunk_index": idx,
                            "section_title": title,
                            "content": piece,
                            "token_estimate": max(1, len(piece.split())),
                        }
                    )
                    idx += 1
                if end >= len(body):
                    break
                start = max(start + 1, end - overlap)
    return chunks


def ingest_knowledge_document(
    db: Session,
    title: str,
    filename: str,
    content_bytes: bytes,
    category: str = "playbook",
    uploaded_by: Optional[str] = None,
) -> KnowledgeDocument:
    settings = get_settings()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file type '{ext}'. Allowed: .txt, .md, .pdf")

    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(content_bytes) > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.")

    content_hash = hashlib.sha256(content_bytes).hexdigest()
    existing = db.query(KnowledgeDocument).filter(KnowledgeDocument.content_hash == content_hash).first()
    if existing:
        return existing

    storage_dir = Path(settings.UPLOAD_DIR)
    storage_dir.mkdir(parents=True, exist_ok=True)
    stored_path = storage_dir / f"{content_hash[:12]}_{safe_name}"
    stored_path.write_bytes(content_bytes)

    extracted = extract_text_from_file(stored_path, ext)
    if not extracted.strip():
        stored_path.unlink(missing_ok=True)
        raise ValueError("No readable text could be extracted from the uploaded document.")

    chunks = chunk_text(extracted)
    backend = resolve_embedding_backend()

    doc = KnowledgeDocument(
        title=title.strip() or safe_name,
        filename=safe_name,
        file_type=ext.lstrip("."),
        category=category or "playbook",
        content_hash=content_hash,
        char_count=len(extracted),
        chunk_count=len(chunks),
        embedding_backend=backend,
        uploaded_by=uploaded_by,
        storage_path=str(stored_path),
    )
    db.add(doc)
    db.flush()

    for ch in chunks:
        db.add(
            KnowledgeChunk(
                document_id=doc.id,
                chunk_index=ch["chunk_index"],
                section_title=ch["section_title"],
                content=ch["content"],
                token_estimate=ch["token_estimate"],
            )
        )
    db.commit()
    db.refresh(doc)
    return doc


def search_knowledge(
    db: Session,
    query: str,
    top_k: int = 5,
    category: Optional[str] = None,
) -> Dict[str, Any]:
    q = db.query(KnowledgeChunk, KnowledgeDocument).join(
        KnowledgeDocument, KnowledgeChunk.document_id == KnowledgeDocument.id
    )
    if category:
        q = q.filter(KnowledgeDocument.category == category)
    rows = q.all()

    backend = resolve_embedding_backend()
    if not rows:
        return {
            "query": query,
            "embedding_backend": backend,
            "total_chunks_indexed": 0,
            "results": [],
        }

    corpus = [f"{doc.title} {ch.section_title or ''} {ch.content}" for ch, doc in rows]
    scores: np.ndarray

    if backend == "sentence_transformers":
        model = _get_st_model()
        if model is not None:
            corpus_emb = model.encode(corpus, normalize_embeddings=True)
            query_emb = model.encode([query], normalize_embeddings=True)
            scores = np.dot(corpus_emb, query_emb[0])
        else:
            backend = "tfidf_local"
            scores = _tfidf_scores(corpus, query)
    else:
        scores = _tfidf_scores(corpus, query)

    ranked_indices = np.argsort(scores)[::-1][:top_k]
    results = []
    for idx in ranked_indices:
        score = float(scores[idx])
        if score <= 0.01:
            continue
        ch, doc = rows[idx]
        excerpt = ch.content[:480] + ("..." if len(ch.content) > 480 else "")
        results.append(
            {
                "chunk_id": ch.id,
                "document_id": doc.id,
                "document_title": doc.title,
                "filename": doc.filename,
                "category": doc.category,
                "section_title": ch.section_title,
                "excerpt": excerpt,
                "score": round(score, 4),
                "embedding_backend": backend,
            }
        )

    return {
        "query": query,
        "embedding_backend": backend,
        "total_chunks_indexed": len(rows),
        "results": results,
    }


def _tfidf_scores(corpus: List[str], query: str) -> np.ndarray:
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True,
        max_features=8000,
    )
    matrix = vectorizer.fit_transform(corpus)
    q_vec = vectorizer.transform([query])
    return cosine_similarity(q_vec, matrix).flatten()
