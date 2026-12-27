from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class KnowledgeDocumentOut(BaseModel):
    id: str
    title: str
    filename: str
    file_type: str
    category: str
    content_hash: str
    char_count: int
    chunk_count: int
    embedding_backend: str
    created_at: datetime

    model_config = {"from_attributes": True}


class KnowledgeSearchRequest(BaseModel):
    query: str = Field(..., min_length=2, max_length=500)
    top_k: int = Field(default=5, ge=1, le=20)
    category: Optional[str] = None


class KnowledgeSearchHit(BaseModel):
    chunk_id: str
    document_id: str
    document_title: str
    filename: str
    category: str
    section_title: Optional[str] = None
    excerpt: str
    score: float
    embedding_backend: str


class KnowledgeSearchResponse(BaseModel):
    query: str
    embedding_backend: str
    total_chunks_indexed: int
    results: List[KnowledgeSearchHit]
