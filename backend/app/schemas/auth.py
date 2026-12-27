from datetime import datetime
from typing import Annotated, Optional
from pydantic import AfterValidator, BaseModel, Field
import re


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _validate_soc_email(value: str) -> str:
    cleaned = value.strip().lower()
    if not _EMAIL_RE.match(cleaned) or len(cleaned) > 255:
        raise ValueError("Please provide a valid email address.")
    return cleaned


SocEmail = Annotated[str, AfterValidator(_validate_soc_email)]


class RoleOut(BaseModel):
    id: int
    name: str
    description: str

    model_config = {"from_attributes": True}


class UserCreate(BaseModel):
    email: SocEmail
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="analyst", pattern="^(analyst|viewer)$")


class UserLogin(BaseModel):
    email: SocEmail
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut
