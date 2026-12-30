"""Strict Pydantic v2 request/response schemas."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(StrictModel):
    username: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._@-]+$")
    password: str = Field(..., min_length=4, max_length=128)


class UserPublic(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str


class LoginResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    expires_in_minutes: int


class CollectorIngestRequest(StrictModel):
    source_type: str = Field(..., min_length=2, max_length=64)
    payload: Dict[str, Any] = Field(default_factory=dict)
    raw_line: str = Field(default="", max_length=16384)
    device_hint: Optional[str] = Field(default=None, max_length=64)
    received_at: Optional[str] = Field(default=None, max_length=64)


class TicketCreateRequest(StrictModel):
    ticket_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Z0-9-]+$")
    title: str = Field(..., min_length=3, max_length=200)
    device_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9-]+$")
    actor_id: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    team: str = Field(default="netops", min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    allowed_scopes: List[str] = Field(..., min_length=1, max_length=20)
    window_start: str = Field(..., min_length=10, max_length=64)
    window_end: str = Field(..., min_length=10, max_length=64)
    description: str = Field(default="", max_length=500)

    @field_validator("title", "description")
    @classmethod
    def reject_html_markup(cls, value: str) -> str:
        if "<" in value or ">" in value:
            raise ValueError("HTML/script angle brackets are not permitted")
        if any(ord(ch) < 32 and ch not in {"\n", "\r", "\t"} for ch in value):
            raise ValueError("Control characters are not permitted")
        return value


class ExecuteActionRequest(StrictModel):
    incident_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Z0-9a-z-]+$")
    action_type: Literal[
        "ROLLBACK_CONFIG",
        "CLOSE_ROGUE_TUNNEL",
        "TERMINATE_ADMIN_SESSION",
        "REVERT_ROUTE_UPDATE",
    ]
    params: Dict[str, Any] = Field(default_factory=dict)


class LofoRunRequest(StrictModel):
    trials_per_scenario: int = Field(default=5, ge=2, le=12)
    seed: int = Field(default=42, ge=1, le=999999)


class DatasetReplayRequest(StrictModel):
    dataset_id: Literal[
        "CIC-IDS2017",
        "CSE-CIC-IDS2018",
        "UNSW-NB15",
        "NFv2",
        "LANL",
        "RIPE-RIS",
    ]


class AuditTamperTestRequest(StrictModel):
    target_id: Optional[int] = Field(default=None, ge=1)
