"""Vendor-neutral parser plugin registry and storage adapter status endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.collector.registry import default_registry
from app.db.models import User
from app.db.storage_adapters import get_storage_adapter
from app.security.auth import require_roles

router = APIRouter(prefix="/api/v1/registry", tags=["registry"])

READ_ROLES = ("ADMIN", "RESPONDER", "ANALYST", "AUDITOR")


@router.get("/parsers")
def list_parsers(_user: User = Depends(require_roles(READ_ROLES))):
    parsers = default_registry.list_parsers()
    return {
        "parsers": parsers,
        "count": len(parsers),
        "storage_adapter": get_storage_adapter().health(),
        "extension_guide": "Add a new vendor parser by subclassing BaseParser in backend/app/collector/parsers/ and calling default_registry.register(MyParser()).",
    }
