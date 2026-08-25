"""
File Storage Service
=====================
A standalone service for storing user-uploaded files - images, videos, and
office documents (Word/Excel/PowerPoint/PDF/etc). It's designed to sit
BEHIND the Smart Cloud Security Gateway: end users never call this service
directly, they call the gateway, which authenticates them, screens their
traffic for DoS/DDoS behavior, and only then forwards clean requests here.

Run with: uvicorn app.main:app --host 0.0.0.0 --port 9100
See README.md for the full API reference and how to wire it to the gateway.
"""
from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, JSONResponse

from . import db
from .config import settings
from .security import require_internal_token
from .storage import StorageLimitExceeded, get_storage
from .validators import UnsupportedFileType, classify, sniff_mismatch

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("file_service")

app = FastAPI(
    title="File Storage Service",
    description="Stores images, videos, and documents uploaded through the security gateway.",
    version="1.0.0",
)

# Every route below requires X-Internal-Service-Token. /health (registered
# directly on `app`, not this router) is the one deliberate exception, so
# an infra load balancer can probe liveness without the token.
router = APIRouter(dependencies=[Depends(require_internal_token)])


@app.on_event("startup")
async def on_startup() -> None:
    db.init_db()
    get_storage()
    logger.info("File storage service ready. storage_dir=%s db_path=%s", settings.storage_dir, settings.db_path)


def _row_to_dict(row) -> dict:
    return {
        "id": row["id"],
        "filename": row["original_filename"],
        "category": row["category"],
        "content_type": row["content_type"],
        "size_bytes": row["size_bytes"],
        "sha256": row["sha256"],
        "uploaded_by": row["uploaded_by"],
        "uploaded_at": row["uploaded_at"],
    }


@app.get("/health")
def health():
    # Deliberately unauthenticated (registered on `app`, not `router`) so
    # an infra load balancer / orchestrator can health-check this service
    # without needing the internal token.
    return {"status": "ok"}


@router.post("/files")
async def upload_file(
    file: UploadFile = File(...),
    x_gateway_client_owner: Optional[str] = Header(default=None),
    x_gateway_client_id: Optional[str] = Header(default=None),
):
    """Uploads one file. The gateway forwards X-Gateway-Client-Id /
    X-Gateway-Client-Owner (set from the caller's API key) so uploads are
    attributed to whoever made the request, without this service ever
    seeing the caller's actual API key."""
    if not file.filename:
        raise HTTPException(status_code=422, detail="no filename provided")

    try:
        classification = classify(file.filename, file.content_type)
    except UnsupportedFileType as exc:
        raise HTTPException(status_code=415, detail=str(exc)) from exc

    storage = get_storage()
    try:
        storage_key, size_bytes, sha256 = await storage.save(
            file, classification.category, classification.extension, classification.max_bytes
        )
    except StorageLimitExceeded as exc:
        raise HTTPException(
            status_code=413,
            detail=f"file exceeds the {exc.max_bytes}-byte limit for category '{classification.category}'",
        ) from exc

    mismatch = sniff_mismatch(storage.path_for(storage_key), classification.category)
    if mismatch:
        storage.delete(storage_key)
        logger.warning("rejected upload from %s: %s", x_gateway_client_owner, mismatch)
        raise HTTPException(status_code=415, detail=f"file content does not match its declared type: {mismatch}")

    file_id = db.insert_file(
        original_filename=file.filename,
        storage_key=storage_key,
        category=classification.category,
        content_type=file.content_type,
        size_bytes=size_bytes,
        sha256=sha256,
        uploaded_by=x_gateway_client_owner,
        uploaded_by_key_id=x_gateway_client_id,
    )
    logger.info("stored file %s (%s, %d bytes) for %s", file_id, classification.category, size_bytes, x_gateway_client_owner)

    row = db.get_file(file_id)
    return JSONResponse(status_code=201, content=_row_to_dict(row))


@router.get("/files")
def list_files(
    owner: Optional[str] = Query(default=None, description="Filter to files uploaded by this owner"),
    category: Optional[str] = Query(default=None, description="Filter to 'image', 'video', or 'document'"),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
):
    rows = db.list_files(owner=owner, category=category, limit=limit, offset=offset)
    return [_row_to_dict(r) for r in rows]


@router.get("/files/{file_id}/meta")
def get_file_meta(file_id: str):
    row = db.get_file(file_id)
    if row is None:
        raise HTTPException(status_code=404, detail="file not found")
    return _row_to_dict(row)


@router.get("/files/{file_id}")
def download_file(file_id: str):
    row = db.get_file(file_id)
    if row is None:
        raise HTTPException(status_code=404, detail="file not found")
    storage = get_storage()
    path = storage.path_for(row["storage_key"])
    # FileResponse supports HTTP Range requests out of the box, which
    # matters for video playback (seeking) and resumable downloads.
    return FileResponse(
        path=path,
        media_type=row["content_type"] or "application/octet-stream",
        filename=row["original_filename"],
    )


@router.delete("/files/{file_id}")
def delete_file(file_id: str):
    row = db.get_file(file_id)
    if row is None:
        raise HTTPException(status_code=404, detail="file not found")
    ok = db.soft_delete_file(file_id)
    if not ok:
        raise HTTPException(status_code=404, detail="file not found")
    get_storage().delete(row["storage_key"])
    return {"deleted": file_id}


@router.get("/stats")
def stats():
    return db.stats_summary()


app.include_router(router)
