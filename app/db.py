"""SQLite metadata store for uploaded files. Actual bytes live on disk
(see storage.py); this table is what makes them findable, listable, and
attributable to whoever uploaded them."""
from __future__ import annotations

import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from .config import settings

_SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    original_filename TEXT NOT NULL,
    storage_key TEXT NOT NULL,
    category TEXT NOT NULL,
    content_type TEXT,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    uploaded_by TEXT,
    uploaded_by_key_id TEXT,
    uploaded_at REAL NOT NULL,
    deleted_at REAL
);
CREATE INDEX IF NOT EXISTS idx_files_uploaded_by ON files(uploaded_by);
CREATE INDEX IF NOT EXISTS idx_files_category ON files(category);
CREATE INDEX IF NOT EXISTS idx_files_uploaded_at ON files(uploaded_at);
"""


def _connect() -> sqlite3.Connection:
    Path(settings.db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = _connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(_SCHEMA)


def insert_file(
    original_filename: str, storage_key: str, category: str, content_type: Optional[str],
    size_bytes: int, sha256: str, uploaded_by: Optional[str], uploaded_by_key_id: Optional[str],
) -> str:
    file_id = uuid.uuid4().hex
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO files (id, original_filename, storage_key, category, content_type,
                                   size_bytes, sha256, uploaded_by, uploaded_by_key_id, uploaded_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (file_id, original_filename, storage_key, category, content_type,
             size_bytes, sha256, uploaded_by, uploaded_by_key_id, time.time()),
        )
    return file_id


def get_file(file_id: str) -> Optional[sqlite3.Row]:
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM files WHERE id = ? AND deleted_at IS NULL", (file_id,)
        ).fetchone()


def list_files(
    owner: Optional[str] = None, category: Optional[str] = None,
    limit: int = 100, offset: int = 0,
) -> list[sqlite3.Row]:
    query = "SELECT * FROM files WHERE deleted_at IS NULL"
    params: list = []
    if owner:
        query += " AND uploaded_by = ?"
        params.append(owner)
    if category:
        query += " AND category = ?"
        params.append(category)
    query += " ORDER BY uploaded_at DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    with get_conn() as conn:
        return conn.execute(query, params).fetchall()


def soft_delete_file(file_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE files SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL",
            (time.time(), file_id),
        )
    return cur.rowcount > 0


def stats_summary() -> dict:
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) c, COALESCE(SUM(size_bytes),0) b FROM files WHERE deleted_at IS NULL").fetchone()
        by_category = conn.execute(
            "SELECT category, COUNT(*) c, COALESCE(SUM(size_bytes),0) b FROM files WHERE deleted_at IS NULL GROUP BY category"
        ).fetchall()
    return {
        "total_files": total["c"],
        "total_bytes": total["b"],
        "by_category": {r["category"]: {"count": r["c"], "bytes": r["b"]} for r in by_category},
    }
