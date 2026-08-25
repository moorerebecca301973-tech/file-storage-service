"""
Storage backend abstraction. `LocalDiskStorage` is the only implementation
today (writes under STORAGE_DIR, organized by category/uuid), but every
call site in app/main.py goes through this interface - swapping in an S3
(or other object-store) backend later means writing one new class here,
not touching the API layer.
"""
from __future__ import annotations

import hashlib
import os
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import BinaryIO, Iterator

from fastapi import UploadFile

from .config import settings


class StorageLimitExceeded(Exception):
    def __init__(self, max_bytes: int):
        self.max_bytes = max_bytes
        super().__init__(f"upload exceeds the {max_bytes}-byte limit for this file category")


class StorageBackend(ABC):
    @abstractmethod
    async def save(self, upload: UploadFile, category: str, extension: str, max_bytes: int) -> tuple[str, int, str]:
        """Streams `upload` to storage. Returns (storage_key, size_bytes, sha256_hex).
        Raises StorageLimitExceeded if the stream exceeds max_bytes (partial
        writes are cleaned up before raising)."""

    @abstractmethod
    def open_for_read(self, storage_key: str) -> BinaryIO:
        ...

    @abstractmethod
    def delete(self, storage_key: str) -> None:
        ...

    @abstractmethod
    def path_for(self, storage_key: str) -> str:
        """Absolute filesystem path, for callers (e.g. magic-byte sniffing)
        that need direct file access. Not part of every possible backend's
        contract long-term, but fine while local disk is the only impl."""


class LocalDiskStorage(StorageBackend):
    def __init__(self, root_dir: str):
        self.root = Path(root_dir)
        self.root.mkdir(parents=True, exist_ok=True)

    def _key_for(self, category: str, extension: str) -> str:
        name = uuid.uuid4().hex
        suffix = f".{extension}" if extension else ""
        return f"{category}/{name}{suffix}"

    def path_for(self, storage_key: str) -> str:
        return str(self.root / storage_key)

    async def save(self, upload: UploadFile, category: str, extension: str, max_bytes: int) -> tuple[str, int, str]:
        key = self._key_for(category, extension)
        dest = self.root / key
        dest.parent.mkdir(parents=True, exist_ok=True)

        hasher = hashlib.sha256()
        total = 0
        chunk_size = settings.upload_chunk_size_bytes
        try:
            with open(dest, "wb") as f:
                while True:
                    chunk = await upload.read(chunk_size)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise StorageLimitExceeded(max_bytes)
                    hasher.update(chunk)
                    f.write(chunk)
        except StorageLimitExceeded:
            dest.unlink(missing_ok=True)
            raise
        except Exception:
            dest.unlink(missing_ok=True)
            raise

        return key, total, hasher.hexdigest()

    def open_for_read(self, storage_key: str) -> BinaryIO:
        return open(self.root / storage_key, "rb")

    def delete(self, storage_key: str) -> None:
        path = self.root / storage_key
        path.unlink(missing_ok=True)


_storage: StorageBackend | None = None


def get_storage() -> StorageBackend:
    global _storage
    if _storage is None:
        _storage = LocalDiskStorage(settings.storage_dir)
    return _storage
