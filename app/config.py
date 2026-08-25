"""
Configuration for the file storage service, loaded from environment
variables (and a local .env during development). See .env.example.
"""
from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Internal auth - this service should only ever be reached through the
    # security gateway, never exposed directly. See README "Wiring it up".
    internal_service_token: str = "change-me-to-a-long-random-secret"

    # Storage
    storage_dir: str = "data/files"
    db_path: str = "data/file_service.db"

    # Per-category size caps (bytes)
    max_image_bytes: int = 25 * 1024 * 1024
    max_document_bytes: int = 50 * 1024 * 1024
    max_video_bytes: int = 2 * 1024 * 1024 * 1024
    max_other_bytes: int = 25 * 1024 * 1024

    upload_chunk_size_bytes: int = 1024 * 1024


settings = Settings()
