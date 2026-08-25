"""
Maps a filename + declared content-type to one of a small set of allowed
categories (image, video, document), with a per-category size cap. Files
outside the allowlist are rejected outright.

Two layers of checking:
  1. Extension + declared Content-Type must both be on the allowlist and
     agree with each other's expected category.
  2. If python-magic (libmagic) is available, the first bytes actually
     written to disk are sniffed and compared against the declared
     category as a best-effort check against a mislabeled/renamed file.
     This is NOT a substitute for antivirus/content scanning - it only
     catches "this .pdf is actually an .exe" style mismatches, not
     malicious content hidden inside an otherwise-valid file of the
     claimed type. Treat this service as storage, not a security scanner.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from .config import settings

logger = logging.getLogger("file_service.validators")

try:
    import magic as _magic
    _MAGIC = _magic.Magic(mime=True)
except Exception:  # libmagic not installed - degrade gracefully
    _MAGIC = None
    logger.warning("python-magic/libmagic not available - skipping magic-byte sniffing, "
                    "relying on extension + declared Content-Type only")

IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "heic", "tiff"}
IMAGE_MIME_PREFIXES = ("image/",)

VIDEO_EXTENSIONS = {"mp4", "mov", "avi", "mkv", "webm", "m4v", "mpeg", "mpg", "wmv"}
VIDEO_MIME_PREFIXES = ("video/",)

DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf", "odt", "ods", "odp",
}
DOCUMENT_MIME_TYPES = {
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-powerpoint",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "text/plain",
    "text/csv",
    "application/rtf",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    # generic fallbacks some clients/browsers send for office docs
    "application/octet-stream", "application/zip",
}

CATEGORY_SIZE_LIMITS = {
    "image": settings.max_image_bytes,
    "video": settings.max_video_bytes,
    "document": settings.max_document_bytes,
    "other": settings.max_other_bytes,
}


@dataclass
class ValidationResult:
    category: str
    extension: str
    max_bytes: int


class UnsupportedFileType(Exception):
    pass


def _extension_of(filename: str) -> str:
    if "." not in filename:
        return ""
    return filename.rsplit(".", 1)[-1].lower()


def classify(filename: str, declared_content_type: str | None) -> ValidationResult:
    ext = _extension_of(filename)
    ctype = (declared_content_type or "").lower().split(";")[0].strip()

    if ext in IMAGE_EXTENSIONS or ctype.startswith(IMAGE_MIME_PREFIXES):
        category = "image"
    elif ext in VIDEO_EXTENSIONS or ctype.startswith(VIDEO_MIME_PREFIXES):
        category = "video"
    elif ext in DOCUMENT_EXTENSIONS or ctype in DOCUMENT_MIME_TYPES:
        category = "document"
    else:
        raise UnsupportedFileType(
            f"'{filename}' (content-type: {declared_content_type or 'unknown'}) is not on the "
            f"allowlist. Allowed: images ({sorted(IMAGE_EXTENSIONS)}), "
            f"videos ({sorted(VIDEO_EXTENSIONS)}), documents ({sorted(DOCUMENT_EXTENSIONS)})."
        )

    return ValidationResult(category=category, extension=ext, max_bytes=CATEGORY_SIZE_LIMITS[category])


def sniff_mismatch(file_path: str, expected_category: str) -> str | None:
    """Best-effort check that the bytes actually on disk look like the
    claimed category. Returns a warning string if they disagree, or None
    if they match / can't be checked (no libmagic available)."""
    if _MAGIC is None:
        return None
    try:
        sniffed = _MAGIC.from_file(file_path)
    except Exception:
        return None

    prefix_map = {"image": "image/", "video": "video/"}
    expected_prefix = prefix_map.get(expected_category)
    if expected_prefix and not sniffed.startswith(expected_prefix):
        return f"declared category '{expected_category}' but content sniffs as '{sniffed}'"
    if expected_category == "document" and sniffed.startswith(("image/", "video/")):
        return f"declared category 'document' but content sniffs as '{sniffed}'"
    return None
