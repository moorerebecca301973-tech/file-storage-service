# File Storage Service

A standalone service for storing user-uploaded files - images, videos, and
office documents (Word, Excel, PowerPoint, PDF, plain text/CSV, etc). It's
built to sit **behind the Smart Cloud Security Gateway**: end users never
call this service directly. They call the gateway, which authenticates
them and screens their traffic for DoS/DDoS behavior; only clean requests
get forwarded here.

```
 user → [Smart Cloud Security Gateway] → [File Storage Service] → local disk
          (auth, rate limit, ML)          (this project)
```

## What's in this package

```
app/
  main.py         FastAPI app: upload / download / list / meta / delete / stats
  storage.py       storage backend abstraction - LocalDiskStorage today,
                    swap in an S3 backend later without touching main.py
  validators.py     extension/mime allowlist -> category (image/video/document),
                     per-category size caps, best-effort magic-byte sniffing
  db.py             SQLite metadata store (filename, category, size, sha256,
                     uploader, timestamps)
  security.py       internal shared-token check
  config.py         settings, all overridable via .env
tests/
  smoke_test.py     end-to-end test of the service standalone
.env.example        every setting, documented
Dockerfile / docker-compose.yml
```

## Quick start (local, no Docker)

```bash
cd file_storage_service
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# set INTERNAL_SERVICE_TOKEN to a long random secret:
python3 -c "import secrets; print(secrets.token_urlsafe(48))"

uvicorn app.main:app --host 0.0.0.0 --port 9100
```

Try it directly (bypassing the gateway, for local testing only):

```bash
curl -X POST http://localhost:9100/files \
  -H "X-Internal-Service-Token: <your token>" \
  -F "file=@report.pdf;type=application/pdf"
# -> {"id": "...", "category": "document", "size_bytes": ..., "sha256": "...", ...}

curl http://localhost:9100/files/<id> \
  -H "X-Internal-Service-Token: <your token>" -o downloaded.pdf
```

## Quick start (Docker)

```bash
cp .env.example .env
docker compose up --build
```

## Wiring it up behind the gateway

In the **gateway's** `.env` (the `ddos_gateway` project):

```bash
BACKEND_URL=http://<this-service-host>:9100
BACKEND_INTERNAL_TOKEN=<same value as this service's INTERNAL_SERVICE_TOKEN>
```

That's it. The gateway now forwards every clean request here, attaching
`X-Internal-Service-Token` (proving the request actually came through the
gateway) and `X-Gateway-Client-Id` / `X-Gateway-Client-Owner` (identifying
which of the gateway's API-key holders made the call, without this service
ever seeing their actual API key). End users then just call the gateway
exactly as before - `POST /files`, `GET /files/{id}`, etc. - and it's this
service that ultimately handles them.

**This service should not be reachable from the public internet.** Put it
on a private network/VPC with only the gateway able to reach port 9100, or
at minimum keep `INTERNAL_SERVICE_TOKEN` secret - it's the only thing
stopping a request that bypasses the gateway entirely (see "Run the smoke
test" below, which verifies a request without the token is rejected).

## API reference

All routes below require `X-Internal-Service-Token: <INTERNAL_SERVICE_TOKEN>`
except `/health`.

| Method & path | What it does |
|---|---|
| `POST /files` | Upload one file (multipart form field `file`). Returns metadata incl. `id`. |
| `GET /files/{id}` | Download the file (supports HTTP Range requests - matters for video seeking). |
| `GET /files/{id}/meta` | Metadata only, no file bytes. |
| `GET /files?owner=&category=&limit=&offset=` | List files, optionally filtered. |
| `DELETE /files/{id}` | Delete a file (metadata + bytes on disk). |
| `GET /stats` | Total files/bytes, broken down by category. |
| `GET /health` | Liveness check, no auth (for load balancers/orchestrators). |

Every upload response and list entry looks like:

```json
{
  "id": "157f2e600fa842998b5b2fa22dd35f26",
  "filename": "report.pdf",
  "category": "document",
  "content_type": "application/pdf",
  "size_bytes": 39231,
  "sha256": "a6ed663eab2ac6d02f250ec36e322dc5317dfc432b5c5c6781b9ab7bd46a594",
  "uploaded_by": "mobile-app-user-77",
  "uploaded_at": 1787593117.94
}
```

## What's allowed, and how big

| Category | Extensions | Default size cap |
|---|---|---|
| **image** | jpg, jpeg, png, gif, webp, bmp, svg, heic, tiff | 25 MB |
| **video** | mp4, mov, avi, mkv, webm, m4v, mpeg, mpg, wmv | 2 GB |
| **document** | pdf, doc, docx, xls, xlsx, ppt, pptx, txt, csv, rtf, odt, ods, odp | 50 MB |

Anything else is rejected with `415 Unsupported Media Type`. Caps are set
via `MAX_IMAGE_BYTES` / `MAX_VIDEO_BYTES` / `MAX_DOCUMENT_BYTES` in `.env`
and enforced **while streaming** - an oversized upload is aborted and its
partial write cleaned up, not loaded fully into memory first, so a large
rejected upload doesn't cost you much.

If `libmagic` is available (installed in the Docker image; on bare metal
install `libmagic1` and `pip install python-magic`), uploads are also
checked against their actual byte content - a `.pdf` that's secretly a
`.exe` gets rejected even though the extension passed. Without libmagic,
the service still works, just relying on extension + declared
`Content-Type` alone. **This is not malware/antivirus scanning** - it only
catches type mismatches, not malicious content inside an otherwise-valid
file. If you need real content scanning, put a scanner in front of or
behind this service; it isn't one.

## Run the smoke test

```bash
python3 -m tests.smoke_test
```

Verifies: auth rejection, image/document upload+download round trips with
checksum verification, disallowed-type rejection, oversized-file rejection
(and that the partial write is cleaned up), listing/filtering, metadata,
and delete.

## Operational notes

- **Storage** is local disk under `STORAGE_DIR`, organized as
  `<category>/<random-id>.<ext>`. Files are content-addressed by neither
  name nor path - the SQLite `files` table (`DB_PATH`) is the only map from
  a file's public `id` to where its bytes actually live. Back up both
  together; one without the other is useless.
- **Swapping in S3 later**: implement `StorageBackend` (in `storage.py`)
  against your object store and point `get_storage()` at it - `main.py`
  and the DB schema don't need to change. `path_for()` is a local-disk-only
  convenience used for magic-byte sniffing; an S3 backend would need to
  either download-and-sniff or skip that check.
  - **Deletes are soft** at the DB level (`deleted_at` is set, the row
  stays) but **hard** on disk (bytes are removed immediately). If you need
  an undelete window, stop calling `storage.delete()` on delete and add a
  cleanup job instead.
- **No content scanning.** See the caps/allowlist section above - this
  service validates type and size, not safety of content.
- **State is per-process** for nothing here (unlike the gateway, this
  service keeps no in-memory state) - you can run multiple replicas behind
  a load balancer as long as they share the same `STORAGE_DIR` and
  `DB_PATH` (e.g. a shared volume/NFS mount, or swap SQLite for Postgres
  and disk for S3 for real horizontal scaling).
