"""
Internal-only auth. This service is NOT meant to be reachable from the
public internet - it should sit behind the Smart Cloud Security Gateway
(or an equivalent internal network boundary), which already handles
end-user authentication, DoS/DDoS defense, and rate limiting. The shared
token here is a second line of defense: even if network isolation is
misconfigured, a request without the right token is rejected.
"""
from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, status

from .config import settings


def require_internal_token(x_internal_service_token: str = Header(default="")) -> None:
    if not settings.internal_service_token or not hmac.compare_digest(
        x_internal_service_token, settings.internal_service_token
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid internal service token")
