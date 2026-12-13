"""Local service credentials with explicit read/write permissions."""
import hashlib
import hmac
import os
import psycopg
from app import identity, storage
from fastapi import HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer = HTTPBearer(auto_error=False)

def authorize(*permissions: str):
    def check(credentials: HTTPAuthorizationCredentials | None = Security(bearer)):
        keys = {role: os.getenv("SENTINEL_" + role.upper() + "_TOKEN", "")
                for role in ("reader", "writer")}
        if any(len(key) < 32 for key in keys.values()) or keys["reader"] == keys["writer"]:
            raise HTTPException(503, "Access control not configured")
        if credentials is None:
            raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
        token = credentials.credentials
        if token.startswith(identity.PREFIX):
            try:
                account = identity.lookup_identity(token)
            except (storage.StorageDisabled, psycopg.Error):
                raise HTTPException(503, "Identity storage unavailable") from None
            if account is None:
                raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
            if account["role"] not in permissions:
                raise HTTPException(403, "Insufficient permission")
            return "identity:" + account["name"]
        digest = hashlib.sha256(credentials.credentials.encode()).digest()
        matches = {role: hmac.compare_digest(digest, hashlib.sha256(key.encode()).digest())
                   for role, key in keys.items()}
        if not any(matches.values()):
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        role = next(role for role, matched in matches.items() if matched)
        if role not in permissions:
            raise HTTPException(403, "Insufficient permission")
        return "service:" + role
    return check

require_reader = authorize("reader", "analyst")
require_writer = authorize("writer")

require_analyst = authorize("analyst")
