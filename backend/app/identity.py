"""Provision named service identities via an offline operator CLI."""
import argparse
import hashlib
import re
import secrets

from app import storage

PREFIX = "csai_"
NAME = re.compile(r"[a-z][a-z0-9_-]{0,63}", re.ASCII)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_identity(name: str, role: str) -> str:
    if not NAME.fullmatch(name) or role not in {"reader", "writer", "analyst"}:
        raise ValueError("Invalid identity name or role")
    token = PREFIX + secrets.token_urlsafe(32)
    with storage.connection() as conn:
        conn.execute(
            "INSERT INTO service_identities (name, role, token_digest) VALUES (%s, %s, %s)",
            (name, role, token_digest(token)),
        )
    return token


def revoke_identity(name: str) -> bool:
    with storage.connection() as conn:
        return conn.execute(
            "UPDATE service_identities SET enabled = FALSE WHERE name = %s AND enabled",
            (name,),
        ).rowcount == 1


def lookup_identity(token: str) -> dict | None:
    with storage.connection() as conn:
        return conn.execute(
            "SELECT name, role FROM service_identities WHERE token_digest = %s AND enabled",
            (token_digest(token),),
        ).fetchone()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("name")
    create.add_argument("role", choices=["reader", "writer", "analyst"])
    revoke = commands.add_parser("revoke")
    revoke.add_argument("name")
    args = parser.parse_args()
    if args.command == "create":
        print(create_identity(args.name, args.role))
    else:
        print("Revoked" if revoke_identity(args.name) else "No active identity")
        

if __name__ == "__main__":
    main()
