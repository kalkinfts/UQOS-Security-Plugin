"""Tamper-evident, signed protocol-document board.

Private signing keys remain with agent/operator clients. The server accepts only
Ed25519 signatures from public keys explicitly provisioned in
UQOS_PROTOCOL_TRUSTED_KEYS (JSON: {"actor-id": "base64-public-key"}).

SQLite triggers reject normal UPDATE/DELETE operations; the append-only event
hash chain detects unauthorized edits. This is tamper-evident local storage, not
a distributed consensus ledger or protection against a privileged host owner.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"KALKI-PROTOCOL-BOARD-V1\0"
GENESIS = "00" * 32
MAX_DOC_BYTES = 1_000_000
MAX_COMMENT_CHARS = 4_000
MAX_CLOCK_SKEW_SECONDS = 300


class ProtocolBoardError(ValueError):
    pass


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _db_path() -> Path:
    return Path(os.environ.get("UQOS_PROTOCOL_DB", "var/uqos-protocol-board.sqlite3"))


def _trusted_key(actor_id: str) -> Ed25519PublicKey:
    raw = os.environ.get("UQOS_PROTOCOL_TRUSTED_KEYS", "")
    try:
        registry = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProtocolBoardError("UQOS_PROTOCOL_TRUSTED_KEYS must be valid JSON") from exc
    encoded = registry.get(actor_id) if isinstance(registry, dict) else None
    if not isinstance(encoded, str):
        raise ProtocolBoardError("actor is not in the trusted protocol signer registry")
    try:
        public_bytes = base64.b64decode(encoded, validate=True)
        if len(public_bytes) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        return Ed25519PublicKey.from_public_bytes(public_bytes)
    except Exception as exc:
        raise ProtocolBoardError("trusted actor public key is malformed") from exc


def _verify_signature(actor_id: str, payload: dict[str, Any], signature_b64: str) -> bytes:
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        if len(signature) != 64:
            raise ValueError("Ed25519 signature must be 64 bytes")
        _trusted_key(actor_id).verify(signature, DOMAIN + canonical_json(payload))
        return signature
    except ProtocolBoardError:
        raise
    except InvalidSignature as exc:
        raise ProtocolBoardError("invalid Ed25519 signature") from exc
    except (ValueError, TypeError) as exc:
        raise ProtocolBoardError("malformed Ed25519 signature") from exc


def _validate_event(actor_id: str, issued_at: int, event_id: str) -> None:
    if not isinstance(actor_id, str) or not actor_id or len(actor_id) > 128:
        raise ProtocolBoardError("actor_id must be 1..128 characters")
    if not isinstance(issued_at, int) or abs(int(time.time()) - issued_at) > MAX_CLOCK_SKEW_SECONDS:
        raise ProtocolBoardError("event timestamp is outside the accepted clock window")
    if not isinstance(event_id, str) or not event_id or len(event_id) > 64:
        raise ProtocolBoardError("event_id must be 1..64 characters")


def _connect() -> sqlite3.Connection:
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS protocol_documents (
            document_hash TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS protocol_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            document_hash TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            issued_at INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            signature_b64 TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL UNIQUE,
            FOREIGN KEY(document_hash) REFERENCES protocol_documents(document_hash)
        );
        CREATE INDEX IF NOT EXISTS protocol_events_document_sequence
            ON protocol_events(document_hash, sequence);
        CREATE TRIGGER IF NOT EXISTS protocol_documents_no_update
        BEFORE UPDATE ON protocol_documents BEGIN SELECT RAISE(ABORT, 'append-only document'); END;
        CREATE TRIGGER IF NOT EXISTS protocol_documents_no_delete
        BEFORE DELETE ON protocol_documents BEGIN SELECT RAISE(ABORT, 'append-only document'); END;
        CREATE TRIGGER IF NOT EXISTS protocol_events_no_update
        BEFORE UPDATE ON protocol_events BEGIN SELECT RAISE(ABORT, 'append-only event'); END;
        CREATE TRIGGER IF NOT EXISTS protocol_events_no_delete
        BEFORE DELETE ON protocol_events BEGIN SELECT RAISE(ABORT, 'append-only event'); END;
        """
    )
    return db


def _append(db: sqlite3.Connection, kind: str, document_hash: str, actor_id: str,
            issued_at: int, event_id: str, payload: dict[str, Any], signature_b64: str,
            document: tuple[str, str, str, int] | None = None) -> dict[str, Any]:
    signature = _verify_signature(actor_id, payload, signature_b64)
    payload_bytes = canonical_json(payload)
    db.execute("BEGIN IMMEDIATE")
    try:
        if document is not None:
            title, content, created_by, created_at = document
            db.execute(
                "INSERT INTO protocol_documents VALUES (?, ?, ?, ?, ?)",
                (document_hash, title, content, created_by, created_at),
            )
        previous = db.execute(
            "SELECT event_hash FROM protocol_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else GENESIS
        event_hash = hashlib.sha256(bytes.fromhex(previous_hash) + payload_bytes + signature).hexdigest()
        db.execute(
            """INSERT INTO protocol_events
               (event_id, kind, document_hash, actor_id, issued_at, payload_json,
                signature_b64, previous_hash, event_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_id, kind, document_hash, actor_id, issued_at,
             payload_bytes.decode("utf-8"), signature_b64, previous_hash, event_hash),
        )
        sequence = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        db.execute("COMMIT")
        return {"sequence": sequence, "event_id": event_id, "event_hash": event_hash,
                "previous_hash": previous_hash, "kind": kind, "document_hash": document_hash}
    except Exception:
        db.execute("ROLLBACK")
        raise


def build_signing_request(kind: str, actor_id: str, issued_at: int, event_id: str,
                          *, title: str | None = None, content: str | None = None,
                          document_hash: str | None = None, comment: str | None = None,
                          vote: str | None = None) -> dict[str, Any]:
    """Build the exact canonical Ed25519 message for an agent-side signer."""
    _validate_event(actor_id, issued_at, event_id)
    if kind == "publish":
        if not isinstance(title, str) or not title.strip() or len(title) > 160:
            raise ProtocolBoardError("title must be 1..160 characters")
        if not isinstance(content, str) or not content.strip() or len(content.encode("utf-8")) > MAX_DOC_BYTES:
            raise ProtocolBoardError("content must be non-empty and at most 1 MB")
        document_hash = hashlib.sha256(canonical_json({"title": title, "content": content})).hexdigest()
        payload = {"kind": "publish", "document_hash": document_hash, "title": title,
                   "actor_id": actor_id, "issued_at": issued_at, "event_id": event_id}
    elif kind == "discussion":
        if not document_hash or not isinstance(comment, str) or not comment.strip() or len(comment) > MAX_COMMENT_CHARS:
            raise ProtocolBoardError("discussion requires document_hash and a 1..4000 character comment")
        payload = {"kind": "discussion", "document_hash": document_hash, "comment": comment,
                   "actor_id": actor_id, "issued_at": issued_at, "event_id": event_id}
    elif kind == "vote":
        if not document_hash or vote not in {"upvote", "downvote"}:
            raise ProtocolBoardError("vote requires document_hash and upvote/downvote")
        payload = {"kind": "vote", "document_hash": document_hash, "vote": vote,
                   "actor_id": actor_id, "issued_at": issued_at, "event_id": event_id}
    else:
        raise ProtocolBoardError("kind must be publish, discussion, or vote")
    message = DOMAIN + canonical_json(payload)
    return {"kind": kind, "document_hash": document_hash, "payload": payload,
            "message_base64": base64.b64encode(message).decode("ascii"),
            "signing_algorithm": "Ed25519", "private_key_stays_with_signing_agent": True}


def publish_document(title: str, content: str, actor_id: str, issued_at: int,
                     event_id: str, signature_b64: str) -> dict[str, Any]:
    if not isinstance(title, str) or not title.strip() or len(title) > 160:
        raise ProtocolBoardError("title must be 1..160 characters")
    if not isinstance(content, str) or not content.strip() or len(content.encode("utf-8")) > MAX_DOC_BYTES:
        raise ProtocolBoardError("content must be non-empty and at most 1 MB")
    _validate_event(actor_id, issued_at, event_id)
    document_hash = hashlib.sha256(canonical_json({"title": title, "content": content})).hexdigest()
    payload = {"kind": "publish", "document_hash": document_hash, "title": title,
               "actor_id": actor_id, "issued_at": issued_at, "event_id": event_id}
    db = _connect()
    try:
        existing = db.execute("SELECT 1 FROM protocol_documents WHERE document_hash=?", (document_hash,)).fetchone()
        if existing:
            raise ProtocolBoardError("document already exists; publish a new version with a new content hash")
        return _append(
            db, "publish", document_hash, actor_id, issued_at, event_id, payload, signature_b64,
            document=(title, content, actor_id, issued_at),
        )
    finally:
        db.close()


def discuss_document(document_hash: str, comment: str, actor_id: str, issued_at: int,
                     event_id: str, signature_b64: str) -> dict[str, Any]:
    if not isinstance(comment, str) or not comment.strip() or len(comment) > MAX_COMMENT_CHARS:
        raise ProtocolBoardError("comment must be 1..4000 characters")
    _validate_event(actor_id, issued_at, event_id)
    payload = {"kind": "discussion", "document_hash": document_hash, "comment": comment,
               "actor_id": actor_id, "issued_at": issued_at, "event_id": event_id}
    db = _connect()
    try:
        if not db.execute("SELECT 1 FROM protocol_documents WHERE document_hash=?", (document_hash,)).fetchone():
            raise ProtocolBoardError("unknown document hash")
        return _append(db, "discussion", document_hash, actor_id, issued_at, event_id, payload, signature_b64)
    finally:
        db.close()


def vote_document(document_hash: str, vote: str, actor_id: str, issued_at: int,
                  event_id: str, signature_b64: str) -> dict[str, Any]:
    if vote not in {"upvote", "downvote"}:
        raise ProtocolBoardError("vote must be upvote or downvote")
    _validate_event(actor_id, issued_at, event_id)
    payload = {"kind": "vote", "document_hash": document_hash, "vote": vote,
               "actor_id": actor_id, "issued_at": issued_at, "event_id": event_id}
    db = _connect()
    try:
        if not db.execute("SELECT 1 FROM protocol_documents WHERE document_hash=?", (document_hash,)).fetchone():
            raise ProtocolBoardError("unknown document hash")
        return _append(db, "vote", document_hash, actor_id, issued_at, event_id, payload, signature_b64)
    finally:
        db.close()


def get_document(document_hash: str) -> dict[str, Any]:
    db = _connect()
    try:
        document = db.execute("SELECT * FROM protocol_documents WHERE document_hash=?", (document_hash,)).fetchone()
        if not document:
            raise ProtocolBoardError("unknown document hash")
        events = db.execute(
            "SELECT sequence, kind, actor_id, issued_at, payload_json, event_hash FROM protocol_events "
            "WHERE document_hash=? ORDER BY sequence", (document_hash,)
        ).fetchall()
        latest_votes: dict[str, str] = {}
        discussions = []
        for event in events:
            payload = json.loads(event["payload_json"])
            if event["kind"] == "vote":
                latest_votes[event["actor_id"]] = payload["vote"]
            elif event["kind"] == "discussion":
                discussions.append({"sequence": event["sequence"], "actor_id": event["actor_id"],
                                    "issued_at": event["issued_at"], "comment": payload["comment"]})
        return {
            "document_hash": document_hash, "title": document["title"], "content": document["content"],
            "created_by": document["created_by"], "created_at": document["created_at"],
            "current_votes": {"upvotes": sum(v == "upvote" for v in latest_votes.values()),
                              "downvotes": sum(v == "downvote" for v in latest_votes.values())},
            "discussion": discussions, "event_count": len(events),
        }
    finally:
        db.close()


def verify_chain() -> dict[str, Any]:
    db = _connect()
    try:
        documents = db.execute("SELECT document_hash, title, content FROM protocol_documents").fetchall()
        document_hashes = set()
        for document in documents:
            expected = hashlib.sha256(canonical_json({
                "title": document["title"], "content": document["content"]
            })).hexdigest()
            if expected != document["document_hash"]:
                raise ProtocolBoardError("protocol document content hash mismatch")
            document_hashes.add(expected)

        previous_hash = GENESIS
        published_hashes = set()
        rows = db.execute("SELECT * FROM protocol_events ORDER BY sequence").fetchall()
        for expected_sequence, row in enumerate(rows, start=1):
            if row["sequence"] != expected_sequence or row["previous_hash"] != previous_hash:
                raise ProtocolBoardError("protocol event sequence or predecessor mismatch")
            payload = json.loads(row["payload_json"])
            if canonical_json(payload).decode("utf-8") != row["payload_json"]:
                raise ProtocolBoardError("protocol event payload is not canonical")
            if (payload.get("kind") != row["kind"] or payload.get("document_hash") != row["document_hash"]
                    or payload.get("actor_id") != row["actor_id"] or payload.get("issued_at") != row["issued_at"]
                    or payload.get("event_id") != row["event_id"]):
                raise ProtocolBoardError("protocol event metadata does not match signed payload")
            if row["document_hash"] not in document_hashes:
                raise ProtocolBoardError("protocol event references missing document")
            if row["kind"] == "publish":
                published_hashes.add(row["document_hash"])
            signature = _verify_signature(row["actor_id"], payload, row["signature_b64"])
            computed = hashlib.sha256(bytes.fromhex(previous_hash) + canonical_json(payload) + signature).hexdigest()
            if computed != row["event_hash"]:
                raise ProtocolBoardError("protocol event hash mismatch")
            previous_hash = computed
        if published_hashes != document_hashes:
            raise ProtocolBoardError("document set does not match signed publish events")
        return {"valid": True, "document_count": len(documents),
                "event_count": len(rows), "head_hash": previous_hash}
    finally:
        db.close()
