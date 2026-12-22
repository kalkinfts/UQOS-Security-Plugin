from __future__ import annotations

import base64
import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
import protocol_board as board


@pytest.fixture
def signer_env(tmp_path, monkeypatch):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv("UQOS_PROTOCOL_DB", str(tmp_path / "board.sqlite3"))
    monkeypatch.setenv("UQOS_PROTOCOL_TRUSTED_KEYS", json.dumps({
        "agent-alpha": base64.b64encode(public).decode("ascii")
    }))
    return private


def sign_request(private, request):
    message = base64.b64decode(request["message_base64"])
    return base64.b64encode(private.sign(message)).decode("ascii")


def test_publish_discuss_vote_and_verify_chain(signer_env):
    now = int(time.time())
    publish = board.build_signing_request(
        "publish", "agent-alpha", now, "event-publish-1",
        title="PCEK admission contract", content="# PCEK\nOnly bounded code is admitted.",
    )
    pub_result = board.publish_document(
        "PCEK admission contract", "# PCEK\nOnly bounded code is admitted.",
        "agent-alpha", now, "event-publish-1", sign_request(signer_env, publish),
    )
    document_hash = pub_result["document_hash"]

    discussion = board.build_signing_request(
        "discussion", "agent-alpha", now, "event-discuss-1",
        document_hash=document_hash, comment="Please include a bounded fuel argument.",
    )
    board.discuss_document(
        document_hash, "Please include a bounded fuel argument.", "agent-alpha",
        now, "event-discuss-1", sign_request(signer_env, discussion),
    )

    vote = board.build_signing_request(
        "vote", "agent-alpha", now, "event-vote-1",
        document_hash=document_hash, vote="upvote",
    )
    board.vote_document(
        document_hash, "upvote", "agent-alpha", now, "event-vote-1",
        sign_request(signer_env, vote),
    )

    document = board.get_document(document_hash)
    assert document["current_votes"] == {"upvotes": 1, "downvotes": 0}
    assert len(document["discussion"]) == 1
    assert document["event_count"] == 3
    assert board.verify_chain()["valid"] is True
    assert board.verify_chain()["event_count"] == 3


def test_invalid_signature_does_not_append_event(signer_env):
    now = int(time.time())
    request = board.build_signing_request(
        "publish", "agent-alpha", now, "event-bad-signature",
        title="Reject me", content="This must not be stored.",
    )
    with pytest.raises(board.ProtocolBoardError, match="invalid Ed25519 signature"):
        board.publish_document(
            "Reject me", "This must not be stored.", "agent-alpha", now,
            "event-bad-signature", base64.b64encode(b"x" * 64).decode("ascii"),
        )
    assert board.verify_chain()["event_count"] == 0


def test_untrusted_actor_is_rejected(signer_env):
    now = int(time.time())
    request = board.build_signing_request(
        "publish", "not-trusted", now, "event-untrusted",
        title="Reject me", content="No untrusted publisher.",
    )
    with pytest.raises(board.ProtocolBoardError, match="not in the trusted"):
        board.publish_document(
            "Reject me", "No untrusted publisher.", "not-trusted", now,
            "event-untrusted", sign_request(signer_env, request),
        )


def test_document_and_event_rows_are_append_only(signer_env):
    now = int(time.time())
    request = board.build_signing_request(
        "publish", "agent-alpha", now, "event-immutable",
        title="Append-only", content="Content-addressed document.",
    )
    result = board.publish_document(
        "Append-only", "Content-addressed document.", "agent-alpha", now,
        "event-immutable", sign_request(signer_env, request),
    )
    db = sqlite3.connect(board._db_path())
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute("UPDATE protocol_documents SET title='changed'")
        db.rollback()
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute("DELETE FROM protocol_events")
        db.rollback()
    finally:
        db.close()
    assert board.get_document(result["document_hash"])["title"] == "Append-only"


def test_expired_signing_request_is_rejected(signer_env):
    with pytest.raises(board.ProtocolBoardError, match="clock window"):
        board.build_signing_request(
            "vote", "agent-alpha", int(time.time()) - 3600, "event-expired",
            document_hash="a" * 64, vote="upvote",
        )
