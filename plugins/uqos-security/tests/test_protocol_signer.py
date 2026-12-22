from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
from protocol_signer import generate_keypair, sign_message
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def test_encrypted_keypair_and_offline_signature(tmp_path):
    private_path = tmp_path / "keys" / "agent.pem"
    public_b64 = generate_keypair(private_path, "correct horse battery staple")
    message = b"KALKI-PROTOCOL-BOARD-V1\0sample"
    signature_b64 = sign_message(
        private_path,
        "correct horse battery staple",
        base64.b64encode(message).decode("ascii"),
    )
    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64))
    public_key.verify(base64.b64decode(signature_b64), message)
    assert private_path.exists()


def test_keygen_refuses_short_passphrase(tmp_path):
    with pytest.raises(ValueError, match="12 characters"):
        generate_keypair(tmp_path / "key.pem", "short")


def test_keygen_never_overwrites_existing_key(tmp_path):
    path = tmp_path / "key.pem"
    path.write_text("do not overwrite")
    with pytest.raises(FileExistsError):
        generate_keypair(path, "correct horse battery staple")
    assert path.read_text() == "do not overwrite"
