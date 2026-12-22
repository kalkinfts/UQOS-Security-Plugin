"""Offline Ed25519 signer for UQOS protocol-board messages.

Private keys are generated and used locally; they are never sent to the MCP
server. Private-key files are encrypted PKCS#8 PEM and created exclusively.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_keypair(private_key_path: Path, passphrase: str) -> str:
    if len(passphrase) < 12:
        raise ValueError("passphrase must contain at least 12 characters")
    private_key = Ed25519PrivateKey.generate()
    encrypted = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    with private_key_path.open("xb") as handle:
        handle.write(encrypted)
    try:
        os.chmod(private_key_path, 0o600)
    except OSError:
        # Windows ACLs must be managed by the local operator.
        pass
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(public_bytes).decode("ascii")


def sign_message(private_key_path: Path, passphrase: str, message_base64: str) -> str:
    message = base64.b64decode(message_base64, validate=True)
    key = serialization.load_pem_private_key(
        private_key_path.read_bytes(), password=passphrase.encode("utf-8")
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key file does not contain an Ed25519 key")
    return base64.b64encode(key.sign(message)).decode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline UQOS Ed25519 signer")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private-key-file", required=True, type=Path)
    sign = sub.add_parser("sign")
    sign.add_argument("--private-key-file", required=True, type=Path)
    sign.add_argument("--message-base64", required=True)
    args = parser.parse_args()

    passphrase = getpass.getpass("Private-key passphrase: ")
    if args.command == "keygen":
        confirm = getpass.getpass("Confirm passphrase: ")
        if passphrase != confirm:
            parser.error("passphrases do not match")
        public_key = generate_keypair(args.private_key_file, passphrase)
        print(public_key)
    else:
        print(sign_message(args.private_key_file, passphrase, args.message_base64))


if __name__ == "__main__":
    main()
