from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from cryptography.fernet import Fernet, InvalidToken


BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_PATH = BASE_DIR / "database" / "app_secret.key"
ENCRYPTED_PREFIX = "enc:"


def _load_key() -> bytes:
    SECRET_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not SECRET_PATH.exists():
        SECRET_PATH.write_bytes(Fernet.generate_key())
    return SECRET_PATH.read_bytes().strip()


def _cipher() -> Fernet:
    return Fernet(_load_key())


def encrypt_text(value: str) -> str:
    if not value or value.startswith(ENCRYPTED_PREFIX):
        return value
    token = _cipher().encrypt(value.encode("utf-8")).decode("ascii")
    return f"{ENCRYPTED_PREFIX}{token}"


def decrypt_text(value: str) -> str:
    if not value:
        return ""
    if not value.startswith(ENCRYPTED_PREFIX):
        return value
    token = value[len(ENCRYPTED_PREFIX) :].encode("ascii")
    try:
        return _cipher().decrypt(token).decode("utf-8")
    except InvalidToken:
        return ""


def encrypt_json(value: Dict[str, Any]) -> str:
    return encrypt_text(json.dumps(value or {}))


def decrypt_json(value: str) -> Dict[str, Any]:
    raw = decrypt_text(value or "{}")
    try:
        decoded = json.loads(raw or "{}")
        return decoded if isinstance(decoded, dict) else {}
    except json.JSONDecodeError:
        return {}


def encrypt_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(_cipher().encrypt(source.read_bytes()))


def decrypt_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(_cipher().decrypt(source.read_bytes()))
