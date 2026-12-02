"""AES-256-GCM encrypted backup packaging, S3/local storage, and automated restore drills."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sqlite3
import tempfile
import zlib
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class BackupIntegrityError(RuntimeError):
    """Raised when ciphertext tampering, checksum mismatch, or restore validation fails."""


class ObjectStore(Protocol):
    """Abstract storage target (AWS S3 in production, local directory in tests/CI)."""

    def put_object(self, key: str, data: bytes) -> None: ...
    def get_object(self, key: str) -> bytes: ...


class LocalObjectStore:
    """Filesystem-backed S3-compatible store for deterministic restore drills."""

    def __init__(self, root_dir: pathlib.Path) -> None:
        self.root_dir = root_dir
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def put_object(self, key: str, data: bytes) -> None:
        target = (self.root_dir / key).resolve()
        if not str(target).startswith(str(self.root_dir.resolve())):
            raise ValueError("Path traversal rejected")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def get_object(self, key: str) -> bytes:
        target = (self.root_dir / key).resolve()
        if not target.is_file():
            raise FileNotFoundError(key)
        return target.read_bytes()


class S3ObjectStore:
    """AWS S3 / MinIO store adapter using boto3 when deployed in cloud environments."""

    def __init__(self, bucket: str, endpoint_url: str | None = None) -> None:
        import boto3  # type: ignore

        self.bucket = bucket
        self.client = boto3.client("s3", endpoint_url=endpoint_url)

    def put_object(self, key: str, data: bytes) -> None:
        self.client.put_object(
            Bucket=self.bucket, Key=key, Body=data, ServerSideEncryption="AES256"
        )

    def get_object(self, key: str) -> bytes:
        resp = self.client.get_object(Bucket=self.bucket, Key=key)
        return resp["Body"].read()


@dataclass(frozen=True)
class BackupArtifact:
    object_key: str
    manifest_key: str
    sha256: str
    raw_bytes: int
    encrypted_bytes: int


def encrypt_and_upload_backup(
    *,
    sql_dump: bytes,
    engine: str,
    database: str,
    backup_id: str,
    aes_key: bytes,
    store: ObjectStore,
) -> BackupArtifact:
    """Compresses, signs (SHA-256), encrypts (AES-256-GCM), and uploads a DB dump."""
    if len(aes_key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")

    sha256 = hashlib.sha256(sql_dump).hexdigest()
    compressed = zlib.compress(sql_dump, level=6)
    nonce = os.urandom(12)
    aad = f"{engine}:{database}:{backup_id}".encode("utf-8")
    ciphertext = nonce + AESGCM(aes_key).encrypt(nonce, compressed, aad)

    obj_key = f"backups/{engine}/{database}/{backup_id}.sql.zlib.enc"
    manifest_key = f"backups/{engine}/{database}/{backup_id}.manifest.json"

    manifest = {
        "engine": engine,
        "database": database,
        "backup_id": backup_id,
        "sha256": sha256,
        "raw_bytes": len(sql_dump),
        "encrypted_bytes": len(ciphertext),
    }
    store.put_object(obj_key, ciphertext)
    store.put_object(manifest_key, json.dumps(manifest, sort_keys=True).encode("utf-8"))

    return BackupArtifact(
        object_key=obj_key,
        manifest_key=manifest_key,
        sha256=sha256,
        raw_bytes=len(sql_dump),
        encrypted_bytes=len(ciphertext),
    )


def verify_and_restore_drill(
    *,
    artifact: BackupArtifact,
    engine: str,
    database: str,
    backup_id: str,
    aes_key: bytes,
    store: ObjectStore,
    verification_query: str = "SELECT COUNT(*) FROM sqlite_master WHERE type='table';",
) -> dict[str, object]:
    """
    Downloads backup, authenticates AES-256-GCM tag, verifies SHA-256 checksum,
    and runs a live sandbox SQL restore check so backups are proven restorable.
    """
    manifest = json.loads(store.get_object(artifact.manifest_key).decode("utf-8"))
    ciphertext = store.get_object(artifact.object_key)
    if len(ciphertext) < 13:
        raise BackupIntegrityError("Truncated ciphertext")

    nonce, body = ciphertext[:12], ciphertext[12:]
    aad = f"{engine}:{database}:{backup_id}".encode("utf-8")
    try:
        compressed = AESGCM(aes_key).decrypt(nonce, body, aad)
        sql_bytes = zlib.decompress(compressed)
    except Exception as exc:
        raise BackupIntegrityError(
            "AES-GCM authentication or decompression failed"
        ) from exc

    actual_sha = hashlib.sha256(sql_bytes).hexdigest()
    if actual_sha != manifest["sha256"]:
        raise BackupIntegrityError(
            f"Checksum mismatch: {actual_sha} != {manifest['sha256']}"
        )

    # Execute actual SQL script in an isolated temporary SQLite sandbox when verifying SQL DDL/DML
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp_db:
        conn = sqlite3.connect(tmp_db.name)
        try:
            conn.executescript(sql_bytes.decode("utf-8"))
            row = conn.execute(verification_query).fetchone()
            check_val = row[0] if row else 0
        except sqlite3.Error as exc:
            raise BackupIntegrityError(f"Restore execution failed: {exc}") from exc
        finally:
            conn.close()

    return {
        "restore_verified": True,
        "sha256": actual_sha,
        "restored_bytes": len(sql_bytes),
        "verification_result": check_val,
    }
