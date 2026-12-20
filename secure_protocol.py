"""Authenticated-encryption prototype for multi-QR transfers (protocol v3).

Security model
--------------
* Key exchange: the receiver publishes a *signed recipient bundle* containing a
  static X25519 key and an Ed25519 identity key. The sender verifies the bundle
  signature (and may compare the printed fingerprint out of band) before
  encrypting. The sender then generates a fresh ephemeral X25519 key pair per
  transfer; the shared secret feeds HKDF-SHA256 which derives two independent
  32-byte keys: one for AES-256-GCM, one for the manifest HMAC.
* Manifest: every transfer has a versioned manifest authenticated with an
  HMAC-SHA256 (keyed by the manifest key) *and* signed with the sender's
  per-transfer Ed25519 key. The receiver rejects modified or unsigned manifests.
  The manifest bytes are also used as the AES-GCM associated data (AAD).
* Confidentiality: the plaintext is zlib-compressed, wrapped with an encrypted
  inner header (filename, size), then encrypted with AES-256-GCM. The original
  file SHA-256 lives in the authenticated manifest and is checked after
  decryption and decompression.
* Retrieval references: retrieval mode stores only ciphertext on the server.
  Each QR carries an opaque, high-entropy, single-use reference token (stored
  hashed). Tokens grant access to a fragment; they are never encryption keys.
* Decoys: decoy references are indistinguishable in shape from genuine ones and
  resolve to placeholder packages that can never decrypt.
* Honest limits: this is a local prototype. Direct-payload mode embeds the
  authenticated manifest (including the file SHA-256) in every QR, so it is not
  deniable. Fragmentation alone provides no secrecy or deniability.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Union

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = "3.0"
CIPHER_SUITE = "X25519+HKDF-SHA256+AES-256-GCM+Ed25519"
DEFAULT_FRAGMENT_SIZE = 700
SECURE_QR_FRAGMENT_SIZE = 350
DECOY_REFERENCE_COUNT = 1
MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_INNER_HEADER_BYTES = 16 * 1024
RECIPIENT_BUNDLE_SCHEME = "multi-qr-recipient-bundle"
RECIPIENT_PRIVATE_SCHEME = "multi-qr-recipient-private"

_HKDF_INFO_ENCRYPTION = b"multi-qr-protocol-v3/aes-256-gcm-key"
_HKDF_INFO_MANIFEST = b"multi-qr-protocol-v3/manifest-hmac-key"
_FINGERPRINT_DOMAIN = b"multi-qr-recipient-bundle-v1"
_BUNDLE_SIGN_CONTEXT = b"multi-qr-recipient-bundle-sign-v1"
_SENDER_SIGN_CONTEXT = b"multi-qr-manifest-sign-v3"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def _unb64(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Expected a Base64 string.")
    try:
        return base64.urlsafe_b64decode(value.encode("ascii"))
    except Exception as exc:  # binascii.Error, ValueError, UnicodeError
        raise ValueError("Invalid Base64 value.") from exc


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _raw_private_bytes(private_key: x25519.X25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _raw_public_bytes(public_key: x25519.X25519PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _raw_ed_public(public_key: ed25519.Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _raw_ed_private(private_key: ed25519.Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _safe_basename(filename: str) -> str:
    name = Path(str(filename)).name.strip()
    if not name or name in {".", ".."} or "\x00" in name:
        raise ValueError("Invalid filename.")
    if any(sep in name for sep in ("/", "\\")):
        raise ValueError("Invalid filename.")
    if len(name) > 200:
        raise ValueError("Filename is too long.")
    return name


# ---------------------------------------------------------------------------
# Legacy raw X25519 key pair helper (retained for backwards compatibility)
# ---------------------------------------------------------------------------


def generate_recipient_keypair() -> tuple[bytes, bytes]:
    """Return raw X25519 private and public keys.

    This helper does not authenticate the public key. New code should use
    :func:`generate_recipient_bundle`, which also provides a signed bundle.
    """
    private = x25519.X25519PrivateKey.generate()
    return _raw_private_bytes(private), _raw_public_bytes(private.public_key())


# ---------------------------------------------------------------------------
# Authenticated recipient key bundles (X25519 + Ed25519 signature)
# ---------------------------------------------------------------------------


def _recipient_fingerprint(signing_public: bytes, x25519_public: bytes) -> str:
    digest = hashlib.sha256(
        _FINGERPRINT_DOMAIN + signing_public + x25519_public
    ).hexdigest()
    return digest[:32]


def format_fingerprint(fingerprint: str) -> str:
    """Group a hex fingerprint into readable blocks for out-of-band comparison."""
    clean = str(fingerprint).strip().lower()
    return "-".join(clean[i : i + 4] for i in range(0, len(clean), 4))


@dataclass(frozen=True)
class RecipientKeyBundle:
    """A newly generated receiver identity: private bundle, public bundle, fingerprint."""

    private_bundle: dict[str, Any]
    public_bundle: dict[str, Any]
    fingerprint: str

    def public_json(self) -> str:
        return json.dumps(self.public_bundle, indent=2, sort_keys=True)

    def private_json(self) -> str:
        return json.dumps(self.private_bundle, indent=2, sort_keys=True)


def generate_recipient_bundle() -> RecipientKeyBundle:
    """Generate a receiver X25519 key pair and an Ed25519 identity signing key pair.

    The public bundle is signed with the identity key so senders can detect a
    modified public key. The private bundle must be kept only by the receiver.
    """
    x_private = x25519.X25519PrivateKey.generate()
    x_public = _raw_public_bytes(x_private.public_key())
    s_private = ed25519.Ed25519PrivateKey.generate()
    s_public = _raw_ed_public(s_private.public_key())
    fingerprint = _recipient_fingerprint(s_public, x_public)
    unsigned = {
        "scheme": RECIPIENT_BUNDLE_SCHEME,
        "version": "1",
        "identity_signing_key": _b64(s_public),
        "x25519_public_key": _b64(x_public),
        "fingerprint": fingerprint,
    }
    signature = s_private.sign(_BUNDLE_SIGN_CONTEXT + _canonical_json(unsigned))
    public_bundle = dict(unsigned)
    public_bundle["signature"] = _b64(signature)
    private_bundle = {
        "scheme": RECIPIENT_PRIVATE_SCHEME,
        "version": "1",
        "x25519_private_key": _b64(_raw_private_bytes(x_private)),
        "identity_signing_private_key": _b64(_raw_ed_private(s_private)),
        "public_bundle": public_bundle,
    }
    return RecipientKeyBundle(private_bundle, public_bundle, fingerprint)


def parse_recipient_bundle(bundle: Union[Mapping[str, Any], str, bytes]) -> dict[str, Any]:
    """Parse and cryptographically verify a public recipient bundle.

    Returns a normalized dict with bytes keys. Raises ValueError when the bundle
    is malformed or its signature/fingerprint does not verify.
    """
    if isinstance(bundle, (str, bytes)):
        try:
            bundle = json.loads(bundle)
        except (ValueError, TypeError) as exc:
            raise ValueError("Recipient bundle is not valid JSON.") from exc
    if not isinstance(bundle, Mapping):
        raise ValueError("Recipient bundle must be a JSON object.")
    required = (
        "scheme",
        "version",
        "identity_signing_key",
        "x25519_public_key",
        "fingerprint",
        "signature",
    )
    for field_name in required:
        if field_name not in bundle:
            raise ValueError(f"Recipient bundle is missing field '{field_name}'.")
    if bundle["scheme"] != RECIPIENT_BUNDLE_SCHEME or bundle["version"] != "1":
        raise ValueError("Unsupported recipient bundle scheme or version.")
    try:
        signing_public = _unb64(bundle["identity_signing_key"])
        x_public = _unb64(bundle["x25519_public_key"])
        signature = _unb64(bundle["signature"])
    except ValueError as exc:
        raise ValueError("Recipient bundle contains invalid Base64 data.") from exc
    if len(signing_public) != 32 or len(x_public) != 32 or len(signature) != 64:
        raise ValueError("Recipient bundle key or signature has an invalid length.")
    unsigned = {
        "scheme": bundle["scheme"],
        "version": bundle["version"],
        "identity_signing_key": bundle["identity_signing_key"],
        "x25519_public_key": bundle["x25519_public_key"],
        "fingerprint": bundle["fingerprint"],
    }
    expected_fp = _recipient_fingerprint(signing_public, x_public)
    if not hmac.compare_digest(str(bundle["fingerprint"]), expected_fp):
        raise ValueError("Recipient bundle fingerprint mismatch.")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(signing_public).verify(
            signature, _BUNDLE_SIGN_CONTEXT + _canonical_json(unsigned)
        )
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("Recipient bundle signature verification failed.") from exc
    return {
        "signing_public": signing_public,
        "x25519_public": x_public,
        "signing_public_b64": bundle["identity_signing_key"],
        "x25519_public_b64": bundle["x25519_public_key"],
        "fingerprint": expected_fp,
    }


def parse_recipient_private_bundle(
    private_bundle: Union[Mapping[str, Any], str, bytes]
) -> tuple[bytes, bytes, dict[str, Any]]:
    """Validate a receiver private bundle and return (x25519_private, signing_private, public)."""
    if isinstance(private_bundle, (str, bytes)):
        try:
            private_bundle = json.loads(private_bundle)
        except (ValueError, TypeError) as exc:
            raise ValueError("Recipient private bundle is not valid JSON.") from exc
    if not isinstance(private_bundle, Mapping):
        raise ValueError("Recipient private bundle must be a JSON object.")
    if private_bundle.get("scheme") != RECIPIENT_PRIVATE_SCHEME:
        raise ValueError("Unsupported recipient private bundle.")
    try:
        x_private = _unb64(private_bundle["x25519_private_key"])
        signing_private = _unb64(private_bundle["identity_signing_private_key"])
        public_bundle = private_bundle["public_bundle"]
    except (KeyError, ValueError) as exc:
        raise ValueError("Recipient private bundle is missing required fields.") from exc
    if len(x_private) != 32 or len(signing_private) != 32:
        raise ValueError("Recipient private bundle has an invalid key length.")
    public = parse_recipient_bundle(public_bundle)
    derived_public = _raw_public_bytes(
        x25519.X25519PrivateKey.from_private_bytes(x_private).public_key()
    )
    if not hmac.compare_digest(derived_public, public["x25519_public"]):
        raise ValueError("Recipient private key does not match its public bundle.")
    return x_private, signing_private, public


# ---------------------------------------------------------------------------
# Key derivation and AEAD helpers
# ---------------------------------------------------------------------------


def _derive_keys(
    private_key: bytes, peer_public_key: bytes, transfer_id: str
) -> tuple[bytes, bytes]:
    """Derive independent encryption and manifest-MAC keys with HKDF-SHA256."""
    if len(private_key) != 32 or len(peer_public_key) != 32:
        raise ValueError("Invalid key length for key agreement.")
    try:
        shared = x25519.X25519PrivateKey.from_private_bytes(private_key).exchange(
            x25519.X25519PublicKey.from_public_bytes(peer_public_key)
        )
    except ValueError as exc:
        raise ValueError("Invalid peer public key for X25519.") from exc
    salt = uuid.UUID(transfer_id).bytes
    encryption_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_HKDF_INFO_ENCRYPTION,
    ).derive(shared)
    manifest_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=_HKDF_INFO_MANIFEST,
    ).derive(shared)
    return encryption_key, manifest_key


def _manifest_unsigned(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in manifest.items()
        if key not in ("mac", "signature")
    }


def _manifest_mac(manifest_key: bytes, manifest: Mapping[str, Any]) -> bytes:
    return hmac.new(
        manifest_key, _canonical_json(_manifest_unsigned(manifest)), hashlib.sha256
    ).digest()


def _safe_decompress(compressed: bytes, max_size: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    if not compressed:
        raise ValueError("Cannot decompress an empty stream.")
    decompressor = zlib.decompressobj()
    output_parts: list[bytes] = []
    total = 0
    try:
        for offset in range(0, len(compressed), 65536):
            part = decompressor.decompress(
                compressed[offset : offset + 65536], max_size - total + 1
            )
            if part:
                total += len(part)
                if total > max_size:
                    raise ValueError(
                        f"Decompressed data exceeds the safety limit of {max_size} bytes."
                    )
                output_parts.append(part)
        while not decompressor.eof and (decompressor.unconsumed_tail or not decompressor.unused_data):
            part = decompressor.decompress(b"", max_size - total + 1)
            if not part:
                break
            total += len(part)
            if total > max_size:
                raise ValueError(
                    f"Decompressed data exceeds the safety limit of {max_size} bytes."
                )
            output_parts.append(part)
    except zlib.error as exc:
        raise ValueError("Decompression failed: corrupted or invalid compressed data.") from exc
    if not decompressor.eof:
        raise ValueError("Incomplete compressed stream.")
    if decompressor.unused_data:
        raise ValueError("Compressed stream contains trailing data.")
    return b"".join(output_parts)


def _build_inner_package(filename: str, plaintext: bytes) -> bytes:
    header = _canonical_json({"filename": _safe_basename(filename), "plaintext_size": len(plaintext)})
    if len(header) > MAX_INNER_HEADER_BYTES:
        raise ValueError("Inner header is too large.")
    compressed = zlib.compress(plaintext, level=zlib.Z_BEST_COMPRESSION)
    return len(header).to_bytes(4, "big") + header + compressed


def _open_inner_package(
    inner: bytes, expected_sha256: str, max_size: int = MAX_DECOMPRESSED_BYTES
) -> tuple[str, bytes]:
    if len(inner) < 4:
        raise ValueError("Encrypted payload is malformed.")
    header_len = int.from_bytes(inner[:4], "big")
    if header_len <= 0 or header_len > MAX_INNER_HEADER_BYTES or 4 + header_len > len(inner):
        raise ValueError("Encrypted payload header is malformed.")
    try:
        header = json.loads(inner[4 : 4 + header_len].decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Encrypted payload header is malformed.") from exc
    if not isinstance(header, dict) or "filename" not in header:
        raise ValueError("Encrypted payload header is malformed.")
    filename = _safe_basename(str(header["filename"]))
    plaintext = _safe_decompress(inner[4 + header_len :], max_size=max_size)
    if len(plaintext) != int(header.get("plaintext_size", -1)):
        raise ValueError("Plaintext size mismatch after decryption.")
    if not hmac.compare_digest(hashlib.sha256(plaintext).hexdigest(), str(expected_sha256)):
        raise ValueError("Plaintext integrity verification failed.")
    return filename, plaintext


@dataclass(frozen=True)
class SecureTransfer:
    transfer_id: str
    manifest: dict[str, Any]
    tokens: list[str]
    fragments: list[bytes] = field(default_factory=list)
    decoy_tokens: list[str] = field(default_factory=list)
    retrieval_references: list[str] = field(default_factory=list)
    direct_payloads: list[str] = field(default_factory=list)


def _sqlite_json(manifest: Mapping[str, Any]) -> str:
    return _canonical_json(manifest).decode("utf-8")


class SecureTransferStore:
    """SQLite-backed encrypted-fragment store with atomic single-use references."""

    def __init__(self, database_path: str | Path, auto_cleanup: bool = True) -> None:
        self.path = Path(database_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.auto_cleanup = auto_cleanup
        self._lock = threading.Lock()
        self._last_cleanup = 0.0
        with self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS transfers (
                    transfer_id TEXT PRIMARY KEY,
                    manifest_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL DEFAULT 0,
                    completed_at INTEGER,
                    delivery_mode TEXT NOT NULL DEFAULT 'retrieval'
                );
                CREATE TABLE IF NOT EXISTS fragments (
                    transfer_id TEXT NOT NULL,
                    fragment_index INTEGER NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    ciphertext BLOB NOT NULL,
                    downloads INTEGER NOT NULL DEFAULT 0,
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (transfer_id, fragment_index),
                    FOREIGN KEY (transfer_id) REFERENCES transfers(transfer_id)
                );
                CREATE TABLE IF NOT EXISTS decoy_tokens (
                    token_hash TEXT PRIMARY KEY,
                    transfer_id TEXT NOT NULL,
                    package_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    downloads INTEGER NOT NULL DEFAULT 0,
                    max_uses INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS access_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at INTEGER NOT NULL,
                    event TEXT NOT NULL,
                    transfer_ref TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );
                """
            )
            self._migrate(db)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @staticmethod
    def _migrate(db: sqlite3.Connection) -> None:
        """Add columns introduced after v2.0 to pre-existing databases."""
        transfer_cols = {row[1] for row in db.execute("PRAGMA table_info(transfers)")}
        for column, ddl in (
            ("created_at", "ALTER TABLE transfers ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0"),
            ("completed_at", "ALTER TABLE transfers ADD COLUMN completed_at INTEGER"),
            ("delivery_mode", "ALTER TABLE transfers ADD COLUMN delivery_mode TEXT NOT NULL DEFAULT 'retrieval'"),
        ):
            if column not in transfer_cols:
                db.execute(ddl)
        fragment_cols = {row[1] for row in db.execute("PRAGMA table_info(fragments)")}
        if "max_uses" not in fragment_cols:
            db.execute("ALTER TABLE fragments ADD COLUMN max_uses INTEGER NOT NULL DEFAULT 1")

    # -- cleanup ----------------------------------------------------------

    def cleanup_expired(self, now: int | None = None) -> dict[str, int]:
        """Delete expired/revoked/completed fragment rows, decoy tokens and transfer rows."""
        current = int(time.time()) if now is None else int(now)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                expired_ids = [
                    row[0]
                    for row in db.execute(
                        "SELECT transfer_id FROM transfers WHERE expires_at <= ? OR revoked = 1",
                        (current,),
                    )
                ]
                fragments_deleted = 0
                decoys_deleted = 0
                if expired_ids:
                    placeholders = ",".join("?" * len(expired_ids))
                    fragments_deleted = db.execute(
                        f"DELETE FROM fragments WHERE transfer_id IN ({placeholders})",
                        expired_ids,
                    ).rowcount
                    decoys_deleted = db.execute(
                        f"DELETE FROM decoy_tokens WHERE transfer_id IN ({placeholders})",
                        expired_ids,
                    ).rowcount
                    db.execute(
                        f"DELETE FROM transfers WHERE transfer_id IN ({placeholders})",
                        expired_ids,
                    )
                # Delete decoys whose own expiry elapsed even if the transfer row remains.
                decoys_deleted += db.execute(
                    "DELETE FROM decoy_tokens WHERE expires_at <= ?", (current,)
                ).rowcount
                # Completed transfers no longer need fragment rows.
                completed_fragments = db.execute(
                    """DELETE FROM fragments WHERE transfer_id IN
                       (SELECT transfer_id FROM transfers WHERE completed_at IS NOT NULL)"""
                ).rowcount
                fragments_deleted += completed_fragments
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "transfers": len(expired_ids),
            "fragments": fragments_deleted,
            "decoy_tokens": decoys_deleted,
        }

    def _maybe_cleanup(self) -> None:
        if not self.auto_cleanup:
            return
        now = time.time()
        if now - self._last_cleanup < 60:
            return
        with self._lock:
            if time.time() - self._last_cleanup < 60:
                return
            try:
                self.cleanup_expired()
            finally:
                self._last_cleanup = time.time()

    # -- creation ---------------------------------------------------------

    def create_transfer(
        self,
        plaintext: bytes,
        filename: str,
        recipient_public_key: Union[bytes, Mapping[str, Any], str],
        ttl_seconds: int = 900,
        fragment_size: int = DEFAULT_FRAGMENT_SIZE,
        *,
        delivery_mode: str = "retrieval",
        decoy_count: int | None = None,
        max_uses: int = 1,
    ) -> SecureTransfer:
        """Create an encrypted transfer and store only ciphertext on the server.

        ``recipient_public_key`` may be a signed recipient bundle (dict or JSON string)
        - the recommended, authenticated path - or raw 32-byte X25519 public key for
        legacy compatibility (marked unauthenticated in the manifest).
        """
        if not isinstance(plaintext, bytes) or not plaintext:
            raise ValueError("Empty files are not supported.")
        if ttl_seconds <= 0 or fragment_size <= 0 or max_uses <= 0:
            raise ValueError("ttl_seconds, fragment_size and max_uses must be positive.")
        if delivery_mode not in ("retrieval", "direct"):
            raise ValueError("delivery_mode must be 'retrieval' or 'direct'.")
        if decoy_count is None:
            decoy_count = DECOY_REFERENCE_COUNT if delivery_mode == "retrieval" else 0
        if decoy_count < 0:
            raise ValueError("decoy_count must not be negative.")
        safe_name = _safe_basename(filename)

        if isinstance(recipient_public_key, (Mapping, str)):
            bundle = parse_recipient_bundle(recipient_public_key)
            recipient_x25519 = bundle["x25519_public"]
            key_authentication = "signed-bundle"
            fingerprint = bundle["fingerprint"]
        elif isinstance(recipient_public_key, (bytes, bytearray)):
            if len(recipient_public_key) != 32:
                raise ValueError(
                    "recipient_public_key must be a raw 32-byte X25519 public key "
                    "or a signed recipient bundle."
                )
            recipient_x25519 = bytes(recipient_public_key)
            key_authentication = "raw-x25519-unauthenticated"
            fingerprint = hashlib.sha256(recipient_x25519).hexdigest()[:16]
        else:
            raise ValueError("Unsupported recipient public key format.")

        self._maybe_cleanup()

        transfer_id = str(uuid.uuid4())
        sender_private = x25519.X25519PrivateKey.generate()
        sender_public = _raw_public_bytes(sender_private.public_key())
        sender_sign_private = ed25519.Ed25519PrivateKey.generate()
        sender_sign_public = _raw_ed_public(sender_sign_private.public_key())
        encryption_key, manifest_key = _derive_keys(
            _raw_private_bytes(sender_private), recipient_x25519, transfer_id
        )

        inner = _build_inner_package(safe_name, plaintext)
        nonce = secrets.token_bytes(12)
        created_at = int(time.time())
        expires_at = created_at + int(ttl_seconds)
        plaintext_sha256 = hashlib.sha256(plaintext).hexdigest()
        ciphertext_length = len(inner) + 16  # AES-GCM authentication tag
        expected_fragments = -(-ciphertext_length // int(fragment_size))

        manifest: dict[str, Any] = {
            "version": PROTOCOL_VERSION,
            "transfer_id": transfer_id,
            "cipher_suite": CIPHER_SUITE,
            "delivery_mode": delivery_mode,
            "compression": "zlib",
            "nonce": _b64(nonce),
            "ciphertext_length": ciphertext_length,
            "fragment_size": int(fragment_size),
            "fragment_count": expected_fragments,
            "recipient_key_fingerprint": fingerprint,
            "key_authentication": key_authentication,
            "sender_ephemeral_public_key": _b64(sender_public),
            "sender_signing_public_key": _b64(sender_sign_public),
            "plaintext_sha256": plaintext_sha256,
            "created_at": created_at,
            "expires_at": expires_at,
        }
        aad = _canonical_json(manifest)
        try:
            ciphertext = AESGCM(encryption_key).encrypt(nonce, inner, aad)
        except Exception as exc:  # pragma: no cover - defensive
            raise ValueError("Encryption failed.") from exc
        if len(ciphertext) != ciphertext_length:
            raise RuntimeError("Internal ciphertext length mismatch.")
        fragments = [
            ciphertext[i : i + fragment_size]
            for i in range(0, len(ciphertext), fragment_size)
        ]
        if len(fragments) != expected_fragments:
            raise RuntimeError("Internal fragment count mismatch.")
        manifest["mac"] = _b64(_manifest_mac(manifest_key, manifest))
        manifest["signature"] = _b64(
            sender_sign_private.sign(
                _SENDER_SIGN_CONTEXT + _canonical_json(_manifest_unsigned(manifest))
            )
        )

        tokens: list[str] = []
        decoy_tokens: list[str] = []
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """INSERT INTO transfers
                       (transfer_id, manifest_json, expires_at, revoked, created_at, completed_at, delivery_mode)
                       VALUES (?, ?, ?, 0, ?, NULL, ?)""",
                    (transfer_id, _sqlite_json(manifest), expires_at, created_at, delivery_mode),
                )
                for index, fragment in enumerate(fragments):
                    token = secrets.token_urlsafe(32)
                    tokens.append(token)
                    db.execute(
                        """INSERT INTO fragments
                           (transfer_id, fragment_index, token_hash, ciphertext, downloads, max_uses)
                           VALUES (?, ?, ?, ?, 0, ?)""",
                        (
                            transfer_id,
                            index,
                            hashlib.sha256(token.encode("utf-8")).hexdigest(),
                            fragment,
                            max_uses,
                        ),
                    )
                # Decoy references: structurally identical signed/MACed placeholder packages
                # under a random fake transfer id; they never touch genuine fragments.
                for d_index in range(decoy_count):
                    mirror_index = secrets.randbelow(len(fragments))
                    decoy_token = secrets.token_urlsafe(32)
                    package = self._build_decoy_package(
                        recipient_x25519=recipient_x25519,
                        fingerprint=fingerprint,
                        key_authentication=key_authentication,
                        fragment_index=mirror_index,
                        fragment_length=len(fragments[mirror_index]),
                        fragment_size=int(fragment_size),
                        fragment_count=len(fragments),
                        expires_at=expires_at,
                    )
                    decoy_tokens.append(decoy_token)
                    db.execute(
                        """INSERT INTO decoy_tokens
                           (token_hash, transfer_id, package_json, expires_at, downloads, max_uses)
                           VALUES (?, ?, ?, ?, 0, ?)""",
                        (
                            hashlib.sha256(decoy_token.encode("utf-8")).hexdigest(),
                            transfer_id,
                            json.dumps(package, separators=(",", ":")),
                            expires_at,
                            max_uses,
                        ),
                    )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

        # Shuffle genuine + decoy references so the order never reveals which is which.
        combined = [(token, True) for token in tokens] + [(token, False) for token in decoy_tokens]
        secrets.SystemRandom().shuffle(combined)
        retrieval_references = [token for token, _ in combined]

        direct_payloads: list[str] = []
        if delivery_mode == "direct":
            items: list[tuple[int, bytes]] = list(enumerate(fragments))
            # Add one decoy fragment matching the first fragment's length.
            decoy_fragment = secrets.token_bytes(max(1, len(fragments[0])))
            items.append((len(fragments), decoy_fragment))
            secrets.SystemRandom().shuffle(items)
            for index, fragment in items:
                payload = {
                    "v": PROTOCOL_VERSION,
                    "m": "d",
                    "h": manifest,
                    "i": index,
                    "d": _b64(fragment),
                }
                direct_payloads.append(json.dumps(payload, separators=(",", ":"), sort_keys=True))

        return SecureTransfer(
            transfer_id=transfer_id,
            manifest=manifest,
            tokens=tokens,
            fragments=fragments,
            decoy_tokens=decoy_tokens,
            retrieval_references=retrieval_references,
            direct_payloads=direct_payloads,
        )

    @staticmethod
    def _build_decoy_package(
        *,
        recipient_x25519: bytes,
        fingerprint: str,
        key_authentication: str,
        fragment_index: int,
        fragment_length: int,
        fragment_size: int,
        fragment_count: int,
        expires_at: int,
    ) -> dict[str, Any]:
        """Build a placeholder package that matches the genuine response schema exactly."""
        fake_transfer_id = str(uuid.uuid4())
        fake_ephemeral = x25519.X25519PrivateKey.generate()
        fake_ephemeral_public = _raw_public_bytes(fake_ephemeral.public_key())
        fake_signing = ed25519.Ed25519PrivateKey.generate()
        fake_signing_public = _raw_ed_public(fake_signing.public_key())
        _, fake_manifest_key = _derive_keys(
            _raw_private_bytes(fake_ephemeral), recipient_x25519, fake_transfer_id
        )
        fake_nonce = secrets.token_bytes(12)
        # The fake manifest length is padded to resemble a genuine manifest with the
        # same field set and value widths (UUIDs, keys, hashes, timestamps).
        manifest: dict[str, Any] = {
            "version": PROTOCOL_VERSION,
            "transfer_id": fake_transfer_id,
            "cipher_suite": CIPHER_SUITE,
            "delivery_mode": "retrieval",
            "compression": "zlib",
            "nonce": _b64(fake_nonce),
            "ciphertext_length": fragment_size * fragment_count + 16,
            "fragment_size": fragment_size,
            "fragment_count": fragment_count,
            "recipient_key_fingerprint": fingerprint,
            "key_authentication": key_authentication,
            "sender_ephemeral_public_key": _b64(fake_ephemeral_public),
            "sender_signing_public_key": _b64(fake_signing_public),
            "plaintext_sha256": secrets.token_hex(32),
            "created_at": int(time.time()),
            "expires_at": expires_at,
        }
        manifest["mac"] = _b64(_manifest_mac(fake_manifest_key, manifest))
        manifest["signature"] = _b64(
            fake_signing.sign(
                _SENDER_SIGN_CONTEXT + _canonical_json(_manifest_unsigned(manifest))
            )
        )
        fake_fragment = secrets.token_bytes(max(1, fragment_length))
        return {
            "manifest": manifest,
            "fragment_index": fragment_index,
            "fragment": _b64(fake_fragment),
        }

    # -- atomic reference redemption -------------------------------------

    def _redeem_once(
        self, db: sqlite3.Connection, table: str, token_hash: str, now: int
    ) -> sqlite3.Row | None:
        # Atomic conditional UPDATE: only one concurrent caller can move
        # downloads from < max_uses to max_uses for a usable transfer.
        return db.execute(
            f"""UPDATE {table}
                SET downloads = downloads + 1
                WHERE token_hash = ?
                  AND downloads < max_uses
                  AND expires_at > ?
                RETURNING *""",
            (token_hash, now),
        ).fetchone()

    def _redeem_reference(self, token: str, now: int) -> tuple[str, dict[str, Any]] | None:
        if not isinstance(token, str) or not token or len(token) > 256:
            return None
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        for _attempt in range(5):
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    """UPDATE fragments SET downloads = downloads + 1
                       WHERE token_hash = ?
                         AND downloads < max_uses
                         AND EXISTS (
                             SELECT 1 FROM transfers t
                             WHERE t.transfer_id = fragments.transfer_id
                               AND t.revoked = 0
                               AND t.completed_at IS NULL
                               AND t.expires_at > ?
                         )
                       RETURNING transfer_id, fragment_index, ciphertext""",
                    (token_hash, now),
                ).fetchone()
                if row is not None:
                    manifest_row = db.execute(
                        "SELECT manifest_json FROM transfers WHERE transfer_id = ?",
                        (row[0],),
                    ).fetchone()
                    db.execute("COMMIT")
                    db.close()
                    if manifest_row is None:
                        return None
                    package = {
                        "manifest": json.loads(manifest_row[0]),
                        "fragment_index": int(row[1]),
                        "fragment": _b64(bytes(row[2])),
                    }
                    return "genuine", package
                decoy_row = db.execute(
                    """UPDATE decoy_tokens SET downloads = downloads + 1
                       WHERE token_hash = ?
                         AND downloads < max_uses
                         AND expires_at > ?
                       RETURNING package_json""",
                    (token_hash, now),
                ).fetchone()
                db.execute("COMMIT")
                db.close()
                if decoy_row is not None:
                    return "decoy", json.loads(decoy_row[0])
                return None
            except sqlite3.OperationalError as exc:
                try:
                    db.close()
                except Exception:
                    pass
                if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                    time.sleep(0.02)
                    continue
                raise
            except Exception:
                try:
                    db.execute("ROLLBACK")
                    db.close()
                except Exception:
                    pass
                raise
        raise PermissionError("Storage is busy; please retry.")

    def resolve_reference(self, token: str, *, now: int | None = None) -> dict[str, Any]:
        """Redeem a genuine or decoy retrieval reference.

        Returns the same response schema in both cases:
        ``{"manifest": {...}, "fragment_index": int, "fragment": b64}``.
        Raises PermissionError when the reference is unknown, expired, revoked,
        already used or belongs to a completed transfer.
        """
        current = int(time.time()) if now is None else int(now)
        result = self._redeem_reference(token, current)
        if result is None:
            raise PermissionError("Reference is unavailable.")
        _kind, package = result
        return package

    def retrieve_fragment(self, token: str, *, now: int | None = None) -> bytes:
        """Redeem a single-use genuine token and return its ciphertext fragment."""
        current = int(time.time()) if now is None else int(now)
        result = self._redeem_reference(token, current)
        if result is None:
            raise PermissionError("Fragment is unavailable.")
        kind, package = result
        if kind != "genuine":
            # Decoys never expose storage contents; fail exactly like an unknown reference.
            raise PermissionError("Fragment is unavailable.")
        return _unb64(package["fragment"])

    # -- lifecycle: revoke / complete ------------------------------------

    def revoke_transfer(self, transfer_id: str) -> bool:
        """Revoke a transfer. Outstanding references stop working immediately."""
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cursor = db.execute(
                    "UPDATE transfers SET revoked = 1 WHERE transfer_id = ?", (str(transfer_id),)
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return cursor.rowcount > 0

    def mark_completed(self, transfer_id: str) -> bool:
        """Record successful receipt and drop fragment ciphertext for this transfer."""
        current = int(time.time())
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cursor = db.execute(
                    "UPDATE transfers SET completed_at = ? WHERE transfer_id = ? AND completed_at IS NULL",
                    (current, str(transfer_id)),
                )
                db.execute("DELETE FROM fragments WHERE transfer_id = ?", (str(transfer_id),))
                db.execute("DELETE FROM decoy_tokens WHERE transfer_id = ?", (str(transfer_id),))
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return cursor.rowcount > 0

    def record_event(self, event: str, transfer_ref: str, detail: str = "") -> None:
        """Record minimal operational events without storing raw tokens."""
        safe_ref = hashlib.sha256(str(transfer_ref).encode("utf-8")).hexdigest()[:12]
        safe_detail = " ".join(str(detail).split())[:120]
        with self._connect() as db:
            db.execute(
                "INSERT INTO access_events (at, event, transfer_ref, detail) VALUES (?, ?, ?, ?)",
                (int(time.time()), str(event)[:40], safe_ref, safe_detail),
            )

    def get_transfer(self, transfer_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute(
                """SELECT manifest_json, expires_at, revoked, created_at, completed_at, delivery_mode
                   FROM transfers WHERE transfer_id = ?""",
                (str(transfer_id),),
            ).fetchone()
        if row is None:
            return None
        return {
            "manifest": json.loads(row[0]),
            "expires_at": int(row[1]),
            "revoked": bool(row[2]),
            "created_at": int(row[3] or 0),
            "completed_at": row[4],
            "delivery_mode": row[5],
        }

    # -- manifest verification and decryption ---------------------------

    @staticmethod
    def _verify_manifest(
        manifest: Mapping[str, Any],
        *,
        recipient_private_key: Union[bytes, Mapping[str, Any], str],
        now: int | None = None,
        check_expiry: bool = True,
    ) -> tuple[bytes, str]:
        """Verify manifest signature + MAC + recipient binding. Returns (encryption_key, transfer_id)."""
        if not isinstance(manifest, Mapping):
            raise ValueError("Manifest must be a JSON object.")
        required = (
            "version",
            "transfer_id",
            "cipher_suite",
            "nonce",
            "ciphertext_length",
            "fragment_size",
            "fragment_count",
            "recipient_key_fingerprint",
            "key_authentication",
            "sender_ephemeral_public_key",
            "sender_signing_public_key",
            "plaintext_sha256",
            "expires_at",
            "mac",
            "signature",
        )
        for field_name in required:
            if field_name not in manifest:
                raise ValueError(f"Manifest is missing field '{field_name}'.")
        if manifest["version"] != PROTOCOL_VERSION:
            raise ValueError(f"Unsupported protocol version: {manifest['version']!r}.")
        if manifest["cipher_suite"] != CIPHER_SUITE:
            raise ValueError("Unsupported cipher suite.")
        try:
            transfer_id = str(uuid.UUID(str(manifest["transfer_id"])))
        except (ValueError, TypeError) as exc:
            raise ValueError("Manifest transfer_id is not a valid UUID.") from exc
        if transfer_id != manifest["transfer_id"]:
            raise ValueError("Manifest transfer_id is not canonical.")

        recipient_binding = manifest["key_authentication"]
        if isinstance(recipient_private_key, (Mapping, str)):
            x_private, _signing_private, public = parse_recipient_private_bundle(
                recipient_private_key
            )
            if recipient_binding != "signed-bundle":
                raise ValueError(
                    "Manifest was created for an unauthenticated raw key; use the raw key."
                )
            if not hmac.compare_digest(
                str(manifest["recipient_key_fingerprint"]), public["fingerprint"]
            ):
                raise ValueError("Transfer is addressed to a different recipient key.")
        elif isinstance(recipient_private_key, (bytes, bytearray)):
            if len(recipient_private_key) != 32:
                raise ValueError("Invalid recipient private key length.")
            x_private = bytes(recipient_private_key)
            if recipient_binding == "signed-bundle":
                raise ValueError(
                    "This transfer requires the signed recipient key bundle to decrypt."
                )
            derived_public = _raw_public_bytes(
                x25519.X25519PrivateKey.from_private_bytes(x_private).public_key()
            )
            expected_fp = hashlib.sha256(derived_public).hexdigest()[:16]
            if not hmac.compare_digest(str(manifest["recipient_key_fingerprint"]), expected_fp):
                raise ValueError("Transfer is addressed to a different recipient key.")
        else:
            raise ValueError("Invalid recipient private key format.")

        if check_expiry:
            current = int(time.time()) if now is None else int(now)
            if int(manifest["expires_at"]) <= current:
                raise ValueError("Transfer has expired.")

        unsigned = _canonical_json(_manifest_unsigned(manifest))
        try:
            sender_public = _unb64(str(manifest["sender_ephemeral_public_key"]))
        except ValueError as exc:
            raise ValueError("Manifest authentication failed.") from exc
        try:
            encryption_key, manifest_key = _derive_keys(x_private, sender_public, transfer_id)
        except ValueError as exc:
            raise ValueError("Manifest authentication failed.") from exc
        expected_mac = _manifest_mac(manifest_key, manifest)
        try:
            supplied_mac = _unb64(str(manifest["mac"]))
        except ValueError as exc:
            raise ValueError("Manifest authentication failed.") from exc
        if not hmac.compare_digest(expected_mac, supplied_mac):
            raise ValueError("Manifest authentication failed.")

        try:
            sender_signing_public = _unb64(str(manifest["sender_signing_public_key"]))
            signature = _unb64(str(manifest["signature"]))
            if len(sender_signing_public) != 32 or len(signature) != 64:
                raise ValueError("Manifest sender key or signature has an invalid length.")
            ed25519.Ed25519PublicKey.from_public_bytes(sender_signing_public).verify(
                signature, _SENDER_SIGN_CONTEXT + unsigned
            )
        except (InvalidSignature, ValueError) as exc:
            raise ValueError("Manifest signature verification failed.") from exc
        return encryption_key, transfer_id

    @classmethod
    def decrypt_fragments(
        cls,
        manifest: Mapping[str, Any],
        fragments_by_index: Mapping[int, bytes],
        recipient_private_key: Union[bytes, Mapping[str, Any], str],
        *,
        now: int | None = None,
        check_expiry: bool = True,
    ) -> tuple[str, bytes]:
        """Authenticate manifest, reassemble fragments, decrypt, decompress, verify SHA-256.

        Returns ``(filename, plaintext)``. No plaintext is released before the
        AES-GCM tag and the plaintext SHA-256 both verify.
        """
        encryption_key, transfer_id = cls._verify_manifest(
            manifest, recipient_private_key=recipient_private_key, now=now, check_expiry=check_expiry
        )
        fragment_count = int(manifest["fragment_count"])
        if fragment_count <= 0:
            raise ValueError("Manifest fragment_count is invalid.")
        if sorted(int(k) for k in fragments_by_index.keys()) != list(range(fragment_count)):
            raise ValueError(
                f"Fragment set is incomplete or has unexpected indices "
                f"(expected 0..{fragment_count - 1})."
            )
        ciphertext = b"".join(
            bytes(fragments_by_index[index]) for index in range(fragment_count)
        )
        if len(ciphertext) != int(manifest["ciphertext_length"]):
            raise ValueError("Reassembled ciphertext length does not match the manifest.")
        if len(ciphertext) > int(manifest["fragment_size"]) * fragment_count:
            raise ValueError("Ciphertext exceeds the declared fragment capacity.")
        aad = _canonical_json(_manifest_unsigned(manifest))
        try:
            inner = AESGCM(encryption_key).decrypt(
                _unb64(str(manifest["nonce"])), ciphertext, aad
            )
        except InvalidTag as exc:
            raise ValueError("Ciphertext authentication failed.") from exc
        filename, plaintext = _open_inner_package(inner, str(manifest["plaintext_sha256"]))
        return filename, plaintext

    @classmethod
    def decrypt_transfer(
        cls,
        manifest: Mapping[str, Any],
        tokens: Iterable[str],
        store: "SecureTransferStore",
        recipient_private_key: Union[bytes, Mapping[str, Any], str],
        *,
        now: int | None = None,
        check_expiry: bool = True,
    ) -> bytes:
        """Retrieve fragments by genuine token (consuming them) and decrypt the transfer."""
        fragment_count = int(manifest.get("fragment_count", 0))
        token_list = list(tokens)
        if fragment_count <= 0 or len(token_list) != fragment_count:
            raise ValueError("A token is required for every fragment in the manifest.")
        fragments_by_index: dict[int, bytes] = {}
        for index, token in enumerate(token_list):
            fragments_by_index[index] = store.retrieve_fragment(token, now=now)
        try:
            _filename, plaintext = cls.decrypt_fragments(
                manifest,
                fragments_by_index,
                recipient_private_key,
                now=now,
                check_expiry=check_expiry,
            )
        finally:
            pass
        return plaintext

    @classmethod
    def open_transfer(
        cls,
        manifest: Mapping[str, Any],
        tokens: Iterable[str],
        store: "SecureTransferStore",
        recipient_private_key: Union[bytes, Mapping[str, Any], str],
        *,
        now: int | None = None,
        check_expiry: bool = True,
    ) -> tuple[str, bytes]:
        """Like decrypt_transfer but also returns the authenticated original filename."""
        fragment_count = int(manifest.get("fragment_count", 0))
        token_list = list(tokens)
        if fragment_count <= 0 or len(token_list) != fragment_count:
            raise ValueError("A token is required for every fragment in the manifest.")
        fragments_by_index = {
            index: store.retrieve_fragment(token, now=now)
            for index, token in enumerate(token_list)
        }
        filename, plaintext = cls.decrypt_fragments(
            manifest,
            fragments_by_index,
            recipient_private_key,
            now=now,
            check_expiry=check_expiry,
        )
        store.mark_completed(str(manifest["transfer_id"]))
        return filename, plaintext

    # -- direct-payload mode helpers ------------------------------------

    @staticmethod
    def parse_direct_payload(raw_text: str) -> dict[str, Any]:
        try:
            payload = json.loads(raw_text)
        except (ValueError, TypeError) as exc:
            raise ValueError("QR payload is not valid JSON.") from exc
        if not isinstance(payload, dict):
            raise ValueError("QR payload must be a JSON object.")
        if payload.get("v") != PROTOCOL_VERSION or payload.get("m") != "d":
            raise ValueError("QR payload is not a secure direct-mode payload.")
        if "h" not in payload or "i" not in payload or "d" not in payload:
            raise ValueError("QR payload is missing required fields.")
        return payload

    @classmethod
    def decrypt_direct_payloads(
        cls,
        payloads: Iterable[Mapping[str, Any]],
        recipient_private_key: Union[bytes, Mapping[str, Any], str],
        *,
        now: int | None = None,
        check_expiry: bool = True,
    ) -> tuple[str, bytes]:
        """Validate a set of decoded direct-mode payloads and decrypt the transfer."""
        payload_list = list(payloads)
        if not payload_list:
            raise ValueError("No QR payloads were supplied.")
        manifests = [payload["h"] for payload in payload_list]
        reference_manifest = manifests[0]
        reference_canonical = _canonical_json(reference_manifest)
        for manifest in manifests[1:]:
            if _canonical_json(manifest) != reference_canonical:
                raise ValueError("QR payloads belong to different or inconsistent transfers.")
        try:
            fragment_count = int(reference_manifest.get("fragment_count", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("Manifest fragment_count is invalid.") from exc
        if fragment_count <= 0:
            raise ValueError("Manifest fragment_count is invalid.")
        fragments: dict[int, bytes] = {}
        for payload in payload_list:
            index = payload.get("i")
            if not isinstance(index, int) or isinstance(index, bool):
                raise ValueError("QR payload fragment index is invalid.")
            fragment = _unb64(str(payload.get("d", "")))
            if not fragment:
                raise ValueError("QR payload fragment is empty.")
            if index >= fragment_count:
                # Indices outside 0..fragment_count-1 are decoy/padding payloads;
                # they are ignored and can never contribute bytes to the transfer.
                continue
            if index in fragments:
                raise ValueError(f"Duplicate fragment index {index}.")
            fragments[index] = fragment
        if sorted(fragments.keys()) != list(range(fragment_count)):
            raise ValueError(
                f"Fragment set is incomplete or invalid (expected indices 0..{fragment_count - 1})."
            )
        return cls.decrypt_fragments(
            reference_manifest,
            fragments,
            recipient_private_key,
            now=now,
            check_expiry=check_expiry,
        )


def store_from_env(default_path: str | Path = "secure_transfers.db") -> SecureTransferStore:
    """Create the store using SECURE_DB_PATH from the environment when present."""
    return SecureTransferStore(os.environ.get("SECURE_DB_PATH", str(default_path)))
