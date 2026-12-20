import base64
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import zipfile
from collections import deque
from contextlib import contextmanager
from pathlib import Path

from flask import (
    Flask,
    abort,
    jsonify,
    make_response,
    render_template,
    request,
    send_file,
    send_from_directory,
    url_for,
)

from secure_protocol import (
    SECURE_QR_FRAGMENT_SIZE,
    SecureTransferStore,
    format_fingerprint,
    generate_recipient_bundle,
    parse_recipient_bundle,
    store_from_env,
)
from web_protocol import (
    MAX_UPLOAD_BYTES,
    decode_web_payload,
    decode_web_qr_image,
    encode_web_transfer,
    generate_dummy_output_with_filename,
    reconstruct_web_transfer,
    validate_web_transfer_consistency,
)


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        return default
    return value if value >= minimum else default


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

QR_OUTPUT_DIR = Path(os.environ.get("QR_OUTPUT_DIR", "web_generated_qr"))
SECURE_QR_OUTPUT_DIR = Path(os.environ.get("SECURE_QR_OUTPUT_DIR", "secure_generated_qr"))
TRANSFER_TTL_SECONDS = _env_int("TRANSFER_TTL_SECONDS", 900)
DOWNLOAD_TTL_SECONDS = _env_int("DOWNLOAD_TTL_SECONDS", 900)
CLEANUP_INTERVAL_SECONDS = _env_int("CLEANUP_INTERVAL_SECONDS", 30)
SECURE_RATE_LIMIT = _env_int("SECURE_RATE_LIMIT", 60)
SECURE_RATE_WINDOW = _env_int("SECURE_RATE_WINDOW_SECONDS", 60)

ACTIVE_TRANSFERS = {}
DOWNLOADS = {}
SECURE_QR_DIRS = {}
_TRANSFER_LOCKS: dict[str, threading.Lock] = {}
_STATE_LOCK = threading.Lock()
_last_cleanup = 0.0

_secure_store: SecureTransferStore | None = None
_secure_store_lock = threading.Lock()


class SlidingWindowLimiter:
    """In-memory per-client sliding-window rate limiter."""

    def __init__(self, limit: int = 60, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._events.clear()

    def check(self, key: str, now: float | None = None) -> tuple[bool, int]:
        current = time.time() if now is None else now
        cutoff = current - self.window_seconds
        with self._lock:
            bucket = self._events.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int(bucket[0] + self.window_seconds - current) + 1)
                return False, retry_after
            bucket.append(current)
            # Opportunistically discard idle buckets to bound memory.
            if len(self._events) > 1024:
                for stale_key in [k for k, v in self._events.items() if not v][:256]:
                    self._events.pop(stale_key, None)
            return True, 0


SECURE_RATE_LIMITER = SlidingWindowLimiter(SECURE_RATE_LIMIT, SECURE_RATE_WINDOW)


def get_secure_store() -> SecureTransferStore:
    global _secure_store
    with _secure_store_lock:
        if _secure_store is None:
            _secure_store = store_from_env()
        return _secure_store


def _client_key() -> str:
    return request.remote_addr or "unknown"


def _lock_for(transfer_id: str) -> threading.Lock:
    with _STATE_LOCK:
        lock = _TRANSFER_LOCKS.get(transfer_id)
        if lock is None:
            lock = threading.Lock()
            _TRANSFER_LOCKS[transfer_id] = lock
        return lock


@contextmanager
def _locked_transfer(transfer_id: str, registry: dict):
    lock = _lock_for(transfer_id)
    with lock:
        item = registry.get(transfer_id)
        yield item


def _delete_directory(path_str: str) -> None:
    path = Path(path_str).resolve()
    base = Path(QR_OUTPUT_DIR).resolve()
    secure_base = Path(SECURE_QR_OUTPUT_DIR).resolve()
    allowed = False
    for root in (base, secure_base):
        try:
            path.relative_to(root)
            allowed = root != path
        except ValueError:
            continue
    if allowed and path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def cleanup_expired(now: float | None = None) -> dict[str, int]:
    """Remove expired in-memory transfers, downloads and generated QR directories.

    Directories belonging to a transfer whose download/serve lock is held are
    skipped this round so an in-flight download is never interrupted.
    """
    current = time.time() if now is None else now
    removed = {"transfers": 0, "downloads": 0, "secure_qr_dirs": 0}

    with _STATE_LOCK:
        expired_transfers = [
            transfer_id
            for transfer_id, item in ACTIVE_TRANSFERS.items()
            if item.get("created_at", 0) + TRANSFER_TTL_SECONDS <= current
        ]
        expired_downloads = [
            token
            for token, item in DOWNLOADS.items()
            if item.get("expires_at", 0) <= current
        ]
        expired_secure_dirs = [
            transfer_id
            for transfer_id, item in SECURE_QR_DIRS.items()
            if item.get("created_at", 0) + TRANSFER_TTL_SECONDS <= current
        ]

    for token in expired_downloads:
        with _STATE_LOCK:
            DOWNLOADS.pop(token, None)
        removed["downloads"] += 1

    for transfer_id in expired_transfers:
        lock = _lock_for(transfer_id)
        if not lock.acquire(blocking=False):
            continue
        try:
            with _STATE_LOCK:
                item = ACTIVE_TRANSFERS.pop(transfer_id, None)
            if item is not None:
                _delete_directory(item.get("transfer_dir", ""))
                removed["transfers"] += 1
        finally:
            lock.release()

    for transfer_id in expired_secure_dirs:
        lock = _lock_for(transfer_id)
        if not lock.acquire(blocking=False):
            continue
        try:
            with _STATE_LOCK:
                item = SECURE_QR_DIRS.pop(transfer_id, None)
            if item is not None:
                _delete_directory(item.get("transfer_dir", ""))
                removed["secure_qr_dirs"] += 1
        finally:
            lock.release()

    try:
        get_secure_store().cleanup_expired(int(current))
    except Exception:
        pass
    return removed


@app.before_request
def _periodic_cleanup_and_headers():
    global _last_cleanup
    now = time.time()
    if now - _last_cleanup >= CLEANUP_INTERVAL_SECONDS:
        _last_cleanup = now
        try:
            cleanup_expired(now)
        except Exception:
            app.logger.exception("Cleanup failed")


@app.after_request
def _security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path.startswith("/secure"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# ---------------------------------------------------------------------------
# Baseline puzzle path (protocol v2, obfuscation demo - NOT encryption)
# ---------------------------------------------------------------------------


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/sender", methods=["GET", "POST"])
def sender():
    error = None
    result = None

    if request.method == "POST":
        uploaded_file = request.files.get("file")

        if not uploaded_file or not uploaded_file.filename:
            error = "Please select a file."
        else:
            file_bytes = uploaded_file.read()

            try:
                transfer = encode_web_transfer(
                    file_bytes=file_bytes,
                    filename=uploaded_file.filename,
                    output_dir=QR_OUTPUT_DIR,
                    chunk_size=700,
                )
                transfer["created_at"] = time.time()
                with _STATE_LOCK:
                    ACTIVE_TRANSFERS[transfer["transfer_id"]] = transfer

                qr_images = []
                for file_path in transfer["generated_files"]:
                    filename = Path(file_path).name
                    qr_images.append(
                        {
                            "filename": filename,
                            "url": url_for(
                                "qr_image",
                                transfer_id=transfer["transfer_id"],
                                filename=filename,
                            ),
                        }
                    )

                result = {
                    "transfer_id": transfer["transfer_id"],
                    "original_filename": transfer["original_filename"],
                    "total_qrs": transfer["total_qrs"],
                    "real_chunk_count": transfer["real_chunk_count"],
                    "original_sha256": transfer["original_sha256"],
                    "correct_sequence": " - ".join(transfer["correct_sequence"]),
                    "qr_images": qr_images,
                }

            except (ValueError, OSError, RuntimeError) as exc:
                error = str(exc)

    return render_template("sender.html", error=error, result=result)


@app.route("/receiver", methods=["GET", "POST"])
def receiver():
    error = None
    result = None

    if request.method == "POST":
        sequence_text = request.form.get("sequence", "").strip()
        sequence_parts = [part for part in re.split(r"[\s,;-]+", sequence_text) if part]

        if not sequence_parts or any(
            len(part) != 1 or part not in "123456789" for part in sequence_parts
        ):
            error = "Enter a valid numeric sequence, such as 7 - 2 - 5 - 1."

        else:
            uploaded_files = [
                item
                for item in request.files.getlist("qr_files")
                if item and item.filename
            ]

            if len(uploaded_files) < 2 or len(uploaded_files) > 9:
                error = "Upload all QR images. The transfer must contain 2 to 9 QR codes."

            else:
                try:
                    payloads = []
                    with tempfile.TemporaryDirectory(prefix="qr_receiver_") as temp_dir:
                        for index, uploaded in enumerate(uploaded_files):
                            extension = Path(uploaded.filename).suffix.lower()
                            if extension not in {".png", ".jpg", ".jpeg"}:
                                raise ValueError(
                                    f"Unsupported image format: {uploaded.filename}"
                                )
                            image_path = (
                                Path(temp_dir) / f"qr_upload_{index + 1}{extension}"
                            )
                            uploaded.save(image_path)
                            raw_payload = decode_web_qr_image(image_path)
                            payload = decode_web_payload(
                                raw_payload, source_name=image_path.name
                            )
                            payloads.append(payload)

                    validate_web_transfer_consistency(payloads)
                    transfer_id = payloads[0]["transfer_id"]
                    with _STATE_LOCK:
                        transfer = ACTIVE_TRANSFERS.get(transfer_id)

                    if transfer is None:
                        raise ValueError(
                            "Transfer not found, or it has expired. The sender must generate "
                            "the QR collection on this running website first."
                        )

                    success, output_bytes = reconstruct_web_transfer(
                        payloads=payloads,
                        submitted_sequence=sequence_parts,
                        expected_sequence=transfer["correct_sequence"],
                        decoy_identifier=transfer["decoy_identifier"],
                    )

                    original_filename = transfer["original_filename"]
                    if success:
                        download_filename = original_filename
                    else:
                        download_filename, output_bytes = (
                            generate_dummy_output_with_filename(original_filename)
                        )

                    download_token = secrets.token_urlsafe(24)
                    with _STATE_LOCK:
                        DOWNLOADS[download_token] = {
                            "bytes": output_bytes,
                            "filename": download_filename,
                            "mime_type": (
                                mimetypes.guess_type(download_filename)[0]
                                or "application/octet-stream"
                            ),
                            "expires_at": time.time() + DOWNLOAD_TTL_SECONDS,
                        }

                    result = {
                        "status": "Reconstruction completed",
                        "download_url": url_for("download_file", token=download_token),
                    }

                except (ValueError, FileNotFoundError, OSError) as exc:
                    error = str(exc)

    return render_template("receiver.html", error=error, result=result)


@app.route("/qr/<transfer_id>/<filename>")
def qr_image(transfer_id, filename):
    with _locked_transfer(transfer_id, ACTIVE_TRANSFERS) as transfer:
        if transfer is None:
            abort(404)
        allowed_files = {Path(path).name for path in transfer["generated_files"]}
        if filename not in allowed_files:
            abort(404)
        return send_from_directory(
            transfer["transfer_dir"], filename, mimetype="image/png"
        )


@app.route("/download-qrs/<transfer_id>")
def download_qr_collection(transfer_id):
    with _locked_transfer(transfer_id, ACTIVE_TRANSFERS) as transfer:
        if transfer is None:
            abort(404)
        transfer_dir = Path(transfer["transfer_dir"]).resolve()
        generated_files = transfer.get("generated_files", [])
        if not generated_files:
            abort(404)
        archive_buffer = io.BytesIO()
        try:
            with zipfile.ZipFile(
                archive_buffer, mode="w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                for generated_path in generated_files:
                    qr_path = Path(generated_path).resolve()
                    if qr_path.parent != transfer_dir or not qr_path.is_file():
                        abort(404)
                    archive.write(qr_path, arcname=qr_path.name)
        except (OSError, zipfile.BadZipFile):
            abort(404)
    archive_buffer.seek(0)
    return send_file(
        archive_buffer,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"qr_collection_{transfer_id[:8]}.zip",
    )


@app.route("/download/<token>")
def download_file(token):
    now = time.time()
    with _STATE_LOCK:
        item = DOWNLOADS.get(token)
        if item is not None and item.get("expires_at", 0) <= now:
            DOWNLOADS.pop(token, None)
            item = None
        elif item is not None:
            DOWNLOADS.pop(token, None)
    if item is None:
        abort(404)
    return send_file(
        io.BytesIO(item["bytes"]),
        mimetype=item["mime_type"],
        as_attachment=True,
        download_name=item["filename"],
    )


# ---------------------------------------------------------------------------
# Secure path (protocol v3, authenticated encryption)
# ---------------------------------------------------------------------------


def _render_qr_png(text: str) -> bytes:
    import qrcode
    from qrcode.constants import ERROR_CORRECT_M

    qr = qrcode.QRCode(
        version=None, error_correction=ERROR_CORRECT_M, box_size=10, border=4
    )
    qr.add_data(text)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


@app.route("/secure/keys", methods=["GET", "POST"])
def secure_keys():
    error = None
    bundle = None
    if request.method == "POST":
        try:
            generated = generate_recipient_bundle()
            bundle = {
                "public_json": generated.public_json(),
                "private_json": generated.private_json(),
                "fingerprint": format_fingerprint(generated.fingerprint),
            }
        except Exception as exc:
            error = f"Could not generate keys: {exc}"
    return render_template("secure_keys.html", error=error, bundle=bundle)


@app.route("/secure/sender", methods=["GET", "POST"])
def secure_sender():
    error = None
    result = None
    if request.method == "POST":
        mode = request.form.get("mode", "retrieval")
        bundle_text = request.form.get("recipient_bundle", "").strip()
        uploaded_file = request.files.get("file")

        if not uploaded_file or not uploaded_file.filename:
            error = "Please select a file."
        elif not bundle_text:
            error = "Paste the recipient's public key bundle."
        elif mode not in ("retrieval", "direct"):
            error = "Choose a valid delivery mode."
        else:
            try:
                parse_recipient_bundle(bundle_text)
                file_bytes = uploaded_file.read()
                if len(file_bytes) == 0:
                    raise ValueError("Cannot encode an empty file.")
                store = get_secure_store()
                transfer = store.create_transfer(
                    file_bytes,
                    uploaded_file.filename,
                    bundle_text,
                    ttl_seconds=TRANSFER_TTL_SECONDS,
                    fragment_size=SECURE_QR_FRAGMENT_SIZE,
                    delivery_mode=mode,
                    decoy_count=1 if mode == "retrieval" else 0,
                )
                transfer_dir = SECURE_QR_OUTPUT_DIR / transfer.transfer_id
                transfer_dir.mkdir(parents=True, exist_ok=False)
                texts = (
                    transfer.direct_payloads
                    if mode == "direct"
                    else [
                        json.dumps({"v": "3.0", "m": "r", "r": token}, separators=(",", ":"))
                        for token in transfer.retrieval_references
                    ]
                )
                generated_files = []
                for index, text in enumerate(texts, start=1):
                    png = _render_qr_png(text)
                    qr_name = f"qr_secure_{transfer.transfer_id[:8]}_{index:02d}.png"
                    (transfer_dir / qr_name).write_bytes(png)
                    generated_files.append(str(transfer_dir / qr_name))
                SECURE_QR_DIRS[transfer.transfer_id] = {
                    "transfer_dir": str(transfer_dir),
                    "generated_files": generated_files,
                    "created_at": time.time(),
                }
                qr_images = [
                    {
                        "filename": Path(path).name,
                        "url": url_for(
                            "secure_qr_image",
                            transfer_id=transfer.transfer_id,
                            filename=Path(path).name,
                        ),
                    }
                    for path in generated_files
                ]
                result = {
                    "transfer_id": transfer.transfer_id,
                    "mode": mode,
                    "total_qrs": len(qr_images),
                    "fingerprint": format_fingerprint(
                        transfer.manifest["recipient_key_fingerprint"]
                    ),
                    "expires_at": transfer.manifest["expires_at"],
                    "qr_images": qr_images,
                    "download_zip_url": url_for(
                        "secure_download_qr_collection", transfer_id=transfer.transfer_id
                    ),
                }
                store.record_event("created", transfer.transfer_id, f"mode={mode}")
            except (ValueError, OSError, RuntimeError) as exc:
                error = str(exc)
    return render_template("secure_sender.html", error=error, result=result)


@app.route("/secure/qr/<transfer_id>/<filename>")
def secure_qr_image(transfer_id, filename):
    with _locked_transfer(transfer_id, SECURE_QR_DIRS) as entry:
        if entry is None:
            abort(404)
        allowed_files = {Path(path).name for path in entry["generated_files"]}
        if filename not in allowed_files:
            abort(404)
        return send_from_directory(
            entry["transfer_dir"], filename, mimetype="image/png"
        )


@app.route("/secure/download-qrs/<transfer_id>")
def secure_download_qr_collection(transfer_id):
    with _locked_transfer(transfer_id, SECURE_QR_DIRS) as entry:
        if entry is None:
            abort(404)
        transfer_dir = Path(entry["transfer_dir"]).resolve()
        archive_buffer = io.BytesIO()
        try:
            with zipfile.ZipFile(
                archive_buffer, mode="w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                for generated_path in entry["generated_files"]:
                    qr_path = Path(generated_path).resolve()
                    if qr_path.parent != transfer_dir or not qr_path.is_file():
                        abort(404)
                    archive.write(qr_path, arcname=qr_path.name)
        except (OSError, zipfile.BadZipFile):
            abort(404)
    archive_buffer.seek(0)
    return send_file(
        archive_buffer,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"secure_qr_collection_{transfer_id[:8]}.zip",
    )


@app.route("/secure/retrieve", methods=["POST"])
def secure_retrieve_reference():
    """Resolve one opaque reference (genuine fragment or decoy) to a fragment package.

    Genuine and decoy references share this single isolated handler and receive an
    identical response schema, status code and headers, so the response does not
    disclose whether a genuine fragment exists.
    """
    allowed, retry_after = SECURE_RATE_LIMITER.check(_client_key())
    if not allowed:
        response = jsonify({"error": "Too many requests. Please slow down."})
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response

    payload = request.get_json(silent=True) or request.form
    reference = str(payload.get("reference", "")).strip()
    if not reference or len(reference) > 256:
        return jsonify({"error": "Reference is unavailable."}), 404
    store = get_secure_store()
    try:
        package = store.resolve_reference(reference)
    except PermissionError:
        return jsonify({"error": "Reference is unavailable."}), 404
    store.record_event("reference", reference, "resolved")
    response = jsonify(package)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/secure/receiver", methods=["GET", "POST"])
def secure_receiver():
    error = None
    result = None
    if request.method == "POST":
        mode = request.form.get("mode", "direct")
        private_text = request.form.get("private_bundle", "").strip()
        if not private_text:
            error = "Paste your private key bundle."
        elif mode not in ("direct", "retrieval"):
            error = "Choose a valid receive mode."
        else:
            allowed, retry_after = SECURE_RATE_LIMITER.check(_client_key())
            if not allowed:
                error = f"Too many requests. Try again in {retry_after} seconds."
            else:
                try:
                    store = get_secure_store()
                    if mode == "direct":
                        uploaded_files = [
                            item
                            for item in request.files.getlist("qr_files")
                            if item and item.filename
                        ]
                        if not uploaded_files:
                            raise ValueError("Upload the QR code images.")
                        payloads = []
                        with tempfile.TemporaryDirectory(prefix="qr_secure_") as temp_dir:
                            for index, uploaded in enumerate(uploaded_files):
                                extension = Path(uploaded.filename).suffix.lower()
                                if extension not in {".png", ".jpg", ".jpeg"}:
                                    raise ValueError(
                                        f"Unsupported image format: {uploaded.filename}"
                                    )
                                image_path = Path(temp_dir) / f"qr_{index + 1}{extension}"
                                uploaded.save(image_path)
                                raw_text = decode_web_qr_image(image_path)
                                payloads.append(
                                    store.parse_direct_payload(raw_text)
                                )
                        filename, plaintext = store.decrypt_direct_payloads(
                            payloads, private_text
                        )
                        transfer_id = payloads[0]["h"]["transfer_id"]
                        store.mark_completed(transfer_id)
                        store.record_event("received", transfer_id, "mode=direct")
                    else:
                        references = [
                            part
                            for part in re.split(r"[\s,;]+", request.form.get("references", ""))
                            if part
                        ]
                        if not references:
                            raise ValueError("Paste the retrieval references.")
                        packages = [store.resolve_reference(ref) for ref in references]
                        # Group by authenticated manifest. A decoy reference carries its own
                        # signed placeholder manifest, so it forms a separate (incomplete)
                        # group and is simply never a decryption candidate.
                        groups: dict[str, dict] = {}
                        for package in packages:
                            manifest = package["manifest"]
                            canonical = json.dumps(manifest, separators=(",", ":"), sort_keys=True)
                            group = groups.setdefault(
                                canonical, {"manifest": manifest, "fragments": {}}
                            )
                            idx = int(package["fragment_index"])
                            if idx in group["fragments"]:
                                raise ValueError(f"Duplicate fragment index {idx}.")
                            group["fragments"][idx] = base64.urlsafe_b64decode(
                                str(package["fragment"]).encode("ascii")
                            )
                        complete_groups = []
                        for group in groups.values():
                            fc = int(group["manifest"].get("fragment_count", 0))
                            if fc > 0 and sorted(group["fragments"].keys()) == list(range(fc)):
                                complete_groups.append(group)
                        if not complete_groups:
                            raise ValueError(
                                "The references are incomplete. Supply every reference for "
                                "this transfer."
                            )
                        # Try each complete candidate; placeholder/decoy groups fail
                        # authenticated decryption and never release plaintext.
                        successes = []
                        last_error: Exception | None = None
                        for candidate in complete_groups:
                            try:
                                fname, data = store.decrypt_fragments(
                                    candidate["manifest"], candidate["fragments"], private_text
                                )
                                successes.append(
                                    (candidate["manifest"]["transfer_id"], fname, data)
                                )
                            except ValueError as exc:
                                last_error = exc
                        if len(successes) > 1:
                            raise ValueError(
                                "References from more than one complete transfer were supplied."
                            )
                        if not successes:
                            raise last_error or ValueError("Could not reconstruct the file.")
                        transfer_id, filename, plaintext = successes[0]
                        store.mark_completed(transfer_id)
                        store.record_event("received", transfer_id, "mode=retrieval")

                    download_token = secrets.token_urlsafe(24)
                    with _STATE_LOCK:
                        DOWNLOADS[download_token] = {
                            "bytes": plaintext,
                            "filename": filename,
                            "mime_type": (
                                mimetypes.guess_type(filename)[0]
                                or "application/octet-stream"
                            ),
                            "expires_at": time.time() + DOWNLOAD_TTL_SECONDS,
                        }
                    result = {
                        "filename": filename,
                        "size": len(plaintext),
                        "download_url": url_for("download_file", token=download_token),
                    }
                except (ValueError, PermissionError, OSError, RuntimeError) as exc:
                    error = str(exc)
                except Exception:
                    # Never leak internals (or partial plaintext) on unexpected failures.
                    error = (
                        "Could not reconstruct the file. Check that you supplied the "
                        "matching private key bundle and every QR code or reference."
                    )

    return render_template("secure_receiver.html", error=error, result=result)


@app.errorhandler(413)
def file_too_large(error):
    return f"Upload exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.", 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
