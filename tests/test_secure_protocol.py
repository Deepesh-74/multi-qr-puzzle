from pathlib import Path

import pytest

from secure_protocol import SecureTransferStore, generate_recipient_keypair


def test_persistent_encrypted_transfer_round_trip(tmp_path: Path) -> None:
    private_key, public_key = generate_recipient_keypair()
    store = SecureTransferStore(tmp_path / "transfers.db")
    source = b"prototype payload" * 100

    transfer = store.create_transfer(
        source, "report.bin", public_key, ttl_seconds=60, fragment_size=64
    )

    restored = store.decrypt_transfer(transfer.manifest, transfer.tokens, store, private_key)

    assert restored == source
    assert transfer.manifest["fragment_count"] > 1


def test_fragment_token_is_single_use(tmp_path: Path) -> None:
    _, public_key = generate_recipient_keypair()
    store = SecureTransferStore(tmp_path / "transfers.db")
    transfer = store.create_transfer(b"one use", "note.txt", public_key, ttl_seconds=60)

    assert store.retrieve_fragment(transfer.tokens[0])
    with pytest.raises(PermissionError):
        store.retrieve_fragment(transfer.tokens[0])


def test_manifest_rejects_modified_metadata(tmp_path: Path) -> None:
    private_key, public_key = generate_recipient_keypair()
    store = SecureTransferStore(tmp_path / "transfers.db")
    transfer = store.create_transfer(b"authenticated", "note.txt", public_key, ttl_seconds=60)
    manifest = dict(transfer.manifest)
    manifest["filename"] = "tampered.txt"

    with pytest.raises(ValueError, match="Manifest authentication failed"):
        store.decrypt_transfer(manifest, transfer.tokens, store, private_key)


def test_dummy_download_uses_generic_name_for_unsupported_extensions() -> None:
    from web_protocol import generate_dummy_output_with_filename, resolve_dummy_download_filename

    filename, payload = generate_dummy_output_with_filename("archive.zip")

    assert filename == resolve_dummy_download_filename("archive.zip")
    assert filename.endswith("_generic_dummy.txt")
    assert b"GENERIC DUMMY PLACEHOLDER FILE" in payload


def test_flask_app_pages_and_sender_receiver_round_trip(tmp_path: Path, monkeypatch) -> None:
    import io
    import re

    import app as app_module

    monkeypatch.setattr(app_module, "QR_OUTPUT_DIR", tmp_path)
    app_module.ACTIVE_TRANSFERS.clear()
    app_module.DOWNLOADS.clear()
    client = app_module.app.test_client()

    for route in ("/", "/sender", "/receiver"):
        assert client.get(route).status_code == 200

    original = b"multi-qr round trip payload " * 160
    response = client.post(
        "/sender",
        data={"file": (io.BytesIO(original), "sample.txt")},
        content_type="multipart/form-data",
    )
    page = response.get_data(as_text=True)
    transfer_id = re.search(r"Transfer ID</td><td><code>([^<]+)</code>", page).group(1)
    sequence = re.search(r"Correct order</td><td><code>([^<]+)</code>", page).group(1)

    images = sorted((tmp_path / transfer_id).glob("*.png"))
    uploads = [(io.BytesIO(image.read_bytes()), image.name) for image in images]

    response = client.post(
        "/receiver",
        data={"sequence": sequence, "qr_files": uploads},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert "Reconstruction completed" in response.get_data(as_text=True)

    token = next(iter(app_module.DOWNLOADS))
    downloaded = client.get(f"/download/{token}")
    assert downloaded.data == original
    assert client.get(f"/download/{token}").status_code == 404


def test_flask_app_wrong_sequence_gets_dummy_and_rejects_bad_requests(tmp_path: Path, monkeypatch) -> None:
    import io
    import os
    import re

    import app as app_module

    monkeypatch.setattr(app_module, "QR_OUTPUT_DIR", tmp_path)
    app_module.ACTIVE_TRANSFERS.clear()
    app_module.DOWNLOADS.clear()
    client = app_module.app.test_client()

    original = os.urandom(2600)
    response = client.post(
        "/sender",
        data={"file": (io.BytesIO(original), "blob.bin")},
        content_type="multipart/form-data",
    )
    page = response.get_data(as_text=True)
    transfer_id = re.search(r"Transfer ID</td><td><code>([^<]+)</code>", page).group(1)
    sequence = re.search(r"Correct order</td><td><code>([^<]+)</code>", page).group(1)
    images = sorted((tmp_path / transfer_id).glob("*.png"))

    uploads = [(io.BytesIO(image.read_bytes()), image.name) for image in images]
    response = client.post(
        "/receiver",
        data={"sequence": " - ".join(reversed(sequence.split(" - "))), "qr_files": uploads},
        content_type="multipart/form-data",
    )
    page = response.get_data(as_text=True)
    assert "Reconstruction completed" in page
    token = next(iter(app_module.DOWNLOADS))
    downloaded = client.get(f"/download/{token}")
    assert downloaded.data != original
    assert "blob_generic_dummy.txt" in downloaded.headers["Content-Disposition"]

    assert client.get(f"/qr/{transfer_id}/..%2F..%2Fetc%2Fpasswd").status_code == 404
    too_large = io.BytesIO(b"a" * (11 * 1024 * 1024))
    response = client.post(
        "/sender",
        data={"file": (too_large, "big.txt")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 413
