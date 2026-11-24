"""Криптографічна регресія без реєстрації експериментальних HTTP-маршрутів."""
from dataclasses import replace
import json
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import crypto_lab
from app.main import app
from app.repositories.secure_note_repository import EncryptedNote, SecureNoteRepository
from app.security.adapters import CiphertextError, open_bytes, seal_bytes
from app.security.context import note_aad
from app.security.keys import create_process_key


def _seal_note(key_state, repository, student_id, note_id, text, nonce=None):
    nonce = key_state.nonces.next() if nonce is None else nonce
    algorithm = "AES-256-GCM"
    aad = note_aad(student_id, note_id, algorithm, key_state.key_id)
    ciphertext, tag = seal_bytes(
        "cryptography", algorithm, key_state.key, nonce, text.encode("utf-8"), aad
    )
    note = EncryptedNote(
        version=1,
        student_id=student_id,
        note_id=note_id,
        algorithm=algorithm,
        backend="cryptography",
        key_id=key_state.key_id,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
    )
    repository.add(note)
    return note


def _open_note(key_state, note):
    aad = note_aad(note.student_id, note.note_id, note.algorithm, note.key_id)
    return open_bytes(
        note.backend, note.algorithm, key_state.key, note.nonce,
        note.ciphertext, note.tag, aad,
    )


def test_old_student_and_experimental_routes_are_absent():
    paths = app.openapi()["paths"]
    assert "/api/v1/students" not in paths
    assert "/api/v1/lab/crypto/benchmark-results" not in paths
    with TestClient(app) as client:
        assert client.get("/api/v1/students").status_code == 404
        assert client.get("/api/v1/lab/crypto/benchmark-results").status_code == 404


def test_authenticated_envelope_round_trip_keeps_plaintext_out_of_storage():
    key_state = create_process_key()
    repository = SecureNoteRepository()
    student_id, note_id = uuid4(), uuid4()
    plaintext = "Confidential student information"
    stored = _seal_note(key_state, repository, student_id, note_id, plaintext)

    assert len(stored.nonce) == 12 and len(stored.tag) == 16
    assert stored.ciphertext != plaintext.encode("utf-8")
    assert plaintext.encode("utf-8") not in stored.ciphertext
    assert repository.get(student_id, note_id) == stored
    assert _open_note(key_state, stored).decode("utf-8") == plaintext


def test_authentication_rejects_tampering_and_changed_context():
    key_state = create_process_key()
    repository = SecureNoteRepository()
    note = _seal_note(key_state, repository, uuid4(), uuid4(), "Secret note")
    changed_tag = replace(note, tag=bytes([note.tag[0] ^ 1]) + note.tag[1:])

    with pytest.raises(CiphertextError):
        _open_note(key_state, changed_tag)
    changed_context = note_aad(uuid4(), note.note_id, note.algorithm, note.key_id)
    with pytest.raises(CiphertextError):
        open_bytes(note.backend, note.algorithm, key_state.key, note.nonce,
                   note.ciphertext, note.tag, changed_context)


def test_resealing_uses_a_new_nonce_and_preserves_envelope_identity():
    key_state = create_process_key()
    repository = SecureNoteRepository()
    student_id, note_id = uuid4(), uuid4()
    before = _seal_note(key_state, repository, student_id, note_id, "Old secret")

    # Оновлення створює новий шифротекст і не повторно використовує nonce.
    nonce = key_state.nonces.next()
    algorithm = before.algorithm
    aad = note_aad(student_id, note_id, algorithm, key_state.key_id)
    ciphertext, tag = seal_bytes(
        before.backend, algorithm, key_state.key, nonce, b"New secret", aad
    )
    updated = replace(before, nonce=nonce, ciphertext=ciphertext, tag=tag)
    repository.update(updated)

    assert updated.nonce != before.nonce
    assert updated.key_id == before.key_id
    assert updated.student_id == before.student_id and updated.note_id == before.note_id
    assert _open_note(key_state, repository.get(student_id, note_id)) == b"New secret"


def test_nonce_limit_blocks_only_additional_encryption():
    key_state = create_process_key(limit=2)
    first, second = key_state.nonces.next(), key_state.nonces.next()
    assert first != second
    with pytest.raises(RuntimeError):
        key_state.nonces.next()


def test_benchmark_report_reader_remains_available_without_http_route(tmp_path, monkeypatch):
    source = Path("results/practice-02/report.json")
    report = json.loads(source.read_text(encoding="utf-8"))
    test_file = tmp_path / "report.json"
    test_file.write_text(json.dumps(report), encoding="utf-8")
    assert len(crypto_lab.load_benchmark_report(test_file)["results"]) == 36

    monkeypatch.setattr(crypto_lab, "REPORT_PATH", test_file)
    test_file.unlink()
    with pytest.raises(FileNotFoundError):
        crypto_lab.load_benchmark_report(test_file)
    test_file.write_text('{"schema_version":1,"results":[]}', encoding="utf-8")
    with pytest.raises(ValueError):
        crypto_lab.load_benchmark_report(test_file)
    test_file.write_text('{"broken":', encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        crypto_lab.load_benchmark_report(test_file)
