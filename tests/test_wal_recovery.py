"""HELIOS-NET :: tests/test_wal_recovery.py
Read-only WAL diagnosis and operator-approved non-destructive recovery."""

import hashlib
import json
import multiprocessing
import os
import struct
from pathlib import Path

import pytest

from core.wal import TransactionalWAL, WALIntegrityError
from core.wal_recovery import WALRecoveryError, diagnose_wal, recover_wal_copy


@pytest.fixture(autouse=True)
def _no_wal_environment_key(monkeypatch):
    monkeypatch.delenv(TransactionalWAL.KEY_ENV_VAR, raising=False)


def _commit(wal_path: Path, op: str, data: dict | None = None) -> None:
    """Write one standalone committed record (a single durable frame)."""
    wal = TransactionalWAL(wal_path)
    wal.append(op, data or {"n": 1})


def _commit_transaction(wal_path: Path, ops: list) -> None:
    wal = TransactionalWAL(wal_path)
    wal.begin()
    for op, data in ops:
        wal.append(op, data)
    wal.commit()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _append_bytes(path: Path, payload: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(payload)


def _wal_crash_child(wal_path: str) -> None:
    """Top-level child: commit one record, then die mid-transaction.

    The child monkeypatches its own instance so the durable phase-1 write
    (begin + records) completes and the process is killed before the commit
    marker lands, leaving exactly the tail an OS process kill produces.
    """
    _commit(Path(wal_path), "STABLE")
    wal = TransactionalWAL(wal_path)
    wal.begin()
    wal.append("KILLED_TXN", {"n": 2})
    original_write_disk = wal._write_disk

    def crash_after_phase_one(items):
        original_write_disk(items)
        os._exit(1)

    wal._write_disk = crash_after_phase_one
    wal.commit()


def test_diagnosis_of_a_healthy_log_matches_replay(tmp_path):
    wal_path = tmp_path / "healthy.wal"
    _commit(wal_path, "STANDALONE", {"n": 1})
    _commit_transaction(wal_path, [("TXN_ONE", {"n": 2}), ("TXN_TWO", {"n": 3})])

    report = diagnose_wal(wal_path)
    replayed = TransactionalWAL(wal_path).replay()

    assert report["format"] == "v3"
    assert report["key_available"] is True
    assert report["key_source"] == "key-file"
    assert report["frames_scanned"] == 5
    assert report["authenticated_frames"] == 5
    assert report["visible_records"] == 3
    assert report["visible_records"] == len(replayed)
    assert report["last_committed_lsn"] == 3
    assert report["recoverable_prefix_bytes"] == wal_path.stat().st_size
    assert report["incomplete_transaction"] is False
    assert report["incomplete_transaction_id"] is None
    assert report["damage"] is None
    assert report["sha256"] == _file_sha256(wal_path)
    assert report["source_modified"] is False


def test_diagnosis_classifies_torn_frame_header(tmp_path):
    wal_path = tmp_path / "torn-header.wal"
    _commit(wal_path, "STABLE")
    size = wal_path.stat().st_size
    _append_bytes(wal_path, b"\x00\x00")

    report = diagnose_wal(wal_path)

    assert report["damage"] == {
        "offset": size,
        "bytes_from_offset": 2,
        "reason": "truncated WAL frame header",
        "kind": "frame-header",
    }
    assert report["recoverable_prefix_bytes"] == size
    assert report["visible_records"] == 1
    with pytest.raises(WALIntegrityError, match="truncated WAL frame header"):
        TransactionalWAL(wal_path).replay()


def test_diagnosis_classifies_torn_record_payload(tmp_path):
    wal_path = tmp_path / "torn-payload.wal"
    _commit(wal_path, "STABLE")
    size = wal_path.stat().st_size
    _append_bytes(wal_path, struct.pack("!I", 400) + b"partial-frame")

    report = diagnose_wal(wal_path)

    assert report["damage"]["kind"] == "payload"
    assert report["damage"]["reason"] == "truncated WAL record payload"
    assert report["damage"]["offset"] == size
    assert report["damage"]["bytes_from_offset"] == 4 + len(b"partial-frame")


def test_diagnosis_classifies_invalid_frame_length(tmp_path):
    wal_path = tmp_path / "invalid-length.wal"
    _commit(wal_path, "STABLE")
    _append_bytes(wal_path, struct.pack("!I", 0))

    report = diagnose_wal(wal_path)

    assert report["damage"]["kind"] == "frame-length"
    assert report["damage"]["reason"] == "invalid WAL frame length: 0"


def test_diagnosis_classifies_authentication_failure_and_keeps_prefix_facts(tmp_path):
    wal_path = tmp_path / "tampered.wal"
    _commit(wal_path, "FIRST")
    _commit(wal_path, "SECOND")
    raw = bytearray(wal_path.read_bytes())
    first_length = struct.unpack("!I", raw[20:24])[0]
    first_end = 24 + first_length
    # Flip one ciphertext byte in the second record: 4-byte length prefix,
    # then a 16-byte nonce and a 32-byte MAC before the ciphertext.
    raw[first_end + 4 + 16 + 32] ^= 0x01
    wal_path.write_bytes(bytes(raw))

    report = diagnose_wal(wal_path)

    assert report["damage"]["kind"] == "authentication"
    assert report["damage"]["reason"] == "WAL record authentication failed"
    assert report["damage"]["offset"] == first_end
    assert report["authenticated_frames"] == 1
    assert report["visible_records"] == 1
    assert report["recoverable_prefix_bytes"] == first_end
    with pytest.raises(WALIntegrityError, match="authentication failed"):
        TransactionalWAL(wal_path).replay()


def test_diagnosis_reports_incomplete_transaction_tail(tmp_path, monkeypatch):
    wal_path = tmp_path / "incomplete.wal"
    _commit(wal_path, "STABLE")
    stable_end = wal_path.stat().st_size
    wal = TransactionalWAL(wal_path)
    wal.begin()
    wal.append("UNCOMMITTED", {"n": 2})
    write_disk = wal._write_disk
    calls = 0

    def fail_before_commit_marker(items):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated crash before durable commit marker")
        write_disk(items)

    monkeypatch.setattr(wal, "_write_disk", fail_before_commit_marker)
    with pytest.raises(OSError, match="simulated crash"):
        wal.commit()

    report = diagnose_wal(wal_path)

    assert report["incomplete_transaction"] is True
    assert isinstance(report["incomplete_transaction_id"], str)
    assert len(report["incomplete_transaction_id"]) == 32
    assert report["damage"]["kind"] == "uncommitted"
    assert report["damage"]["offset"] == stable_end
    assert report["visible_records"] == 1
    assert report["authenticated_frames"] == 3
    assert report["recoverable_prefix_bytes"] == stable_end


def test_process_kill_mid_transaction_leaves_recoverable_incomplete_tail(tmp_path):
    wal_path = tmp_path / "killed.wal"
    context = multiprocessing.get_context("spawn")
    process = context.Process(target=_wal_crash_child, args=(str(wal_path),))
    process.start()
    process.join(timeout=60)
    if process.is_alive():
        process.terminate()
        process.join()
        pytest.fail("WAL crash child did not exit")
    assert process.exitcode == 1

    report = diagnose_wal(wal_path)

    assert report["incomplete_transaction"] is True
    assert report["visible_records"] == 1
    assert report["damage"]["kind"] == "uncommitted"

    result = recover_wal_copy(
        wal_path, tmp_path / "recovered.wal", operator_approval=True
    )
    assert result["retained_visible_records"] == 1
    recovered = tmp_path / "recovered.wal"
    assert [r["op"] for r in TransactionalWAL(recovered).replay()] == ["STABLE"]
    appendable = TransactionalWAL(recovered)
    appendable.begin()
    appendable.append("POST_RECOVERY", {})
    appendable.commit()
    assert len(appendable.replay()) == 2


def test_recover_wal_copy_requires_explicit_operator_approval(tmp_path):
    wal_path = tmp_path / "locked.wal"
    _commit(wal_path, "STABLE")

    with pytest.raises(WALRecoveryError, match="operator approval"):
        recover_wal_copy(wal_path, tmp_path / "never-created.wal")

    assert not (tmp_path / "never-created.wal").exists()


def test_recover_wal_copy_discards_torn_tail_and_writes_sidecar_report(tmp_path):
    wal_path = tmp_path / "torn-tail.wal"
    _commit(wal_path, "FIRST", {"v": 1})
    _commit(wal_path, "SECOND", {"v": 2})
    _append_bytes(wal_path, struct.pack("!I", 64) + b"torn-partial-frame")
    source_before = wal_path.read_bytes()

    result = recover_wal_copy(
        wal_path, tmp_path / "recovered.wal", operator_approval=True
    )
    recovered = tmp_path / "recovered.wal"

    assert result["retained_visible_records"] == 2
    assert result["discarded_bytes"] == 4 + len(b"torn-partial-frame")
    assert result["source_sha256"] == _file_sha256(wal_path)
    assert result["key_file_copied"] is True
    assert wal_path.read_bytes() == source_before
    ops = [r["op"] for r in TransactionalWAL(recovered).replay()]
    assert ops == ["FIRST", "SECOND"]

    sidecar = json.loads(Path(result["sidecar_report"]).read_text(encoding="utf-8"))
    assert sidecar["discarded"]["reason"] == "truncated WAL record payload"
    assert sidecar["discarded"]["length"] == result["discarded_bytes"]
    assert sidecar["source"]["sha256"] == _file_sha256(wal_path)
    assert sidecar["recovered_sha256"] == _file_sha256(recovered)
    assert sidecar["source_modified"] is False

    copied_key = tmp_path / "recovered.wal.key"
    source_key = wal_path.with_name(wal_path.name + ".key")
    assert copied_key.read_bytes() == source_key.read_bytes()
    if os.name == "posix":
        assert copied_key.stat().st_mode & 0o077 == 0


def test_recover_wal_copy_refuses_to_overwrite_existing_destination(tmp_path):
    wal_path = tmp_path / "source.wal"
    _commit(wal_path, "STABLE")
    destination = tmp_path / "existing.wal"
    destination.write_bytes(b"sentinel")

    with pytest.raises(WALRecoveryError, match="refusing to overwrite"):
        recover_wal_copy(wal_path, destination, operator_approval=True)

    assert destination.read_bytes() == b"sentinel"


def test_recovered_copy_discards_incomplete_transaction_and_is_appendable(
    tmp_path, monkeypatch
):
    wal_path = tmp_path / "incomplete-recover.wal"
    _commit(wal_path, "STABLE")
    wal = TransactionalWAL(wal_path)
    wal.begin()
    wal.append("UNCOMMITTED", {"n": 2})
    write_disk = wal._write_disk
    calls = 0

    def fail_before_commit_marker(items):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated crash before durable commit marker")
        write_disk(items)

    monkeypatch.setattr(wal, "_write_disk", fail_before_commit_marker)
    with pytest.raises(OSError, match="simulated crash"):
        wal.commit()
    source_after = wal_path.read_bytes()

    result = recover_wal_copy(
        wal_path, tmp_path / "recovered.wal", operator_approval=True
    )

    assert result["retained_visible_records"] == 1
    recovered = tmp_path / "recovered.wal"
    assert [r["op"] for r in TransactionalWAL(recovered).replay()] == ["STABLE"]
    assert wal_path.read_bytes() == source_after

    # The source stays fail-closed on its uncommitted tail; the copy appends.
    with pytest.raises(WALIntegrityError, match="uncommitted transaction"):
        TransactionalWAL(wal_path).append("MUST_NOT_APPEND", {})
    appendable = TransactionalWAL(recovered)
    appendable.begin()
    appendable.append("NEW", {})
    appendable.commit()
    assert len(appendable.replay()) == 2


def test_disk_full_during_recovery_cleans_up_partial_copy(tmp_path, monkeypatch):
    import core.wal_recovery as wal_recovery

    wal_path = tmp_path / "full-disk.wal"
    _commit(wal_path, "STABLE")

    def fail_fsync(handle):
        raise OSError("simulated disk full during recovery")

    monkeypatch.setattr(wal_recovery, "_fsync_file", fail_fsync)
    with pytest.raises(WALRecoveryError, match="simulated disk full"):
        recover_wal_copy(wal_path, tmp_path / "recovered.wal", operator_approval=True)

    assert not (tmp_path / "recovered.wal").exists()
    assert not (tmp_path / "recovered.wal.key").exists()
    assert not (tmp_path / "recovered.wal.lock").exists()
    assert _file_sha256(wal_path)  # the source is still present and readable


def test_diagnosis_without_a_key_is_structural_only(tmp_path):
    wal_path = tmp_path / "no-key.wal"
    _commit(wal_path, "STABLE")
    wal_path.with_name(wal_path.name + ".key").unlink()

    report = diagnose_wal(wal_path)

    assert report["key_available"] is False
    assert report["key_source"] == "missing"
    assert report["authenticated_frames"] is None
    assert report["visible_records"] is None
    assert report["incomplete_transaction"] is None
    assert report["recoverable_prefix_bytes"] is None
    assert report["frames_scanned"] == 1
    assert report["damage"] is None

    # Structural damage is still classifiable without the key.
    _append_bytes(wal_path, b"\x00\x00")
    torn = diagnose_wal(wal_path)
    assert torn["damage"]["kind"] == "frame-header"

    with pytest.raises(WALRecoveryError, match="key unavailable"):
        recover_wal_copy(wal_path, tmp_path / "never.wal", operator_approval=True)


def test_diagnosis_and_recovery_of_a_legacy_v2_log(tmp_path):
    wal_path = tmp_path / "legacy.wal"
    writer = TransactionalWAL(wal_path)
    payload = json.dumps({"lsn": 1, "op": "OLD", "data": {}}).encode()
    raw = writer._encrypt_v2(payload)
    wal_path.write_bytes(struct.pack("!I", len(raw)) + raw)

    report = diagnose_wal(wal_path)

    assert report["format"] == "legacy"
    assert report["authenticated_frames"] == 1
    assert report["visible_records"] == 1
    assert report["last_committed_lsn"] == 1
    assert report["recoverable_prefix_bytes"] == wal_path.stat().st_size

    result = recover_wal_copy(
        wal_path, tmp_path / "legacy-copy.wal", operator_approval=True
    )
    assert result["retained_visible_records"] == 1
    ops = [r["op"] for r in TransactionalWAL(tmp_path / "legacy-copy.wal").replay()]
    assert ops == ["OLD"]


def test_power_loss_truncation_discards_and_records_the_last_record(tmp_path):
    wal_path = tmp_path / "power-loss.wal"
    _commit(wal_path, "FIRST")
    _commit(wal_path, "SECOND")
    wal_path.write_bytes(wal_path.read_bytes()[:-1])

    report = diagnose_wal(wal_path)
    assert report["damage"]["kind"] == "payload"

    result = recover_wal_copy(
        wal_path, tmp_path / "recovered.wal", operator_approval=True
    )

    ops = [r["op"] for r in TransactionalWAL(tmp_path / "recovered.wal").replay()]
    assert ops == ["FIRST"]
    sidecar = json.loads(Path(result["sidecar_report"]).read_text(encoding="utf-8"))
    assert sidecar["discarded"]["reason"] == "truncated WAL record payload"
    assert sidecar["discarded"]["length"] == result["discarded_bytes"]
    assert sidecar["source_reverified"] is True
    assert sidecar["source_modified"] is False


def test_recovery_refuses_pre_existing_artifacts_and_never_deletes_them(tmp_path):
    wal_path = tmp_path / "ownership.wal"
    _commit(wal_path, "STABLE")
    source_before = wal_path.read_bytes()

    key_sentinel = tmp_path / "rec.wal.key"
    key_sentinel.write_bytes(b"stale-key-material")
    with pytest.raises(
        WALRecoveryError, match="refusing to overwrite existing artifact"
    ):
        recover_wal_copy(wal_path, tmp_path / "rec.wal", operator_approval=True)
    assert key_sentinel.read_bytes() == b"stale-key-material"
    assert not (tmp_path / "rec.wal").exists()

    key_sentinel.unlink()
    lock_sentinel = tmp_path / "rec.wal.lock"
    lock_sentinel.write_bytes(b"stale-lock")
    with pytest.raises(
        WALRecoveryError, match="refusing to overwrite existing artifact"
    ):
        recover_wal_copy(wal_path, tmp_path / "rec.wal", operator_approval=True)
    assert lock_sentinel.read_bytes() == b"stale-lock"
    assert not (tmp_path / "rec.wal").exists()

    lock_sentinel.unlink()
    sidecar_sentinel = tmp_path / "rec.wal.recovery.json"
    sidecar_sentinel.write_text('{"stale": true}', encoding="utf-8")
    with pytest.raises(
        WALRecoveryError, match="refusing to overwrite existing artifact"
    ):
        recover_wal_copy(wal_path, tmp_path / "rec.wal", operator_approval=True)
    assert sidecar_sentinel.read_text(encoding="utf-8") == '{"stale": true}'
    assert not (tmp_path / "rec.wal").exists()
    assert wal_path.read_bytes() == source_before


def test_failed_sidecar_write_cleans_up_all_created_artifacts(tmp_path, monkeypatch):
    import core.wal_recovery as wal_recovery

    wal_path = tmp_path / "sidecar-fail.wal"
    _commit(wal_path, "FIRST", {"v": 1})
    _commit(wal_path, "SECOND", {"v": 2})
    dest = tmp_path / "rec.wal"

    def failing_dump(*args, **kwargs):
        raise OSError("simulated disk full while writing the sidecar report")

    monkeypatch.setattr(wal_recovery.json, "dump", failing_dump)

    with pytest.raises(WALRecoveryError, match="recovery copy failed"):
        recover_wal_copy(wal_path, dest, operator_approval=True)

    # Every artifact on disk was created by this run and must be removed.
    assert not dest.exists()
    assert not dest.with_name(dest.name + ".key").exists()
    assert not dest.with_name(dest.name + ".lock").exists()
    assert not dest.with_name(dest.name + ".recovery.json").exists()


def test_recovery_verifies_record_content_not_just_count(tmp_path, monkeypatch):
    import core.wal_recovery as wal_recovery

    wal_path = tmp_path / "content-verify.wal"
    _commit(wal_path, "FIRST", {"v": 1})
    _commit(wal_path, "SECOND", {"v": 2})

    real_wal_class = wal_recovery.TransactionalWAL

    class LyingReplay(real_wal_class):
        def replay(self):
            records = super().replay()
            if len(records) == 2 and records[1].get("op") == "SECOND":
                tampered = [dict(records[0]), dict(records[1])]
                tampered[1]["data"] = {"v": 999}  # same count, different content
                return tampered
            return records

    monkeypatch.setattr(wal_recovery, "TransactionalWAL", LyingReplay)
    with pytest.raises(WALRecoveryError, match="does not replay the diagnosed"):
        recover_wal_copy(wal_path, tmp_path / "rec.wal", operator_approval=True)

    assert not (tmp_path / "rec.wal").exists()
    assert not (tmp_path / "rec.wal.key").exists()
    assert not (tmp_path / "rec.wal.recovery.json").exists()


def test_recovery_detects_source_modified_during_copy(tmp_path, monkeypatch):
    import core.wal_recovery as wal_recovery

    wal_path = tmp_path / "concurrent.wal"
    _commit(wal_path, "FIRST")
    source_before = wal_path.read_bytes()
    real_fsync = wal_recovery._fsync_file

    def concurrent_writer(handle):
        real_fsync(handle)
        if handle.name == str(tmp_path / "rec.wal"):
            # Another writer appends a torn frame while the copy is in flight.
            with wal_path.open("ab") as writer:
                writer.write(b"\x00\x00")

    monkeypatch.setattr(wal_recovery, "_fsync_file", concurrent_writer)
    with pytest.raises(WALRecoveryError, match="source WAL changed during recovery"):
        recover_wal_copy(wal_path, tmp_path / "rec.wal", operator_approval=True)

    assert not (tmp_path / "rec.wal").exists()
    assert not (tmp_path / "rec.wal.key").exists()
    # The concurrent writer's bytes stay on the source; recovery never
    # modified it.
    assert wal_path.read_bytes() == source_before + b"\x00\x00"
