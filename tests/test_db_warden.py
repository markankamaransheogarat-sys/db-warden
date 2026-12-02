"""Tests for DB Warden PostgreSQL/MySQL forensics, AES-GCM backup drills, and CLI."""

from __future__ import annotations

import os
import pathlib

import pytest

from db_warden.backup_drill import (
    BackupIntegrityError,
    LocalObjectStore,
    encrypt_and_upload_backup,
    verify_and_restore_drill,
)
from db_warden.cli import main as cli_main
from db_warden.forensics import (
    MYSQL_LOCK_WAITS_SQL,
    PG_LOCK_TREE_SQL,
    DbHealthSnapshot,
    LockEdge,
    analyze_lock_tree,
    evaluate_health,
)
from db_warden.metrics import render_prometheus_metrics


def test_lock_tree_root_blocker_detection_postgres_and_mysql() -> None:
    assert "pg_blocking_pids" in PG_LOCK_TREE_SQL
    assert "data_lock_waits" in MYSQL_LOCK_WAITS_SQL

    # Chain: 101 blocks 102, 102 blocks 103 -> root blocker is 101
    edges = [
        LockEdge(
            waiting_pid=102,
            blocking_pid=101,
            wait_seconds=12.4,
            query_preview="UPDATE orders...",
        ),
        LockEdge(
            waiting_pid=103,
            blocking_pid=102,
            wait_seconds=4.1,
            query_preview="UPDATE orders...",
        ),
    ]
    pg_report = analyze_lock_tree("postgresql", edges)
    assert pg_report.root_blockers == (101,)
    assert pg_report.blocked_sessions == 2
    assert pg_report.max_wait_seconds == 12.4
    assert "pg_terminate_backend(101)" in pg_report.remediation_hints[0]

    mysql_report = analyze_lock_tree("mysql", edges)
    assert mysql_report.root_blockers == (101,)
    assert "KILL 101;" in mysql_report.remediation_hints[0]


def test_health_alerts_and_prometheus_metrics() -> None:
    bad_pg = DbHealthSnapshot(
        engine="postgresql",
        database="forge",
        cache_hit_ratio=0.89,
        replication_lag_sec=12.5,
        xid_age=1_650_000_000,
        blocked_sessions=3,
    )
    alerts = evaluate_health(bad_pg)
    assert len(alerts) == 4
    assert any("LOW_CACHE_HIT" in a for a in alerts)
    assert any("REPL_LAG_HIGH" in a for a in alerts)
    assert any("XID_WRAPAROUND_RISK" in a for a in alerts)
    assert any("LOCK_CONTENTION" in a for a in alerts)

    prom = render_prometheus_metrics(
        [
            bad_pg,
            DbHealthSnapshot(
                engine="mysql",
                database="forge_ledger",
                cache_hit_ratio=0.992,
                replication_lag_sec=0.1,
            ),
        ],
        last_drill_ok=False,
    )
    assert (
        'db_warden_pg_xid_age{engine="postgresql",database="forge"} 1650000000' in prom
    )
    assert (
        'db_warden_cache_hit_ratio{engine="mysql",database="forge_ledger"} 0.9920'
        in prom
    )
    assert "db_warden_last_restore_drill_ok 0" in prom


def test_encrypted_backup_and_automated_restore_drill(tmp_path: pathlib.Path) -> None:
    store = LocalObjectStore(tmp_path / "s3_mock")
    key = os.urandom(32)
    sql_dump = (
        "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amount NUMERIC NOT NULL);\n"
        "INSERT INTO ledger (id, amount) VALUES (1, 1500), (2, 2750);\n"
    ).encode("utf-8")

    artifact = encrypt_and_upload_backup(
        sql_dump=sql_dump,
        engine="postgresql",
        database="forge",
        backup_id="20261202-0300",
        aes_key=key,
        store=store,
    )

    result = verify_and_restore_drill(
        artifact=artifact,
        engine="postgresql",
        database="forge",
        backup_id="20261202-0300",
        aes_key=key,
        store=store,
        verification_query="SELECT SUM(amount) FROM ledger;",
    )
    assert result["restore_verified"] is True
    assert result["verification_result"] == 4250

    # Tampering with stored ciphertext must be caught by AES-256-GCM authentication tag
    enc_path = tmp_path / "s3_mock" / artifact.object_key
    raw = bytearray(enc_path.read_bytes())
    raw[-1] ^= 0xFF
    enc_path.write_bytes(bytes(raw))

    with pytest.raises(BackupIntegrityError):
        verify_and_restore_drill(
            artifact=artifact,
            engine="postgresql",
            database="forge",
            backup_id="20261202-0300",
            aes_key=key,
            store=store,
        )


def test_cli_drill_and_audit(tmp_path: pathlib.Path) -> None:
    sql_file = tmp_path / "dump.sql"
    sql_file.write_text(
        "CREATE TABLE t (id INT); INSERT INTO t VALUES (42);", encoding="utf-8"
    )
    key_hex = os.urandom(32).hex()

    rc = cli_main(
        [
            "drill",
            "--sql-file",
            str(sql_file),
            "--store-dir",
            str(tmp_path / "store"),
            "--key-hex",
            key_hex,
        ]
    )
    assert rc == 0

    assert cli_main(["audit-sample", "--cache-hit", "0.99", "--lag-sec", "0.2"]) == 0
    assert cli_main(["audit-sample", "--cache-hit", "0.80", "--lag-sec", "9.0"]) == 2
