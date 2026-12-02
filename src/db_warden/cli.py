"""Command-line interface for DB Warden DBA diagnostics and restore drills."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .backup_drill import (
    LocalObjectStore,
    encrypt_and_upload_backup,
    verify_and_restore_drill,
)
from .forensics import DbHealthSnapshot, evaluate_health
from .metrics import render_prometheus_metrics


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="db-warden", description="PostgreSQL & MySQL DBA Toolkit"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    drill = sub.add_parser(
        "drill",
        help="Encrypt a SQL dump and run an isolated restore verification drill",
    )
    drill.add_argument("--sql-file", type=pathlib.Path, required=True)
    drill.add_argument("--store-dir", type=pathlib.Path, required=True)
    drill.add_argument(
        "--engine", default="postgresql", choices=["postgresql", "mysql"]
    )
    drill.add_argument("--database", default="forge")
    drill.add_argument("--key-hex", required=True, help="64-char hex AES-256 key")

    audit = sub.add_parser(
        "audit-sample", help="Run health audit and print Prometheus metrics"
    )
    audit.add_argument("--cache-hit", type=float, default=0.99)
    audit.add_argument("--lag-sec", type=float, default=0.2)
    audit.add_argument("--xid-age", type=int, default=50_000_000)

    args = parser.parse_args(argv)

    if args.cmd == "drill":
        key = bytes.fromhex(args.key_hex)
        store = LocalObjectStore(args.store_dir)
        dump = args.sql_file.read_bytes()
        art = encrypt_and_upload_backup(
            sql_dump=dump,
            engine=args.engine,
            database=args.database,
            backup_id="cli-drill",
            aes_key=key,
            store=store,
        )
        res = verify_and_restore_drill(
            artifact=art,
            engine=args.engine,
            database=args.database,
            backup_id="cli-drill",
            aes_key=key,
            store=store,
        )
        print(json.dumps(res, indent=2))
        return 0

    snap = DbHealthSnapshot(
        engine="postgresql",
        database="forge",
        cache_hit_ratio=args.cache_hit,
        replication_lag_sec=args.lag_sec,
        xid_age=args.xid_age,
    )
    alerts = evaluate_health(snap)
    print(render_prometheus_metrics([snap], last_drill_ok=not alerts))
    if alerts:
        print("ALERTS:", alerts, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
