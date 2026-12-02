# DB Warden (`db-warden`)

**PostgreSQL 16 & MySQL 8.0 DBA Operations Toolkit: Lock-Tree Forensics, Health Auditing, AES-256-GCM Encrypted S3 Backups, Automated Restore Verification Drills & Prometheus Metrics.**

---

## Features

1. **PostgreSQL & MySQL Forensics (`src/db_warden/forensics.py`)**
   - Diagnostic SQL queries for PostgreSQL (`pg_blocking_pids`, `pg_stat_statements`, `age(datfrozenxid)`) and MySQL 8.0 (`performance_schema.data_lock_waits`, `events_statements_summary_by_digest`).
   - Graph root-blocker identification (`analyze_lock_tree`) returning exact `pg_terminate_backend` / `KILL` remediation hints.
   - SLA evaluator (`evaluate_health`) flagging low cache hit ratio (`< 0.95`), replication lag, lock contention, and PostgreSQL XID wraparound risk.
2. **Encrypted Backup & Automated Restore Drills (`src/db_warden/backup_drill.py`)**
   - Compresses SQL dumps, computes SHA-256 manifests, and encrypts archives with **AES-256-GCM** (`AAD` bound to `engine:database:backup_id`).
   - Uploads to AWS S3 (`S3ObjectStore`) or local/CI store (`LocalObjectStore`).
   - Runs automated **Restore Verification Drills** (`verify_and_restore_drill`) — decrypting, validating SHA-256, and executing SQL into an ephemeral sandbox to prove backups are restorable.
3. **Production Ops Configs (`ops/`)**
   - [`ops/pgbouncer.ini`](ops/pgbouncer.ini) — Transaction-mode connection pooling (`SCRAM-SHA-256`)
   - [`ops/my-innodb.cnf`](ops/my-innodb.cnf) — MySQL 8.0 InnoDB buffer pool, GTID row binlog & slow query logging
   - [`ops/k8s-cronjob-drill.yaml`](ops/k8s-cronjob-drill.yaml) — Nightly Kubernetes restore drill CronJob

## Run Tests

```bash
PYTHONPATH=src pytest -v
```
