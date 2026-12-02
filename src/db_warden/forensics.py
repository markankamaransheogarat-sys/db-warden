"""PostgreSQL & MySQL DBA diagnostic SQL catalogs, lock-tree forensics, and health scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

DbEngine = Literal["postgresql", "mysql"]

PG_LOCK_TREE_SQL = """
SELECT
    a.pid,
    a.usename,
    a.state,
    EXTRACT(EPOCH FROM (now() - a.query_start))::float8 AS wait_seconds,
    pg_blocking_pids(a.pid) AS blocking_pids,
    LEFT(a.query, 200) AS query_preview
FROM pg_stat_activity a
WHERE a.datname = current_database()
  AND a.pid <> pg_backend_pid()
  AND (cardinality(pg_blocking_pids(a.pid)) > 0 OR a.state = 'idle in transaction');
""".strip()

PG_SLOW_QUERIES_SQL = """
SELECT
    queryid,
    calls,
    round(mean_exec_time::numeric, 2) AS mean_ms,
    round(total_exec_time::numeric, 2) AS total_ms,
    shared_blks_hit,
    shared_blks_read,
    LEFT(query, 180) AS query_preview
FROM pg_stat_statements
ORDER BY total_exec_time DESC
LIMIT 10;
""".strip()

PG_BLOAT_AND_XID_SQL = """
SELECT
    datname,
    age(datfrozenxid) AS xid_age,
    pg_database_size(datname) AS size_bytes
FROM pg_database
WHERE datname = current_database();
""".strip()

MYSQL_LOCK_WAITS_SQL = """
SELECT
    r.trx_mysql_thread_id AS waiting_pid,
    b.trx_mysql_thread_id AS blocking_pid,
    TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()) AS wait_seconds,
    LEFT(r.trx_query, 200) AS waiting_query
FROM performance_schema.data_lock_waits w
JOIN information_schema.innodb_trx b ON b.trx_id = w.blocking_engine_transaction_id
JOIN information_schema.innodb_trx r ON r.trx_id = w.requesting_engine_transaction_id;
""".strip()

MYSQL_SLOW_DIGESTS_SQL = """
SELECT
    DIGEST AS queryid,
    COUNT_STAR AS calls,
    ROUND(AVG_TIMER_WAIT / 1000000000, 2) AS mean_ms,
    ROUND(SUM_TIMER_WAIT / 1000000000, 2) AS total_ms,
    LEFT(DIGEST_TEXT, 180) AS query_preview
FROM performance_schema.events_statements_summary_by_digest
ORDER BY SUM_TIMER_WAIT DESC
LIMIT 10;
""".strip()


@dataclass(frozen=True)
class LockEdge:
    waiting_pid: int
    blocking_pid: int
    wait_seconds: float
    query_preview: str = ""


@dataclass(frozen=True)
class LockReport:
    engine: DbEngine
    root_blockers: tuple[int, ...]
    blocked_sessions: int
    max_wait_seconds: float
    remediation_hints: tuple[str, ...]


def analyze_lock_tree(engine: DbEngine, edges: list[LockEdge]) -> LockReport:
    """Identifies root blocking sessions (nodes that block others without being blocked)."""
    if not edges:
        return LockReport(
            engine=engine,
            root_blockers=(),
            blocked_sessions=0,
            max_wait_seconds=0.0,
            remediation_hints=(),
        )

    waiting_pids = {e.waiting_pid for e in edges}
    blocking_pids = {e.blocking_pid for e in edges}
    roots = sorted(blocking_pids - waiting_pids) or sorted(blocking_pids)
    max_wait = max(e.wait_seconds for e in edges)

    hints: list[str] = []
    for root in roots:
        if engine == "postgresql":
            hints.append(
                f"Inspect PID {root}; if safe to abort: SELECT pg_terminate_backend({root});"
            )
        else:
            hints.append(
                f"Inspect InnoDB thread {root}; if safe to abort: KILL {root};"
            )

    return LockReport(
        engine=engine,
        root_blockers=tuple(roots),
        blocked_sessions=len(waiting_pids),
        max_wait_seconds=max_wait,
        remediation_hints=tuple(hints),
    )


@dataclass(frozen=True)
class DbHealthSnapshot:
    engine: DbEngine
    database: str
    cache_hit_ratio: float
    replication_lag_sec: float
    xid_age: int = 0
    blocked_sessions: int = 0


def evaluate_health(snap: DbHealthSnapshot) -> list[str]:
    """Returns DBA severity findings for cache hit ratio, replication lag, XID wraparound, and locks."""
    alerts: list[str] = []
    if snap.cache_hit_ratio < 0.95:
        alerts.append(
            f"LOW_CACHE_HIT ({snap.engine}:{snap.database}): {snap.cache_hit_ratio:.3f} < 0.95 "
            "(tune shared_buffers / innodb_buffer_pool_size or index missing scans)"
        )
    if snap.replication_lag_sec > 5.0:
        alerts.append(
            f"REPL_LAG_HIGH ({snap.engine}:{snap.database}): {snap.replication_lag_sec:.1f}s > 5.0s"
        )
    if snap.engine == "postgresql" and snap.xid_age > 1_500_000_000:
        alerts.append(
            f"XID_WRAPAROUND_RISK ({snap.database}): age={snap.xid_age} (run VACUUM FREEZE immediately)"
        )
    if snap.blocked_sessions > 0:
        alerts.append(
            f"LOCK_CONTENTION ({snap.engine}:{snap.database}): {snap.blocked_sessions} blocked sessions"
        )
    return alerts
