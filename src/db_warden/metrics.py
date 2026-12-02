"""Prometheus exposition metrics for DB Warden."""

from __future__ import annotations

from .forensics import DbHealthSnapshot


def render_prometheus_metrics(
    snapshots: list[DbHealthSnapshot], last_drill_ok: bool = True
) -> str:
    lines = [
        "# HELP db_warden_cache_hit_ratio Buffer/shared cache hit ratio (0..1)",
        "# TYPE db_warden_cache_hit_ratio gauge",
        "# HELP db_warden_replication_lag_seconds Replica lag in seconds",
        "# TYPE db_warden_replication_lag_seconds gauge",
        "# HELP db_warden_blocked_sessions Currently blocked DB sessions",
        "# TYPE db_warden_blocked_sessions gauge",
        "# HELP db_warden_pg_xid_age PostgreSQL transaction ID age",
        "# TYPE db_warden_pg_xid_age gauge",
    ]
    for s in snapshots:
        labels = f'engine="{s.engine}",database="{s.database}"'
        lines.append(f"db_warden_cache_hit_ratio{{{labels}}} {s.cache_hit_ratio:.4f}")
        lines.append(
            f"db_warden_replication_lag_seconds{{{labels}}} {s.replication_lag_sec:.3f}"
        )
        lines.append(f"db_warden_blocked_sessions{{{labels}}} {s.blocked_sessions}")
        if s.engine == "postgresql":
            lines.append(f"db_warden_pg_xid_age{{{labels}}} {s.xid_age}")

    lines.extend(
        [
            "# HELP db_warden_last_restore_drill_ok 1 if latest backup restore verification passed",
            "# TYPE db_warden_last_restore_drill_ok gauge",
            f"db_warden_last_restore_drill_ok {1 if last_drill_ok else 0}",
        ]
    )
    return "\n".join(lines) + "\n"
