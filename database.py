"""SQLite persistence layer for Ars Nexus investigation cases."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(__file__).parent / "data" / "ars_nexus.db"


def get_db_path() -> Path:
    env_path = os.environ.get("ARS_NEXUS_DB_PATH")
    return Path(env_path) if env_path else DEFAULT_DB_PATH


def _connect() -> sqlite3.Connection:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(_connect()) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_name TEXT NOT NULL,
                source_label TEXT NOT NULL,
                evidence_sha256 TEXT NOT NULL,
                score INTEGER NOT NULL,
                raw_score INTEGER NOT NULL,
                severity TEXT NOT NULL,
                alert_count INTEGER NOT NULL,
                process_count INTEGER NOT NULL,
                disk_artifact_count INTEGER NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                evidence_json TEXT NOT NULL,
                result_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            )
        """)
        conn.commit()


def count_cases() -> int:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM cases").fetchone()
        return int(row["cnt"]) if row else 0


def save_case(
    *,
    case_name: str,
    source_label: str,
    evidence_sha256: str,
    evidence: dict[str, Any],
    result: dict[str, Any],
    notes: str = "",
) -> dict[str, Any]:
    created_at = datetime.now(timezone.utc).isoformat()
    with closing(_connect()) as conn:
        cur = conn.execute(
            """
            INSERT INTO cases (
                case_name, source_label, evidence_sha256,
                score, raw_score, severity, alert_count,
                process_count, disk_artifact_count, notes,
                evidence_json, result_json, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_name.strip() or "unnamed",
                source_label.strip() or "API upload",
                evidence_sha256,
                int(result["score"]),
                int(result["raw_score"]),
                str(result["severity"]),
                len(result["alerts"]),
                int(result["process_count"]),
                int(result["disk_artifact_count"]),
                notes.strip(),
                json.dumps(evidence),
                json.dumps(result),
                created_at,
            ),
        )
        conn.commit()
        case_id = int(cur.lastrowid)
    return get_case(case_id) or {}


def list_cases() -> list[dict[str, Any]]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            """
            SELECT
                id, case_name, source_label, evidence_sha256,
                score, raw_score, severity, alert_count,
                process_count, disk_artifact_count, notes, created_at_utc
            FROM cases
            ORDER BY id DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


def get_case(case_id: int) -> dict[str, Any] | None:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        return None
    item = dict(row)
    item["evidence"] = json.loads(item.pop("evidence_json"))
    item["result"] = json.loads(item.pop("result_json"))
    return item


def delete_case(case_id: int) -> bool:
    with closing(_connect()) as conn:
        cur = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        conn.commit()
        return cur.rowcount > 0
