from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

from app.jobs.models import JobRecord, JobStatus


DB_PATH = Path(__file__).resolve().parent.parent / "data" / "jobs.sqlite3"


def _get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            result_json TEXT,
            error TEXT,
            hostname TEXT,
            registrable_domain TEXT,
            scan_profile TEXT
        )
        """
    )
    return conn


def save_job(job: JobRecord) -> None:
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO jobs (
                id,
                status,
                result_json,
                error,
                hostname,
                registrable_domain,
                scan_profile
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                job.id,
                job.status.value,
                None,
                job.error,
                job.hostname,
                job.registrable_domain,
                job.scan_profile,
            ),
        )


def update_job_status(job_id: str, status: JobStatus, error: Optional[str] = None) -> None:
    with _get_connection() as conn:
        conn.execute(
            "UPDATE jobs SET status = ?, error = ? WHERE id = ?",
            (status.value, error, job_id),
        )


def get_job(job_id: str) -> Optional[JobRecord]:
    with _get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, status, result_json, error, hostname, registrable_domain, scan_profile
            FROM jobs
            WHERE id = ?
            """,
            (job_id,),
        ).fetchone()
    if not row:
        return None
    job_id, status, result_json, error, hostname, registrable_domain, scan_profile = row
    return JobRecord(
        id=job_id,
        status=JobStatus(status),
        result=None if result_json is None else {"raw": result_json},
        error=error,
        hostname=hostname,
        registrable_domain=registrable_domain,
        scan_profile=scan_profile,
    )


def update_job_result(job_id: str, result_json: str) -> None:
    with _get_connection() as conn:
        conn.execute(
            "UPDATE jobs SET result_json = ? WHERE id = ?",
            (result_json, job_id),
        )

