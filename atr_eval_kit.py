"""
atr_eval_kit.py — Modular LLM code evaluation, static risk audit, and SQLite WAL FIM.
"""

from __future__ import annotations

import ast
import hashlib
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

RISK_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\beval\s*\(", "Dynamic eval() call detected"),
    (r"\bexec\s*\(", "Dynamic exec() call detected"),
    (r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True", "Subprocess with shell=True"),
    (r"(?i)(api_key|secret|token|password)\s*=\s*['\"][^'\"]{8,}['\"]", "Potential hardcoded credential"),
)


class SQLiteTelemetryVault:
    """Concurrent-safe SQLite WAL vault for File Integrity Monitoring (FIM)."""

    def __init__(self, db_path: str = "bunker_telemetry.db") -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS file_integrity (
                    file_path TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    last_seen TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def check_and_update_file(self, file_path: str, content_bytes: bytes) -> str:
        """Compute SHA-256 and return 'NEW', 'MODIFIED', or 'UNCHANGED'."""
        sha256 = hashlib.sha256(content_bytes).hexdigest()
        size_bytes = len(content_bytes)
        now = datetime.now().isoformat(timespec="seconds")

        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("SELECT sha256 FROM file_integrity WHERE file_path = ?", (file_path,))
            row = cur.fetchone()
            if row is None:
                status = "NEW"
                cur.execute(
                    "INSERT INTO file_integrity (file_path, sha256, size_bytes, last_seen) VALUES (?, ?, ?, ?)",
                    (file_path, sha256, size_bytes, now),
                )
            elif row[0] != sha256:
                status = "MODIFIED"
                cur.execute(
                    "UPDATE file_integrity SET sha256 = ?, size_bytes = ?, last_seen = ? WHERE file_path = ?",
                    (sha256, size_bytes, now, file_path),
                )
            else:
                status = "UNCHANGED"
                cur.execute("UPDATE file_integrity SET last_seen = ? WHERE file_path = ?", (now, file_path))
            conn.commit()
        return status


@dataclass
class EvaluationResult:
    status: str  # PASS | NEEDS_REVIEW | FAIL
    syntax_ok: bool
    findings: list[str] = field(default_factory=list)
    error: str | None = None


def audit_code_risks(source: str) -> list[str]:
    """Scan Python source for risky constructs before HITL approval."""
    findings: list[str] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        for pattern, label in RISK_PATTERNS:
            if re.search(pattern, line):
                findings.append(f"L{lineno}: {label}")
    return findings


def evaluate_candidate(source: str, file_path: str | None = None, vault: SQLiteTelemetryVault | None = None) -> EvaluationResult:
    """Validate Python syntax, run static risk audit, and optionally record FIM state."""
    try:
        ast.parse(source)
    except SyntaxError as exc:
        return EvaluationResult(status="FAIL", syntax_ok=False, error=f"SyntaxError at line {exc.lineno}: {exc.msg}")

    findings = audit_code_risks(source)
    if vault is not None and file_path:
        vault.check_and_update_file(file_path, source.encode("utf-8"))

    status = "NEEDS_REVIEW" if findings else "PASS"
    return EvaluationResult(status=status, syntax_ok=True, findings=findings)
