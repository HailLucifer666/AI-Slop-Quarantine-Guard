"""Backup/restore drill — prove a backup is restorable BEFORE it is needed.

    python scripts/backup_restore_drill.py --source api/app.db [--dest DIR] [--keep]

A backup nobody has restored is a hope. This script takes a real SQLite backup through
the sqlite3 online-backup API (safe while the app is writing), opens the copy, runs
`PRAGMA integrity_check`, compares row counts table by table against the source, and
exits non-zero on any mismatch.

Why the online-backup API and not a file copy: copying a database that is mid-write
with WAL enabled can produce a file that looks fine and is not. `sqlite3.Connection.backup`
takes a consistent snapshot under SQLite's own locking.

The drill never touches the source: it opens it read-only where possible and writes only
to the destination directory.
"""

from __future__ import annotations

import argparse
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class DrillReport:
    source: str
    backup: str = ""
    integrity: str = ""
    tables: dict = field(default_factory=dict)      # name -> (source_rows, backup_rows)
    mismatches: List[str] = field(default_factory=list)
    ok: bool = False

    def render(self) -> str:
        lines = [
            f"source   {self.source}",
            f"backup   {self.backup or '(not created)'}",
            f"integrity {self.integrity or '(not run)'}",
        ]
        for name, (source_rows, backup_rows) in sorted(self.tables.items()):
            mark = "ok" if source_rows == backup_rows else "MISMATCH"
            lines.append(f"  {name:<24} {source_rows:>8} -> {backup_rows:>8}  {mark}")
        for mismatch in self.mismatches:
            lines.append(f"  !! {mismatch}")
        lines.append("RESULT   " + ("PASS" if self.ok else "FAIL"))
        return "\n".join(lines)


def _table_names(connection: sqlite3.Connection) -> List[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return sorted(name for (name,) in rows)


def _count(connection: sqlite3.Connection, table: str) -> int:
    # Table names come from sqlite_master, never from a caller, so this interpolation
    # cannot be attacker-controlled; parameters cannot name a table in SQL.
    return int(connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0])


def run_drill(source: Path, destination: Path) -> DrillReport:
    report = DrillReport(source=str(source))
    if not source.is_file():
        report.mismatches.append(f"source database does not exist: {source}")
        return report
    destination.mkdir(parents=True, exist_ok=True)
    backup_path = destination / f"{source.stem}-drill-backup.db"
    report.backup = str(backup_path)

    try:
        with sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True) as source_db:
            with sqlite3.connect(backup_path) as backup_db:
                source_db.backup(backup_db)
    except sqlite3.Error as exc:
        report.mismatches.append(f"backup failed: {exc}")
        return report

    try:
        with sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True) as source_db, \
                sqlite3.connect(backup_path) as backup_db:
            row = backup_db.execute("PRAGMA integrity_check").fetchone()
            report.integrity = str(row[0]) if row else "no result"
            if report.integrity.lower() != "ok":
                report.mismatches.append(f"integrity_check said {report.integrity!r}")
                return report
            backup_tables = set(_table_names(backup_db))
            for table in _table_names(source_db):
                source_rows = _count(source_db, table)
                backup_rows = _count(backup_db, table) if table in backup_tables else -1
                report.tables[table] = (source_rows, backup_rows)
                if source_rows != backup_rows:
                    report.mismatches.append(
                        f"{table}: source has {source_rows} rows, backup has {backup_rows}"
                    )
    except sqlite3.Error as exc:
        report.mismatches.append(f"verification failed: {exc}")
        return report

    report.ok = not report.mismatches
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="backup_restore_drill.py")
    parser.add_argument("--source", default="api/app.db", help="database to back up")
    parser.add_argument("--dest", default="", help="where the backup is written")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    destination = Path(args.dest) if args.dest else Path(tempfile.mkdtemp(prefix="sqg-drill-"))
    report = run_drill(Path(args.source), destination)
    if args.json:
        import json

        print(json.dumps({
            "source": report.source, "backup": report.backup,
            "integrity": report.integrity,
            "tables": {k: list(v) for k, v in report.tables.items()},
            "mismatches": report.mismatches, "ok": report.ok,
        }, indent=2))
    else:
        print(report.render())
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
