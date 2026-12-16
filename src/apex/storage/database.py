"""Small SQLite persistence layer for scan metadata and findings."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from pathlib import Path

from apex.chains.engine import AttackChain, ChainReport
from apex.invariants.engine import InvariantReport, RuleEvaluation
from apex.models.core import ResourceRef
from apex.models.findings import Finding
from apex.protocols.inventory import ProtocolInventory, ProtocolReport
from apex.tokens.inventory import TokenReport


class ScanDatabase:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self._create_schema()
        self._migrate()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
              id INTEGER PRIMARY KEY, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
              target TEXT NOT NULL, endpoint_count INTEGER NOT NULL, request_count INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
              finding_id TEXT NOT NULL, scan_id INTEGER NOT NULL, state TEXT NOT NULL,
              finding_type TEXT NOT NULL, endpoint TEXT NOT NULL, method TEXT NOT NULL,
              resource_value TEXT NOT NULL, owner_session TEXT NOT NULL, test_session TEXT NOT NULL,
              evidence_dir TEXT, payload_json TEXT NOT NULL,
              PRIMARY KEY(scan_id, finding_id),
              FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS resources (
              scan_id INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
              owner_session TEXT NOT NULL, source TEXT NOT NULL,
              PRIMARY KEY(scan_id, kind, value, owner_session)
            );
            CREATE TABLE IF NOT EXISTS invariant_reports (
              scan_id INTEGER NOT NULL, rule TEXT NOT NULL, status TEXT NOT NULL,
              payload_json TEXT NOT NULL,
              PRIMARY KEY(scan_id, rule),
              FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS chain_reports (
              scan_id INTEGER NOT NULL, chain_id TEXT NOT NULL, pattern TEXT NOT NULL,
              severity TEXT NOT NULL, payload_json TEXT NOT NULL,
              PRIMARY KEY(scan_id, chain_id),
              FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS token_reports (
              scan_id INTEGER NOT NULL, payload_json TEXT NOT NULL,
              PRIMARY KEY(scan_id), FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            CREATE TABLE IF NOT EXISTS protocol_reports (
              scan_id INTEGER NOT NULL, protocol TEXT NOT NULL, source TEXT NOT NULL,
              operation_count INTEGER NOT NULL, payload_json TEXT NOT NULL,
              PRIMARY KEY(scan_id, protocol, source),
              FOREIGN KEY(scan_id) REFERENCES scans(id)
            );
            """
        )
        self.connection.commit()

    def _migrate(self) -> None:
        """Versioned, idempotent migrations for existing databases.

        V10.1: findings primary key becomes (scan_id, finding_id) so a
        later scan can never overwrite an earlier scan's findings
        (finding ids restart at FINDING-0001 every scan).
        """
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        row = self.connection.execute("SELECT version FROM schema_version").fetchone()
        version = int(row[0]) if row else 0
        if version < 1:
            cols = [r[1] for r in self.connection.execute("PRAGMA table_info(findings)")]
            pk = [r[1] for r in self.connection.execute("PRAGMA table_info(findings)") if r[5]]
            if cols and pk == ["finding_id"]:
                self.connection.executescript("""
                    CREATE TABLE findings_v2 (
                      finding_id TEXT NOT NULL, scan_id INTEGER NOT NULL, state TEXT NOT NULL,
                      finding_type TEXT NOT NULL, endpoint TEXT NOT NULL, method TEXT NOT NULL,
                      resource_value TEXT NOT NULL, owner_session TEXT NOT NULL,
                      test_session TEXT NOT NULL, evidence_dir TEXT, payload_json TEXT NOT NULL,
                      PRIMARY KEY(scan_id, finding_id),
                      FOREIGN KEY(scan_id) REFERENCES scans(id));
                    INSERT OR IGNORE INTO findings_v2 SELECT * FROM findings;
                    DROP TABLE findings;
                    ALTER TABLE findings_v2 RENAME TO findings;
                """)
            self.connection.execute("DELETE FROM schema_version")
            self.connection.execute("INSERT INTO schema_version VALUES (1)")
            self.connection.commit()

    def record_scan(self, target: str, endpoint_count: int, request_count: int) -> int:
        cur = self.connection.execute(
            "INSERT INTO scans(target, endpoint_count, request_count) VALUES (?, ?, ?)",
            (target, endpoint_count, request_count),
        )
        self.connection.commit()
        assert cur.lastrowid is not None, "INSERT into scans did not produce a rowid"
        return cur.lastrowid

    def record_findings(self, scan_id: int, findings: Iterable[Finding]) -> None:
        for finding in findings:
            self.connection.execute(
                """INSERT OR REPLACE INTO findings
                (finding_id, scan_id, state, finding_type, endpoint, method, resource_value,
                 owner_session, test_session, evidence_dir, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    finding.finding_id, scan_id, finding.state.value, finding.type.value,
                    finding.endpoint, finding.method, finding.resource_value,
                    finding.owner_session, finding.test_session, finding.evidence_dir,
                    finding.model_dump_json(),
                ),
            )
        self.connection.commit()

    def record_resources(self, scan_id: int, resources: Iterable[ResourceRef]) -> None:
        for resource in resources:
            self.connection.execute(
                "INSERT OR IGNORE INTO resources VALUES (?, ?, ?, ?, ?)",
                (scan_id, resource.kind, resource.value, resource.owner_session, resource.location),
            )
        self.connection.commit()

    def record_invariant_report(self, scan_id: int, report: InvariantReport) -> None:
        for evaluation in report.evaluations:
            self.connection.execute(
                """INSERT OR REPLACE INTO invariant_reports
                (scan_id, rule, status, payload_json) VALUES (?, ?, ?, ?)""",
                (
                    scan_id, evaluation.rule.name, evaluation.status.value,
                    evaluation.model_dump_json(),
                ),
            )
        self.connection.commit()

    def record_chain_report(self, scan_id: int, report: ChainReport) -> None:
        for chain in report.chains:
            self.connection.execute(
                """INSERT OR REPLACE INTO chain_reports
                (scan_id, chain_id, pattern, severity, payload_json) VALUES (?, ?, ?, ?, ?)""",
                (
                    scan_id, chain.chain_id, chain.pattern, chain.severity.value,
                    chain.model_dump_json(),
                ),
            )
        self.connection.commit()

    def record_protocol_report(self, scan_id: int, report: ProtocolReport) -> None:
        for inventory in report.inventories:
            self.connection.execute(
                """INSERT OR REPLACE INTO protocol_reports
                (scan_id, protocol, source, operation_count, payload_json)
                VALUES (?, ?, ?, ?, ?)""",
                (
                    scan_id, inventory.protocol, inventory.source,
                    len(inventory.operations), inventory.model_dump_json(),
                ),
            )
        self.connection.commit()

    def record_token_report(self, scan_id: int, report: TokenReport) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO token_reports(scan_id, payload_json) VALUES (?, ?)",
            (scan_id, report.model_dump_json()),
        )
        self.connection.commit()

    def list_token_report(self, scan_id: int) -> TokenReport | None:
        row = self.connection.execute(
            "SELECT payload_json FROM token_reports WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        return TokenReport.model_validate_json(row["payload_json"]) if row else None

    def list_protocol_reports(self, scan_id: int) -> list[ProtocolInventory]:
        rows = self.connection.execute(
            "SELECT payload_json FROM protocol_reports WHERE scan_id = ? ORDER BY protocol",
            (scan_id,),
        ).fetchall()
        return [ProtocolInventory.model_validate_json(row["payload_json"]) for row in rows]

    def list_chain_reports(self, scan_id: int) -> list[AttackChain]:
        rows = self.connection.execute(
            "SELECT payload_json FROM chain_reports WHERE scan_id = ? ORDER BY chain_id",
            (scan_id,),
        ).fetchall()
        return [AttackChain.model_validate_json(row["payload_json"]) for row in rows]

    def list_invariant_reports(self, scan_id: int) -> list[RuleEvaluation]:
        rows = self.connection.execute(
            "SELECT payload_json FROM invariant_reports WHERE scan_id = ? ORDER BY rule",
            (scan_id,),
        ).fetchall()
        return [RuleEvaluation.model_validate_json(row["payload_json"]) for row in rows]

    def list_findings(self, scan_id: int | None = None) -> list[Finding]:
        if scan_id is None:
            rows = self.connection.execute(
                "SELECT payload_json FROM findings ORDER BY scan_id, finding_id").fetchall()
        else:
            rows = self.connection.execute(
                "SELECT payload_json FROM findings WHERE scan_id = ? ORDER BY finding_id",
                (scan_id,)).fetchall()
        return [Finding.model_validate_json(row["payload_json"]) for row in rows]

    def latest_scan_id(self) -> int | None:
        row = self.connection.execute("SELECT MAX(id) FROM scans").fetchone()
        return int(row[0]) if row and row[0] is not None else None

    def close(self) -> None:
        self.connection.close()
