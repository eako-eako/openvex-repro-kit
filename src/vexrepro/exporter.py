# SPDX-License-Identifier: Apache-2.0
"""Deterministic OpenVEX v0.2.0 evidence bundle exporter and validator."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from vexrepro.ledger import ClosureStatus, VexRecord

OPENVEX_CONTEXT_V020 = "https://openvex.dev/ns/v0.2.0"
ALLOWED_OPENVEX_STATUSES = frozenset({"not_affected", "affected", "fixed", "under_investigation"})


@dataclass(frozen=True)
class OpenVexBundleResult:
    output_dir: Path
    openvex_path: Path
    report_md_path: Path
    pending_review_path: Path
    manifest_path: Path
    exported_statement_count: int
    pending_review_count: int


def _canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def validate_openvex_v020_document(doc: dict[str, Any]) -> list[str]:
    """Validate minimal OpenVEX v0.2.0 structural invariants and ensure internal workflow states never leak."""
    errors: list[str] = []
    if doc.get("@context") != OPENVEX_CONTEXT_V020:
        errors.append(f"@context must equal {OPENVEX_CONTEXT_V020!r}")
    for required_str in ("@id", "author", "timestamp"):
        val = doc.get(required_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Missing or empty top-level string field: {required_str}")
    if not isinstance(doc.get("version"), int) or doc["version"] < 1:
        errors.append("version must be a positive integer")
    statements = doc.get("statements")
    if not isinstance(statements, list):
        errors.append("statements must be a JSON array")
        return errors
    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            errors.append(f"statements[{idx}] must be an object")
            continue
        status = stmt.get("status")
        if status not in ALLOWED_OPENVEX_STATUSES:
            errors.append(f"statements[{idx}].status={status!r} is not a valid OpenVEX v0.2.0 status")
        vuln = stmt.get("vulnerability")
        if not isinstance(vuln, dict) or not str(vuln.get("name", "")).strip():
            errors.append(f"statements[{idx}].vulnerability.name is required")
        products = stmt.get("products")
        if not isinstance(products, list) or not products:
            errors.append(f"statements[{idx}].products must be a non-empty array")
        if status == "not_affected" and not (stmt.get("justification") or stmt.get("impact_statement")):
            errors.append(f"statements[{idx}] with status='not_affected' requires justification or impact_statement")
        if status == "affected" and not stmt.get("action_statement"):
            errors.append(f"statements[{idx}] with status='affected' requires action_statement")
    return errors


def export_openvex_bundle(
    records: Sequence[VexRecord],
    *,
    author: str,
    output_dir: Path,
    product_name: str,
) -> OpenVexBundleResult:
    """Export only verified exclusions and affected statements; withhold internal review states."""
    if output_dir.is_symlink() or not author.strip() or not product_name.strip():
        raise ValueError("Require a non-symlink output directory, author, and product_name")
    vex = output_dir / "openvex.v0.2.0.json"
    report = output_dir / "review_summary.md"
    review = output_dir / "pending_maintainer_review.json"
    manifest = output_dir / "manifest.sha256.json"
    for path in (vex, report, review, manifest):
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1)):
            raise ValueError(f"Unsafe bundle destination: {path}")

    statements: list[dict[str, object]] = []
    pending: list[dict[str, object]] = []
    affected = 0
    for record in records:
        details: dict[str, str]
        if record.status is ClosureStatus.NOT_AFFECTED_VERIFIED and record.suppression_active:
            details = {
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": (
                    f"Manually verified exclusion for artifact={record.env.artifact_digest} "
                    f"scope={record.env.deployment_scope} container={record.env.container_digest} "
                    f"jdk={record.env.jdk_version} advisory_rev={record.env.advisory_rev}."
                ),
            }
        elif record.status is ClosureStatus.AFFECTED:
            affected += 1
            details = {
                "status": "affected",
                "action_statement": "Review the advisory and apply the applicable upgrade or mitigation.",
            }
        else:
            pending.append(asdict(record))
            continue

        identity = "/".join(
            quote(v, safe="")
            for v in (product_name, record.env.artifact_digest, record.env.deployment_scope)
        )
        statements.append(
            {
                "vulnerability": {"name": record.advisory_id},
                "products": [
                    {
                        "@id": f"urn:vexrepro:{identity}",
                        "subcomponents": [{"@id": record.component_instance}],
                    }
                ],
                **details,
            }
        )

    epoch = os.getenv("SOURCE_DATE_EPOCH")
    now = datetime.fromtimestamp(int(epoch), UTC) if epoch is not None else datetime.now(UTC)
    doc: dict[str, Any] = {
        "@context": OPENVEX_CONTEXT_V020,
        "author": author,
        "version": 1,
        "timestamp": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "statements": sorted(statements, key=lambda s: (_canonical_json(s["vulnerability"]), _canonical_json(s))),
    }
    doc["@id"] = "urn:sha256:" + hashlib.sha256(_canonical_json(doc)).hexdigest()

    validation_errors = validate_openvex_v020_document(doc)
    if validation_errors:
        raise ValueError("Generated OpenVEX failed validation: " + "; ".join(validation_errors))

    summary = (
        f"# OpenVEX Re-Review Summary for {product_name}\n\n"
        f"Prepared by {author} on {doc['timestamp']}.\n\n"
        f"- Affected: {affected}\n"
        f"- Verified not affected: {len(statements) - affected}\n"
        f"- Withheld for maintainer review (`REOPENED` / `UNKNOWN` / `CONFLICT`): {len(pending)}\n"
    )
    files = {
        vex: _canonical_json(doc),
        report: summary.encode("utf-8"),
        review: _canonical_json(sorted(pending, key=_canonical_json)),
    }
    files[manifest] = _canonical_json(
        {p.name: hashlib.sha256(data).hexdigest() for p, data in files.items()}
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        path.write_bytes(data)
    return OpenVexBundleResult(output_dir, vex, report, review, manifest, len(statements), len(pending))
