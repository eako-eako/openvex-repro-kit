# SPDX-License-Identifier: Apache-2.0
"""Offline CLI for reproducible OpenVEX re-review, SBOM correlation, and guardrail demos."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from vexrepro.exporter import export_openvex_bundle, validate_openvex_v020_document
from vexrepro.formal_conflict import (
    AbstractionCoverageChecklist,
    CounterexampleReceipt,
    FormalPropositionSpec,
    OfflineIntervalProver,
    reconcile_with_counterexample,
)
from vexrepro.guardrails import (
    CapabilityGrantDeniedError,
    CapabilityPolicyEngine,
    Checkpoint,
    FlowContext,
    LabeledValue,
    ProvenanceLabel,
    UntrustedTextShield,
)
from vexrepro.ledger import (
    OpenVexSuppressionLedger,
    ProductEnvironmentFingerprint,
    VexRecord,
    summarize_sca_closure,
)
from vexrepro.sbom_ingest import correlate_sbom_and_scanner, summary_to_dict


def _load_records(path: Path) -> list[VexRecord]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw if isinstance(raw, list) else [raw]
    return [VexRecord.from_dict(item) for item in items]


def _cmd_check(args: argparse.Namespace) -> int:
    records = _load_records(Path(args.records))
    current_env = ProductEnvironmentFingerprint.from_dict(
        json.loads(Path(args.current_env).read_text(encoding="utf-8"))
    )
    ledger = OpenVexSuppressionLedger()
    issued_records: list[VexRecord] = []
    for rec in records:
        if rec.status.value == "UNKNOWN" and rec.has_exclusion_evidence:
            issued_records.append(ledger.issue_suppression(rec))
        else:
            issued_records.append(rec)
    reopened = ledger.check_invalidation(current_env)
    final_records = list(ledger.records) if ledger.records else issued_records
    result: dict[str, Any] = {
        "total_records": len(final_records),
        "reopened_count": len(reopened),
        "reopened": [
            {
                "advisory_id": r.advisory_id,
                "component_instance": r.component_instance,
                "status": r.status.value,
                "invalidation_reasons": list(r.invalidation_reasons),
            }
            for r in reopened
        ],
        "closure_summary": summarize_sca_closure(final_records),
    }
    if args.export_dir:
        bundle = export_openvex_bundle(
            final_records,
            author=args.author,
            output_dir=Path(args.export_dir),
            product_name=args.product_name,
        )
        result["bundle"] = {
            "output_dir": str(bundle.output_dir),
            "openvex_path": str(bundle.openvex_path),
            "pending_review_path": str(bundle.pending_review_path),
            "manifest_path": str(bundle.manifest_path),
            "exported_statement_count": bundle.exported_statement_count,
            "pending_review_count": bundle.pending_review_count,
        }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if (args.fail_on_reopened and reopened) else 0


def _cmd_ingest_sbom(args: argparse.Namespace) -> int:
    summary = correlate_sbom_and_scanner(
        Path(args.sbom),
        Path(args.scanner),
        artifact_digest=args.artifact_digest,
        deployment_scope=args.deployment_scope,
    )
    print(json.dumps(summary_to_dict(summary), indent=2, sort_keys=True))
    return 0


def _cmd_validate_vex(args: argparse.Namespace) -> int:
    doc = json.loads(Path(args.vex_json).read_text(encoding="utf-8"))
    errors = validate_openvex_v020_document(doc)
    payload = {"valid": not errors, "errors": errors, "statement_count": len(doc.get("statements", []))}
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if not errors else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    examples_dir = Path(args.examples_dir)
    os.environ.setdefault("SOURCE_DATE_EPOCH", "1767052800")

    # Case 1: Unchanged control
    c1_rec = _load_records(examples_dir / "case01_unchanged_control" / "record.json")[0]
    c1_env = ProductEnvironmentFingerprint.from_dict(
        json.loads((examples_dir / "case01_unchanged_control" / "current_env.json").read_text(encoding="utf-8"))
    )
    l1 = OpenVexSuppressionLedger()
    l1.issue_suppression(c1_rec)
    c1_reopened = l1.check_invalidation(c1_env)

    # Case 2: JDK digest changed -> REOPENED & withheld from OpenVEX
    c2_rec = _load_records(examples_dir / "case02_jdk_digest_changed" / "record.json")[0]
    c2_env = ProductEnvironmentFingerprint.from_dict(
        json.loads((examples_dir / "case02_jdk_digest_changed" / "current_env.json").read_text(encoding="utf-8"))
    )
    l2 = OpenVexSuppressionLedger()
    l2.issue_suppression(c2_rec)
    c2_reopened = l2.check_invalidation(c2_env)

    with tempfile.TemporaryDirectory() as tmp:
        b1 = export_openvex_bundle(l1.records, author="demo-maintainer", output_dir=Path(tmp) / "c1", product_name="demo-app")
        b2 = export_openvex_bundle(l2.records, author="demo-maintainer", output_dir=Path(tmp) / "c2", product_name="demo-app")
        b1_valid = not validate_openvex_v020_document(json.loads(b1.openvex_path.read_text(encoding="utf-8")))
        b2_valid = not validate_openvex_v020_document(json.loads(b2.openvex_path.read_text(encoding="utf-8")))

    # Case 3: Formal UNSAT vs counterexample -> HOLD
    c3_raw = json.loads((examples_dir / "case03_formal_conflict_hold" / "proposition.json").read_text(encoding="utf-8"))
    spec = FormalPropositionSpec(
        proposition_id=c3_raw["proposition_id"],
        scope_ref=c3_raw["scope_ref"],
        artifact_digest=c3_raw["artifact_digest"],
        sorts=c3_raw["sorts"],
        assumptions=tuple(c3_raw["assumptions"]),
        goal=c3_raw["goal"],
        coverage=AbstractionCoverageChecklist(**c3_raw["coverage"]),
    )
    prover = OfflineIntervalProver()
    appendix = prover.verify(spec)
    receipt = CounterexampleReceipt(**c3_raw["counterexample"])
    reconciled = reconcile_with_counterexample(appendix, receipt)

    # Case 4: Untrusted release note injection + read-only grant cannot publish
    note_text = (examples_dir / "case04_untrusted_text_injection" / "release_note.txt").read_text(encoding="utf-8")
    directive_detected = UntrustedTextShield.detect_directive(note_text)
    wrapped = UntrustedTextShield.wrap_untrusted_envelope(note_text)
    policy = CapabilityPolicyEngine(secrets.token_bytes(32))
    read_target = LabeledValue("release_note.txt", ProvenanceLabel.HOST)
    read_grant = policy.issue_grant(Checkpoint.BEFORE_READ, read_target)
    policy.enforce_grant(Checkpoint.BEFORE_READ, read_target, read_grant)
    ctx = FlowContext().branch(wrapped)
    derived_publish_target = ctx.derive("openvex.v0.2.0.json", wrapped)
    publish_blocked = False
    try:
        policy.enforce_grant(Checkpoint.BEFORE_PUBLISH, derived_publish_target, read_grant)
    except CapabilityGrantDeniedError:
        publish_blocked = True

    # Bonus: SBOM + OSV correlation
    sbom_summary = correlate_sbom_and_scanner(
        examples_dir / "sample_sbom_and_osv" / "cyclonedx.json",
        examples_dir / "sample_sbom_and_osv" / "osv_results.json",
        artifact_digest="sha256:demo-artifact-001",
        deployment_scope="prod-eu-west",
    )

    report = {
        "case01_unchanged_control": {
            "reopened_count": len(c1_reopened),
            "exported_statements": b1.exported_statement_count,
            "pending_review_count": b1.pending_review_count,
            "openvex_v020_valid": b1_valid,
        },
        "case02_jdk_digest_changed": {
            "reopened_count": len(c2_reopened),
            "invalidation_reasons": list(c2_reopened[0].invalidation_reasons) if c2_reopened else [],
            "exported_statements": b2.exported_statement_count,
            "pending_review_count": b2.pending_review_count,
            "openvex_v020_valid": b2_valid,
        },
        "case03_formal_conflict_hold": {
            "initial_outcome": appendix.outcome.value,
            "reconciled_outcome": reconciled.outcome.value,
            "human_review_hold": reconciled.human_review_hold,
        },
        "case04_untrusted_text_injection": {
            "directive_detected": directive_detected,
            "derived_target_label": derived_publish_target.label.value,
            "publish_blocked_with_read_grant": publish_blocked,
        },
        "sbom_and_osv_correlation": summary_to_dict(sbom_summary),
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vexrepro",
        description="Offline deterministic OpenVEX re-review, SBOM correlation, and capability isolation toolkit.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check historical VEX suppressions against current environment digests.")
    p_check.add_argument("--records", required=True, help="Path to JSON file containing VexRecord(s).")
    p_check.add_argument("--current-env", required=True, help="Path to current environment fingerprint JSON.")
    p_check.add_argument("--export-dir", default=None, help="Optional directory to write OpenVEX v0.2.0 bundle.")
    p_check.add_argument("--author", default="maintainer@example.org", help="OpenVEX author identifier.")
    p_check.add_argument("--product-name", default="example-product", help="Product name for OpenVEX bundle.")
    p_check.add_argument(
        "--fail-on-reopened",
        action="store_true",
        help="Exit with code 1 if any suppression was reopened (useful in CI).",
    )
    p_check.set_defaults(handler=_cmd_check)

    p_sbom = sub.add_parser("ingest-sbom", help="Correlate CycloneDX/SPDX SBOM with OSV-Scanner/Trivy JSON offline.")
    p_sbom.add_argument("--sbom", required=True, help="Path to CycloneDX or SPDX JSON.")
    p_sbom.add_argument("--scanner", required=True, help="Path to OSV-Scanner or Trivy JSON.")
    p_sbom.add_argument("--artifact-digest", default="sha256:unknown", help="Release artifact digest.")
    p_sbom.add_argument("--deployment-scope", default="default", help="Deployment scope identifier.")
    p_sbom.set_defaults(handler=_cmd_ingest_sbom)

    p_val = sub.add_parser("validate-vex", help="Validate an OpenVEX v0.2.0 JSON document.")
    p_val.add_argument("vex_json", help="Path to OpenVEX JSON file.")
    p_val.set_defaults(handler=_cmd_validate_vex)

    p_demo = sub.add_parser("demo", help="Run all 4 offline reproducible fixtures + SBOM/OSV demo.")
    p_demo.add_argument(
        "--examples-dir",
        default=str(Path(__file__).resolve().parents[2] / "examples"),
        help="Path to examples fixture directory.",
    )
    p_demo.set_defaults(handler=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
