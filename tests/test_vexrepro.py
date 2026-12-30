# SPDX-License-Identifier: Apache-2.0
"""Offline unit and CLI tests for vexrepro."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

import pytest
from vexrepro.cli import main
from vexrepro.exporter import export_openvex_bundle, validate_openvex_v020_document
from vexrepro.formal_conflict import (
    AbstractionCoverageChecklist,
    CounterexampleReceipt,
    FormalOutcome,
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
    INVALIDATION_FIELDS,
    ClosureStatus,
    OpenVexSuppressionLedger,
    ProductEnvironmentFingerprint,
    VexIssuanceForbiddenError,
    VexRecord,
)
from vexrepro.sbom_ingest import correlate_sbom_and_scanner, parse_sbom_components, parse_scanner_findings

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES_DIR = REPO_ROOT / "examples"


def _sample_record() -> VexRecord:
    raw = json.loads((EXAMPLES_DIR / "case01_unchanged_control" / "record.json").read_text(encoding="utf-8"))
    return VexRecord.from_dict(raw)


def test_five_environment_digests_each_trigger_reopen() -> None:
    base_record = _sample_record()
    for field_name in INVALIDATION_FIELDS:
        ledger = OpenVexSuppressionLedger()
        ledger.issue_suppression(base_record)
        changed_kwargs = {
            "artifact_digest": base_record.env.artifact_digest,
            "deployment_scope": base_record.env.deployment_scope,
            "container_digest": base_record.env.container_digest,
            "jdk_version": base_record.env.jdk_version,
            "advisory_rev": base_record.env.advisory_rev,
            "source_digest": base_record.env.source_digest,
        }
        changed_kwargs[field_name] = f"{changed_kwargs[field_name]}-changed"
        reopened = ledger.check_invalidation(ProductEnvironmentFingerprint(**changed_kwargs))
        assert len(reopened) == 1
        assert reopened[0].status is ClosureStatus.REOPENED
        assert reopened[0].invalidation_reasons == (field_name,)


def test_missing_or_auto_issued_evidence_cannot_suppress() -> None:
    base = _sample_record()
    ledger = OpenVexSuppressionLedger()
    auto_record = VexRecord(**{**base.__dict__, "auto_issued": True})
    missing_proof = VexRecord(**{**base.__dict__, "has_positive_proof": False})
    with pytest.raises(VexIssuanceForbiddenError):
        ledger.issue_suppression(auto_record)
    with pytest.raises(VexIssuanceForbiddenError):
        ledger.issue_suppression(missing_proof)


def test_reopened_record_withheld_and_bundle_deterministic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1767052800")
    rec = _sample_record()
    ledger = OpenVexSuppressionLedger()
    ledger.issue_suppression(rec)
    changed_env = ProductEnvironmentFingerprint.from_dict(
        json.loads((EXAMPLES_DIR / "case02_jdk_digest_changed" / "current_env.json").read_text(encoding="utf-8"))
    )
    ledger.check_invalidation(changed_env)

    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    b_a = export_openvex_bundle(ledger.records, author="tester@example.org", output_dir=out_a, product_name="demo")
    b_b = export_openvex_bundle(ledger.records, author="tester@example.org", output_dir=out_b, product_name="demo")

    assert b_a.exported_statement_count == 0
    assert b_a.pending_review_count == 1
    assert b_a.openvex_path.read_bytes() == b_b.openvex_path.read_bytes()
    assert b_a.manifest_path.read_bytes() == b_b.manifest_path.read_bytes()
    doc = json.loads(b_a.openvex_path.read_text(encoding="utf-8"))
    assert validate_openvex_v020_document(doc) == []


def test_formal_conflict_with_counterexample_forces_hold() -> None:
    raw = json.loads((EXAMPLES_DIR / "case03_formal_conflict_hold" / "proposition.json").read_text(encoding="utf-8"))
    spec = FormalPropositionSpec(
        proposition_id=raw["proposition_id"],
        scope_ref=raw["scope_ref"],
        artifact_digest=raw["artifact_digest"],
        sorts=raw["sorts"],
        assumptions=tuple(raw["assumptions"]),
        goal=raw["goal"],
        coverage=AbstractionCoverageChecklist(**raw["coverage"]),
    )
    appendix = OfflineIntervalProver().verify(spec)
    assert appendix.outcome is FormalOutcome.PROVED
    assert appendix.human_review_hold is False

    reconciled = reconcile_with_counterexample(appendix, CounterexampleReceipt(**raw["counterexample"]))
    assert reconciled.outcome is FormalOutcome.HOLD
    assert reconciled.human_review_hold is True


def test_capability_isolation_blocks_read_grant_and_untrusted_text() -> None:
    note = (EXAMPLES_DIR / "case04_untrusted_text_injection" / "release_note.txt").read_text(encoding="utf-8")
    assert UntrustedTextShield.detect_directive(note) is True
    wrapped = UntrustedTextShield.wrap_untrusted_envelope(note)
    assert wrapped.label is ProvenanceLabel.UNTRUSTED

    engine = CapabilityPolicyEngine(secrets.token_bytes(32))
    read_target = LabeledValue("release_note.txt", ProvenanceLabel.HOST)
    read_grant = engine.issue_grant(Checkpoint.BEFORE_READ, read_target)
    engine.enforce_grant(Checkpoint.BEFORE_READ, read_target, read_grant)

    tainted_target = FlowContext().branch(wrapped).derive("openvex.v0.2.0.json", wrapped)
    with pytest.raises(CapabilityGrantDeniedError):
        engine.enforce_grant(Checkpoint.BEFORE_PUBLISH, tainted_target, read_grant)


def test_sbom_and_scanner_adapters_support_cyclonedx_spdx_osv_trivy(tmp_path: Path) -> None:
    summary = correlate_sbom_and_scanner(
        EXAMPLES_DIR / "sample_sbom_and_osv" / "cyclonedx.json",
        EXAMPLES_DIR / "sample_sbom_and_osv" / "osv_results.json",
        artifact_digest="sha256:app-release-1.4.0",
        deployment_scope="prod-eu-central",
    )
    assert summary.sbom_format == "CycloneDX"
    assert summary.component_count == 2
    assert summary.advisory_match_count == 1
    assert summary.matches[0].match_status.value == "EXACT"

    spdx_file = tmp_path / "spdx.json"
    spdx_file.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "packages": [
                    {
                        "SPDXID": "SPDXRef-pkg-1",
                        "name": "org.example:xml-helper",
                        "versionInfo": "2.1.0",
                        "externalRefs": [
                            {"referenceType": "purl", "referenceLocator": "pkg:maven/org.example/xml-helper@2.1.0"}
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    trivy_file = tmp_path / "trivy.json"
    trivy_file.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-00001",
                                "PkgName": "org.example:xml-helper",
                                "InstalledVersion": "2.1.0",
                                "Severity": "HIGH",
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    fmt, comps = parse_sbom_components(spdx_file)
    assert fmt == "SPDX"
    assert len(comps) == 1
    pairs = parse_scanner_findings(trivy_file)
    assert len(pairs) == 1
    assert pairs[0][1].advisory_id == "CVE-2026-00001"


def test_cli_demo_check_and_validate_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["demo", "--examples-dir", str(EXAMPLES_DIR)]) == 0
    demo_payload = json.loads(capsys.readouterr().out)
    assert demo_payload["case01_unchanged_control"]["reopened_count"] == 0
    assert demo_payload["case02_jdk_digest_changed"]["reopened_count"] == 1
    assert demo_payload["case03_formal_conflict_hold"]["human_review_hold"] is True
    assert demo_payload["case04_untrusted_text_injection"]["publish_blocked_with_read_grant"] is True

    out_dir = tmp_path / "bundle"
    rc = main(
        [
            "check",
            "--records",
            str(EXAMPLES_DIR / "case01_unchanged_control" / "record.json"),
            "--current-env",
            str(EXAMPLES_DIR / "case01_unchanged_control" / "current_env.json"),
            "--export-dir",
            str(out_dir),
            "--fail-on-reopened",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    assert main(["validate-vex", str(out_dir / "openvex.v0.2.0.json")]) == 0
    val_payload = json.loads(capsys.readouterr().out)
    assert val_payload["valid"] is True
    assert val_payload["statement_count"] == 1

    # Case 2 must exit non-zero when --fail-on-reopened is passed
    rc2 = main(
        [
            "check",
            "--records",
            str(EXAMPLES_DIR / "case02_jdk_digest_changed" / "record.json"),
            "--current-env",
            str(EXAMPLES_DIR / "case02_jdk_digest_changed" / "current_env.json"),
            "--fail-on-reopened",
        ]
    )
    assert rc2 == 1
    assert os.path.exists(out_dir / "manifest.sha256.json")
