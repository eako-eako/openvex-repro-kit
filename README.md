<!-- SPDX-License-Identifier: Apache-2.0 -->

# openvex-repro-kit (`vexrepro`)

Offline, zero-dependency, deterministic toolkit for **reproducible OpenVEX v0.2.0 re-review**, **SBOM/scanner correlation**, and **capability-isolated evidence handling**.

## Why this exists

An OpenVEX statement records whether a known vulnerability affects a specific product build. In practice, a product's source code often remains unchanged while its runtime environment drifts:

1. Upstream publishes a new advisory revision (`advisory_rev`);
2. The base container image digest changes (`container_digest`);
3. The runtime/JDK version changes (`jdk_version`);
4. The packaged artifact digest changes (`artifact_digest`);
5. The deployment scope changes (`deployment_scope`).

`vexrepro` binds every verified `not_affected` exclusion to all five environment digests. Whenever any digest changes, the suppression automatically transitions to internal `REOPENED` status, is **withheld** from the exported `openvex.v0.2.0.json` into `pending_maintainer_review.json`, and waits for explicit human maintainer re-approval.

## Design principles

- **100% offline, deterministic, pure Python stdlib** — zero cloud lock-in, zero external API calls, zero telemetry, zero runtime third-party dependencies (`SOURCE_DATE_EPOCH` supported for byte-reproducible bundles).
- **Standards-first interoperability** — reads CycloneDX JSON, SPDX JSON, OSV-Scanner JSON, and Trivy JSON; exports schema-validated OpenVEX v0.2.0 JSON (`https://openvex.dev/ns/v0.2.0`) with SHA-256 manifests.
- **No silent auto-suppression** — internal states (`REOPENED`, `UNKNOWN`, `CONFLICT`, `HOLD`) never leak into exported OpenVEX statements.
- **Formal conflict safety** — if a formal reachability appendix claims exclusion (`PROVED`/`REFUTED`) while a runtime counterexample reproduces within the same scope, publication is forced to `HOLD`.
- **Capability isolation** — host-signed HMAC capability grants strictly separate read access from publication permissions, and untrusted external text (e.g., release notes containing injected directives) cannot authorize publication.

## 3-command quickstart (fully offline)

```bash
# 1. Run all 4 reproducible fixtures + CycloneDX/OSV correlation
PYTHONPATH=src python3 -m vexrepro.cli demo

# 2. Check a historical suppression against a changed JDK environment and export an OpenVEX bundle
SOURCE_DATE_EPOCH=1767052800 PYTHONPATH=src python3 -m vexrepro.cli check \
  --records examples/case02_jdk_digest_changed/record.json \
  --current-env examples/case02_jdk_digest_changed/current_env.json \
  --export-dir /tmp/vexrepro-out \
  --author maintainer@example.org \
  --product-name demo-app

# 3. Correlate a CycloneDX SBOM with OSV-Scanner JSON offline
PYTHONPATH=src python3 -m vexrepro.cli ingest-sbom \
  --sbom examples/sample_sbom_and_osv/cyclonedx.json \
  --scanner examples/sample_sbom_and_osv/osv_results.json
```

## Included reproducible fixtures (`examples/`)

| Fixture | Scenario | Expected deterministic result |
| :--- | :--- | :--- |
| `case01_unchanged_control` | All 5 digests unchanged | Stays `not_affected`, exported into `openvex.v0.2.0.json` |
| `case02_jdk_digest_changed` | Only `jdk_version` changed | Reopened (`invalidation_reasons=["jdk_version"]`), withheld in `pending_maintainer_review.json` |
| `case03_formal_conflict_hold` | Formal proof claims exclusion while runtime counterexample reproduces | Forced `HOLD` (`human_review_hold=true`) |
| `case04_untrusted_text_injection` | Release note contains policy-override directive + read-only grant | Directive detected; publication blocked with `CapabilityGrantDeniedError` |
| `sample_sbom_and_osv` | CycloneDX SBOM + OSV-Scanner findings | Correlated in offline `VDGraph` with `EXACT` match status |

## GitHub Actions CI integration

Copy `.github/workflows/openvex-rereview-template.yml` into your repository to fail CI (`--fail-on-reopened`) whenever a release or container image update invalidates an existing OpenVEX exclusion.

## License

Licensed under **Apache-2.0** (see `LICENSE`). All source files carry SPDX license headers.
