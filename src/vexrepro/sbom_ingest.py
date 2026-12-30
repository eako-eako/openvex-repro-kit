# SPDX-License-Identifier: Apache-2.0
"""Lightweight offline adapters for CycloneDX/SPDX SBOMs and OSV-Scanner/Trivy findings."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vexrepro.ledger import Advisory, Component, Match, VDGraph


@dataclass(frozen=True)
class SbomIngestSummary:
    sbom_format: str
    component_count: int
    advisory_match_count: int
    matches: tuple[Match, ...]


def parse_sbom_components(sbom_path: Path) -> tuple[str, tuple[Component, ...]]:
    """Parse CycloneDX JSON or SPDX JSON components using Python stdlib only."""
    raw = json.loads(sbom_path.read_text(encoding="utf-8"))
    if raw.get("bomFormat") == "CycloneDX" or isinstance(raw.get("components"), list):
        components: list[Component] = []
        for idx, comp in enumerate(raw.get("components", ())):
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name", "")).strip()
            version = str(comp.get("version", "")).strip()
            purl = str(comp.get("purl", "")).strip()
            bom_ref = str(comp.get("bom-ref", "")).strip() or purl or f"cdx-{idx}:{name}@{version}"
            digest = ""
            hashes = comp.get("hashes", ())
            if isinstance(hashes, list) and hashes and isinstance(hashes[0], dict):
                digest = str(hashes[0].get("content", "")).strip()
            if name:
                components.append(
                    Component(
                        instance=bom_ref,
                        name=name,
                        version=version,
                        source="cyclonedx",
                        coordinates=purl,
                        byte_digest=digest,
                    )
                )
        return "CycloneDX", tuple(components)

    if "spdxVersion" in raw or isinstance(raw.get("packages"), list):
        components = []
        for idx, pkg in enumerate(raw.get("packages", ())):
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name", "")).strip()
            version = str(pkg.get("versionInfo", "")).strip()
            spdx_id = str(pkg.get("SPDXID", "")).strip() or f"spdx-{idx}:{name}@{version}"
            purl = ""
            for ref in pkg.get("externalRefs", ()):
                if isinstance(ref, dict) and ref.get("referenceType") == "purl":
                    purl = str(ref.get("referenceLocator", "")).strip()
                    break
            if name:
                components.append(
                    Component(
                        instance=purl or spdx_id,
                        name=name,
                        version=version,
                        source="spdx",
                        coordinates=purl,
                    )
                )
        return "SPDX", tuple(components)

    raise ValueError(f"Unsupported SBOM JSON format in {sbom_path}")


def parse_scanner_findings(scanner_path: Path) -> tuple[tuple[Component, Advisory], ...]:
    """Parse OSV-Scanner JSON or Trivy JSON vulnerability reports into (Component, Advisory) pairs."""
    raw = json.loads(scanner_path.read_text(encoding="utf-8"))
    pairs: list[tuple[Component, Advisory]] = []

    # OSV-Scanner JSON format: {"results": [{"packages": [{"package": {...}, "vulnerabilities": [...]}]}]}
    if isinstance(raw.get("results"), list):
        for res in raw["results"]:
            if not isinstance(res, dict):
                continue
            for pkg_entry in res.get("packages", ()):
                if not isinstance(pkg_entry, dict):
                    continue
                pkg = pkg_entry.get("package", {})
                name = str(pkg.get("name", "")).strip()
                version = str(pkg.get("version", "")).strip()
                ecosystem = str(pkg.get("ecosystem", "")).strip()
                if not name:
                    continue
                comp = Component(
                    instance=f"osv:{ecosystem}:{name}@{version}",
                    name=name,
                    version=version,
                    source="osv-scanner",
                    ecosystem=ecosystem,
                )
                for vuln in pkg_entry.get("vulnerabilities", ()):
                    if not isinstance(vuln, dict):
                        continue
                    adv_id = str(vuln.get("id", "")).strip()
                    if not adv_id:
                        continue
                    adv = Advisory(
                        advisory_id=adv_id,
                        source="osv-scanner",
                        revision=str(vuln.get("modified", "unknown")),
                        aliases=tuple(str(a) for a in vuln.get("aliases", ())),
                        description=str(vuln.get("summary", "")),
                    )
                    pairs.append((comp, adv))
        return tuple(pairs)

    # Trivy JSON format: {"Results": [{"Vulnerabilities": [...]}]}
    if isinstance(raw.get("Results"), list):
        for res in raw["Results"]:
            if not isinstance(res, dict):
                continue
            for vuln in res.get("Vulnerabilities") or ():
                if not isinstance(vuln, dict):
                    continue
                name = str(vuln.get("PkgName", "")).strip()
                version = str(vuln.get("InstalledVersion", "")).strip()
                adv_id = str(vuln.get("VulnerabilityID", "")).strip()
                if not name or not adv_id:
                    continue
                comp = Component(
                    instance=str(vuln.get("PkgID") or f"trivy:{name}@{version}"),
                    name=name,
                    version=version,
                    source="trivy",
                )
                adv = Advisory(
                    advisory_id=adv_id,
                    source="trivy",
                    revision=str(vuln.get("LastModifiedDate", "unknown")),
                    severity=str(vuln.get("Severity", "")),
                    description=str(vuln.get("Title", "")),
                )
                pairs.append((comp, adv))
        return tuple(pairs)

    raise ValueError(f"Unsupported scanner JSON format in {scanner_path}")


def correlate_sbom_and_scanner(
    sbom_path: Path,
    scanner_path: Path,
    *,
    artifact_digest: str,
    deployment_scope: str,
) -> SbomIngestSummary:
    """Build a VDGraph from SBOM components and correlate scanner advisories offline."""
    sbom_format, components = parse_sbom_components(sbom_path)
    graph = VDGraph(artifact_digest=artifact_digest, deployment_scope=deployment_scope)
    for comp in components:
        graph.add_component(comp)
    matches: list[Match] = []
    for comp, adv in parse_scanner_findings(scanner_path):
        matches.append(graph.merge_advisory_subgraph(comp, adv, basis="sbom+scanner"))
    return SbomIngestSummary(
        sbom_format=sbom_format,
        component_count=len(components),
        advisory_match_count=len(matches),
        matches=tuple(matches),
    )


def summary_to_dict(summary: SbomIngestSummary) -> dict[str, Any]:
    return {
        "sbom_format": summary.sbom_format,
        "component_count": summary.component_count,
        "advisory_match_count": summary.advisory_match_count,
        "matches": [
            {
                "advisory_id": m.advisory.advisory_id,
                "component_name": m.advisory_candidate.name,
                "component_version": m.advisory_candidate.version,
                "match_status": m.match_status.value,
                "bom_instances": [c.instance for c in m.bom_candidates],
            }
            for m in summary.matches
        ],
    }
