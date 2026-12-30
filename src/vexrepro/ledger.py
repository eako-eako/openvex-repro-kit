# SPDX-License-Identifier: Apache-2.0
"""Standalone offline OpenVEX re-review ledger and dependency-advisory graph."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any


class NodeLabel(str, Enum):
    ROOT = "root"
    COMPONENT = "comp."
    VULNERABILITY = "vuln."


class EdgeLabel(str, Enum):
    DEPN = "depn"
    HAS_V = "has_v"


class MatchStatus(str, Enum):
    EXACT = "EXACT"
    AMBIGUOUS = "AMBIGUOUS"
    UNMATCHED = "UNMATCHED"
    CONFLICT = "CONFLICT"


class ClosureStatus(str, Enum):
    AFFECTED = "AFFECTED"
    NOT_AFFECTED_VERIFIED = "NOT_AFFECTED_VERIFIED"
    UNKNOWN = "UNKNOWN"
    REOPENED = "REOPENED"
    CONFLICT = "CONFLICT"


@dataclass(frozen=True)
class Product:
    artifact_digest: str
    deployment_scope: str


@dataclass(frozen=True)
class Component:
    instance: str
    name: str
    version: str
    source: str
    ecosystem: str = ""
    coordinates: str = ""
    byte_digest: str = ""


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    source: str
    revision: str
    aliases: tuple[str, ...] = ()
    snapshot_time: str = ""
    description: str = ""
    severity: str = ""


@dataclass(frozen=True)
class Node:
    label: NodeLabel
    record: Product | Component | Advisory


@dataclass(frozen=True)
class Match:
    match_status: MatchStatus
    bom_candidates: tuple[Component, ...]
    advisory_candidate: Component
    advisory: Advisory
    tool_version: str
    basis: str


@dataclass(frozen=True)
class Edge:
    source: Node
    target: Node
    label: EdgeLabel
    source_ref: str
    merged_from_root_backfill: bool = False
    match: Match | None = None


def _conflicts(left: Component, right: Component) -> bool:
    return any(
        a and b and a != b
        for a, b in (
            (left.ecosystem, right.ecosystem),
            (left.coordinates, right.coordinates),
            (left.byte_digest, right.byte_digest),
        )
    )


class VDGraph:
    """Build the BOM first, then merge advisory subgraphs against original BOM instances."""

    def __init__(self, artifact_digest: str, deployment_scope: str) -> None:
        self.root = Node(NodeLabel.ROOT, Product(artifact_digest, deployment_scope))
        self._bom: dict[str, Node] = {}
        self._backfilled: dict[Component, Node] = {}
        self._edges: list[Edge] = []
        self._matches: list[Match] = []

    @property
    def edges(self) -> tuple[Edge, ...]:
        return tuple(self._edges)

    @property
    def matches(self) -> tuple[Match, ...]:
        return tuple(self._matches)

    @property
    def nodes(self) -> tuple[Node, ...]:
        return tuple(dict.fromkeys([self.root, *(edge.target for edge in self._edges)]))

    def add_component(self, component: Component, *, parent: str | None = None) -> None:
        if self._matches:
            raise ValueError("Finish the BOM before merging advisories")
        source = self.root if parent is None else self._bom[parent]
        node = Node(NodeLabel.COMPONENT, component)
        if self._bom.setdefault(component.instance, node) != node:
            raise ValueError("Conflicting BOM instance")
        self._edges.append(Edge(source, node, EdgeLabel.DEPN, component.source))

    def verified_direct_dependencies(self) -> tuple[Component, ...]:
        return tuple(
            edge.target.record
            for edge in self._edges
            if edge.source == self.root
            and edge.label is EdgeLabel.DEPN
            and not edge.merged_from_root_backfill
            and isinstance(edge.target.record, Component)
        )

    def merge_advisory_subgraph(
        self,
        component: Component,
        advisory: Advisory,
        *,
        tool_version: str = "",
        basis: str = "name/version",
    ) -> Match:
        """Match only original BOM instances. Missing or wildcard versions cannot establish an exact match."""
        candidates: list[Node] = []
        matched_records: list[Component] = []
        imprecise = False
        for node in self._bom.values():
            bom = node.record
            if not isinstance(bom, Component) or bom.name != component.name:
                continue
            wildcard = bom.version in ("", "*") or component.version in ("", "*")
            if wildcard or bom.version == component.version:
                candidates.append(node)
                matched_records.append(bom)
                imprecise |= wildcard
        raw = tuple(matched_records)
        if not candidates:
            status = MatchStatus.UNMATCHED
        elif any(_conflicts(bom, component) for bom in raw):
            status = MatchStatus.CONFLICT
        elif imprecise or len(candidates) > 1:
            status = MatchStatus.AMBIGUOUS
        else:
            status = MatchStatus.EXACT

        match = Match(status, raw, component, advisory, tool_version, basis)
        self._matches.append(match)
        if not candidates:
            if component not in self._backfilled:
                synthetic = Node(NodeLabel.COMPONENT, component)
                self._backfilled[component] = synthetic
                self._edges.append(
                    Edge(self.root, synthetic, EdgeLabel.DEPN, component.source, merged_from_root_backfill=True)
                )
            candidates.append(self._backfilled[component])

        target = Node(NodeLabel.VULNERABILITY, advisory)
        for source in candidates:
            self._edges.append(Edge(source, target, EdgeLabel.HAS_V, advisory.source, match=match))
        return match


@dataclass(frozen=True)
class ProductEnvironmentFingerprint:
    artifact_digest: str
    deployment_scope: str
    container_digest: str
    jdk_version: str
    advisory_rev: str
    source_digest: str

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ProductEnvironmentFingerprint:
        return cls(
            artifact_digest=str(payload["artifact_digest"]),
            deployment_scope=str(payload["deployment_scope"]),
            container_digest=str(payload["container_digest"]),
            jdk_version=str(payload["jdk_version"]),
            advisory_rev=str(payload["advisory_rev"]),
            source_digest=str(payload.get("source_digest", "")),
        )


ItemKey = tuple[str, str, str, str]
INVALIDATION_FIELDS = (
    "advisory_rev",
    "container_digest",
    "jdk_version",
    "artifact_digest",
    "deployment_scope",
)


@dataclass(frozen=True)
class VexRecord:
    env: ProductEnvironmentFingerprint
    advisory_id: str
    component_instance: str
    component_present: bool | None = None
    class_loaded: bool | None = None
    method_reachable: bool | None = None
    product_applicable: bool | None = None
    truncated: bool = False
    has_positive_proof: bool = False
    auto_issued: bool = False
    status: ClosureStatus = ClosureStatus.UNKNOWN
    invalidation_reasons: tuple[str, ...] = ()

    @property
    def canonical_key(self) -> ItemKey:
        return (
            self.env.artifact_digest,
            self.env.deployment_scope,
            self.advisory_id,
            self.component_instance,
        )

    @property
    def suppression_active(self) -> bool:
        return self.status is ClosureStatus.NOT_AFFECTED_VERIFIED and self.has_exclusion_evidence

    @property
    def has_exclusion_evidence(self) -> bool:
        layers = (
            self.component_present,
            self.class_loaded,
            self.method_reachable,
            self.product_applicable,
        )
        identity = (
            self.advisory_id,
            self.component_instance,
            *(getattr(self.env, k) for k in INVALIDATION_FIELDS),
        )
        return (
            all(isinstance(value, str) and value.strip() for value in identity)
            and all(type(layer) is bool for layer in layers)
            and self.product_applicable is False
            and self.has_positive_proof is True
            and self.truncated is False
            and self.auto_issued is False
            and not self.invalidation_reasons
        )

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> VexRecord:
        return cls(
            env=ProductEnvironmentFingerprint.from_dict(payload["env"]),
            advisory_id=str(payload["advisory_id"]),
            component_instance=str(payload["component_instance"]),
            component_present=payload.get("component_present"),
            class_loaded=payload.get("class_loaded"),
            method_reachable=payload.get("method_reachable"),
            product_applicable=payload.get("product_applicable"),
            truncated=bool(payload.get("truncated", False)),
            has_positive_proof=bool(payload.get("has_positive_proof", False)),
            auto_issued=bool(payload.get("auto_issued", False)),
            status=ClosureStatus(payload.get("status", ClosureStatus.UNKNOWN.value)),
            invalidation_reasons=tuple(str(r) for r in payload.get("invalidation_reasons", ())),
        )


class VexIssuanceForbiddenError(ValueError):
    """Raised when a record lacks current, affirmative, human-verified exclusion evidence."""


def diff_environment(
    previous: ProductEnvironmentFingerprint,
    current: ProductEnvironmentFingerprint,
) -> tuple[str, ...]:
    return tuple(key for key in INVALIDATION_FIELDS if getattr(previous, key) != getattr(current, key))


class OpenVexSuppressionLedger:
    """One product environment per ledger. Reopening retains original evidence and identity."""

    def __init__(self) -> None:
        self._records: dict[ItemKey, VexRecord] = {}
        self._current_env: ProductEnvironmentFingerprint | None = None

    @property
    def records(self) -> tuple[VexRecord, ...]:
        return tuple(self._records.values())

    def can_issue_not_affected(self, record: VexRecord) -> bool:
        return (
            record.status is ClosureStatus.UNKNOWN
            and record.has_exclusion_evidence
            and (self._current_env is None or not diff_environment(record.env, self._current_env))
        )

    def issue_suppression(self, record: VexRecord) -> VexRecord:
        if not self.can_issue_not_affected(record):
            raise VexIssuanceForbiddenError("Requires complete, current, manually verified exclusion evidence")
        issued = replace(record, status=ClosureStatus.NOT_AFFECTED_VERIFIED)
        self._current_env = record.env
        self._records[issued.canonical_key] = issued
        return issued

    def check_invalidation(self, current_env: ProductEnvironmentFingerprint) -> tuple[VexRecord, ...]:
        self._current_env = current_env
        reopened: list[VexRecord] = []
        for key, record in self._records.items():
            reasons = diff_environment(record.env, current_env)
            if record.suppression_active and reasons:
                revoked = replace(record, status=ClosureStatus.REOPENED, invalidation_reasons=reasons)
                self._records[key] = revoked
                reopened.append(revoked)
        return tuple(reopened)


def summarize_sca_closure(items: Iterable[VexRecord]) -> dict[str, Any]:
    """Close only unanimously resolved keys. Stale duplicates never mask a reopening."""
    states: dict[ItemKey, set[ClosureStatus]] = defaultdict(set)
    for item in items:
        status = item.status
        if status == ClosureStatus.NOT_AFFECTED_VERIFIED and not item.suppression_active:
            status = ClosureStatus.UNKNOWN
        states[item.canonical_key].add(status)
    total = len(states)
    closed = sum(
        group in ({ClosureStatus.AFFECTED}, {ClosureStatus.NOT_AFFECTED_VERIFIED}) for group in states.values()
    )
    return {"total": total, "closed": closed, "closure_rate": closed / total if total else "NA"}
