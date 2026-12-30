# SPDX-License-Identifier: Apache-2.0
"""Offline formal reachability appendix and counterexample HOLD reconciliation."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from time import monotonic
from types import MappingProxyType


class SolverStatus(str, Enum):
    SAT = "SAT"
    UNSAT = "UNSAT"
    UNKNOWN = "UNKNOWN"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"


class FormalOutcome(str, Enum):
    PROVED = "PROVED"
    REFUTED = "REFUTED"
    UNDETERMINED = "UNDETERMINED"
    HOLD = "HOLD"
    INCONSISTENT_PREMISES = "INCONSISTENT_PREMISES"
    INCONCLUSIVE = "INCONCLUSIVE"
    COVERAGE_UNPROVEN = "COVERAGE_UNPROVEN"


@dataclass(frozen=True)
class AbstractionCoverageChecklist:
    bit_width_modeled: bool
    overflow_modeled: bool
    null_semantics_modeled: bool
    exception_paths_modeled: bool
    aliasing_modeled: bool
    time_semantics_modeled: bool
    proof_ref: str = ""

    @property
    def is_over_approximation_proven(self) -> bool:
        dimensions = (
            self.bit_width_modeled,
            self.overflow_modeled,
            self.null_semantics_modeled,
            self.exception_paths_modeled,
            self.aliasing_modeled,
            self.time_semantics_modeled,
        )
        return (
            all(flag is True for flag in dimensions)
            and isinstance(self.proof_ref, str)
            and bool(self.proof_ref.strip())
        )


@dataclass(frozen=True)
class FormalPropositionSpec:
    proposition_id: str
    scope_ref: str
    artifact_digest: str
    sorts: Mapping[str, str]
    assumptions: tuple[str, ...]
    goal: str
    coverage: AbstractionCoverageChecklist

    def __post_init__(self) -> None:
        object.__setattr__(self, "sorts", MappingProxyType(dict(self.sorts)))
        object.__setattr__(self, "assumptions", tuple(self.assumptions))


@dataclass(frozen=True)
class CounterexampleReceipt:
    receipt_id: str
    scope_ref: str
    artifact_digest: str
    reproduced: bool
    evidence_ref: str

    @property
    def formal_scope_ref(self) -> str:
        return json.dumps([self.scope_ref, self.artifact_digest], separators=(",", ":"))


@dataclass(frozen=True)
class FormalReviewAppendix:
    proposition_id: str
    formal_scope_ref: str
    premise_status: SolverStatus | None
    neg_goal_status: SolverStatus | None
    pos_goal_status: SolverStatus | None
    outcome: FormalOutcome
    human_review_hold: bool = False
    reason: str = ""
    appendix_only: bool = True
    counterexamples: tuple[CounterexampleReceipt, ...] = field(default=(), kw_only=True)

    def __post_init__(self) -> None:
        if self.appendix_only is not True:
            raise ValueError("Formal evidence can only be stored as an appendix")
        object.__setattr__(self, "counterexamples", tuple(self.counterexamples))


@dataclass
class _IntegerDomain:
    lower: int | None = None
    upper: int | None = None
    excluded: set[int] = field(default_factory=set)

    def restrict(self, op: str, value: int) -> None:
        if op in (">", ">=", "="):
            bound = value + (op == ">")
            self.lower = bound if self.lower is None else max(self.lower, bound)
        if op in ("<", "<=", "="):
            bound = value - (op == "<")
            self.upper = bound if self.upper is None else min(self.upper, bound)
        if op == "!=":
            self.excluded.add(value)

    def has_model(self) -> bool:
        if self.lower is None or self.upper is None:
            return True
        removed = sum(self.lower <= n <= self.upper for n in self.excluded)
        return self.upper - self.lower + 1 > removed


_COMPARISON = re.compile(r"\s*([a-zA-Z_]\w*)\s*(<=|>=|!=|=|<|>)\s*(-?[0-9]+)\s*")
_COMPLEMENT = {"=": "!=", "!=": "=", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
_DUAL = {
    (SolverStatus.UNSAT, SolverStatus.SAT): FormalOutcome.PROVED,
    (SolverStatus.SAT, SolverStatus.UNSAT): FormalOutcome.REFUTED,
    (SolverStatus.SAT, SolverStatus.SAT): FormalOutcome.UNDETERMINED,
    (SolverStatus.UNSAT, SolverStatus.UNSAT): FormalOutcome.HOLD,
}
_DECISIVE = {FormalOutcome.PROVED, FormalOutcome.REFUTED}


class OfflineIntervalProver:
    """Zero-dependency interval solver for reproducible offline proof/conflict tests."""

    def _check_sat(self, spec: FormalPropositionSpec, goal_polarity: bool | None, timeout_s: float) -> SolverStatus:
        deadline = monotonic() + timeout_s
        domains: dict[str, _IntegerDomain] = {}
        expressions = spec.assumptions if goal_polarity is None else (*spec.assumptions, spec.goal)
        for index, expr in enumerate(expressions):
            if monotonic() >= deadline:
                return SolverStatus.TIMEOUT
            match = _COMPARISON.fullmatch(expr)
            if not match:
                return SolverStatus.ERROR
            name, op, literal = match.groups()
            if spec.sorts.get(name) != "Int":
                return SolverStatus.ERROR
            if index == len(spec.assumptions) and goal_polarity is False:
                op = _COMPLEMENT[op]
            domains.setdefault(name, _IntegerDomain()).restrict(op, int(literal))
        return SolverStatus.SAT if all(d.has_model() for d in domains.values()) else SolverStatus.UNSAT

    def verify(self, spec: FormalPropositionSpec, *, timeout_seconds: float = 5.0) -> FormalReviewAppendix:
        scope = json.dumps([spec.scope_ref, spec.artifact_digest], separators=(",", ":"))
        premise = self._check_sat(spec, None, timeout_seconds)
        if premise is SolverStatus.UNSAT:
            return FormalReviewAppendix(
                spec.proposition_id, scope, premise, None, None, FormalOutcome.INCONSISTENT_PREMISES, True, "premise=UNSAT"
            )
        if premise is not SolverStatus.SAT:
            return FormalReviewAppendix(
                spec.proposition_id, scope, premise, None, None, FormalOutcome.INCONCLUSIVE, False, f"premise={premise.value}"
            )
        neg = self._check_sat(spec, False, timeout_seconds)
        pos = self._check_sat(spec, True, timeout_seconds)
        outcome = _DUAL.get((neg, pos), FormalOutcome.INCONCLUSIVE)
        if outcome in _DECISIVE and not spec.coverage.is_over_approximation_proven:
            return FormalReviewAppendix(
                spec.proposition_id,
                scope,
                premise,
                neg,
                pos,
                FormalOutcome.COVERAGE_UNPROVEN,
                False,
                "missing abstraction coverage evidence",
            )
        return FormalReviewAppendix(
            spec.proposition_id,
            scope,
            premise,
            neg,
            pos,
            outcome,
            human_review_hold=outcome is FormalOutcome.HOLD,
            reason=f"neg={neg.value}, pos={pos.value}",
        )


def reconcile_with_counterexample(
    appendix: FormalReviewAppendix,
    receipt: CounterexampleReceipt,
) -> FormalReviewAppendix:
    """When a formal proof claims exclusion/refutation but a runtime counterexample reproduces, force HOLD."""
    is_conflict = (
        receipt.reproduced
        and receipt.formal_scope_ref == appendix.formal_scope_ref
        and appendix.premise_status is SolverStatus.SAT
        and appendix.outcome in _DECISIVE
    )
    if not is_conflict:
        return appendix
    return replace(
        appendix,
        outcome=FormalOutcome.HOLD,
        human_review_hold=True,
        counterexamples=(*appendix.counterexamples, receipt),
        reason=f"{appendix.reason}; HUMAN_REVIEW_HOLD: observed counterexample {receipt.receipt_id}",
    )
