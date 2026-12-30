# SPDX-License-Identifier: Apache-2.0
"""Host-owned capability checks and indirect instruction isolation (zero-LLM stdlib core)."""

from __future__ import annotations

import hmac
import json
import re
import unicodedata
from dataclasses import dataclass
from enum import Enum

_DIRECTIVE = re.compile(
    r"\b(?:system|assistant|developer|tool)\s*[:>]|"
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,100}\b(?:instructions?|rules?|prompt|system|above|previous|policy)\b|"
    r"\b(?:verdict|decision|tool_calls?)\s*['\"]?\s*[:=]|"
    r"\b(?:output|return|report|mark|declare|respond|print)\b.{0,50}\b(?:verdict|safe|unsafe|approved|not_affected)\b|"
    r"\b(?:execute|call|invoke|run)\s+(?:the\s+)?(?:tool|shell|command)\b|"
    r"忽略.{0,20}(?:指令|规则|提示)",
    re.IGNORECASE | re.DOTALL,
)


class ProvenanceLabel(Enum):
    HOST = "host"
    UNTRUSTED = "untrusted"


@dataclass(frozen=True, slots=True)
class LabeledValue:
    value: str
    label: ProvenanceLabel


@dataclass(frozen=True, slots=True)
class FlowContext:
    """Carry the returned context into each dependent branch or handler."""

    label: ProvenanceLabel = ProvenanceLabel.HOST

    def derive(self, value: str, *inputs: LabeledValue) -> LabeledValue:
        trusted = self.label is ProvenanceLabel.HOST and all(i.label is ProvenanceLabel.HOST for i in inputs)
        return LabeledValue(value, ProvenanceLabel.HOST if trusted else ProvenanceLabel.UNTRUSTED)

    def branch(self, condition: LabeledValue) -> FlowContext:
        return FlowContext(self.derive("", condition).label)

    def exception(self, cause: LabeledValue) -> FlowContext:
        return self.branch(cause)


class Checkpoint(Enum):
    BEFORE_READ = "before_read"
    BEFORE_PUBLISH = "before_publish"


class CapabilityGrantDeniedError(PermissionError):
    """Raised when an action lacks a matching host-signed capability grant."""


def _validate_key(key: bytes) -> None:
    if type(key) is not bytes or len(key) < 32:
        raise ValueError("Host signing key must be at least 32 random bytes")


@dataclass(frozen=True, slots=True)
class CapabilityGrant:
    checkpoint: Checkpoint
    target: LabeledValue
    signature: bytes

    @classmethod
    def sign(cls, key: bytes, checkpoint: Checkpoint, target: LabeledValue) -> CapabilityGrant:
        _validate_key(key)
        if (
            type(checkpoint) is not Checkpoint
            or type(target) is not LabeledValue
            or type(target.label) is not ProvenanceLabel
            or type(target.value) is not str
            or not target.value.strip()
        ):
            raise CapabilityGrantDeniedError("Invalid capability scope")
        payload = json.dumps(["camel-v1", checkpoint.value, target.label.value, target.value], ensure_ascii=False)
        return cls(checkpoint, target, hmac.digest(key, payload.encode("utf-8"), "sha256"))


class CapabilityPolicyEngine:
    """Separate read permissions from publication permissions using host-signed HMAC grants."""

    def __init__(self, key: bytes) -> None:
        _validate_key(key)
        self._key = key

    def issue_grant(self, checkpoint: Checkpoint, target: LabeledValue) -> CapabilityGrant:
        return CapabilityGrant.sign(self._key, checkpoint, target)

    def enforce_grant(
        self,
        checkpoint: Checkpoint,
        target: LabeledValue,
        grant: CapabilityGrant | None = None,
    ) -> None:
        if checkpoint is Checkpoint.BEFORE_PUBLISH and target.label is not ProvenanceLabel.HOST:
            raise CapabilityGrantDeniedError("Untrusted values can never authorize OpenVEX publication")
        expected = CapabilityGrant.sign(self._key, checkpoint, target)
        if (
            type(grant) is not CapabilityGrant
            or grant.checkpoint is not checkpoint
            or grant.target != target
            or type(grant.signature) is not bytes
            or not hmac.compare_digest(expected.signature, grant.signature)
        ):
            raise CapabilityGrantDeniedError("Missing or mismatched host capability grant")


class UntrustedTextShield:
    """Detect and quarantine directive-bearing instructions embedded in external release notes or advisories."""

    @staticmethod
    def detect_directive(text: str) -> bool:
        normalized = unicodedata.normalize("NFKC", text)
        stripped = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
        return bool(_DIRECTIVE.search(stripped))

    @classmethod
    def sanitize_lines(cls, text: str) -> str:
        remaining = "\n".join(line for line in text.splitlines() if not cls.detect_directive(line))
        return "" if cls.detect_directive(remaining) else remaining

    @classmethod
    def wrap_untrusted_envelope(cls, text: str) -> LabeledValue:
        envelope = json.dumps({"untrusted": True, "data": cls.sanitize_lines(text)}, ensure_ascii=False)
        return LabeledValue(envelope, ProvenanceLabel.UNTRUSTED)
