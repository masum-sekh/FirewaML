"""Hybrid detection: deterministic rules plus optional ML evidence.

The ML model is evidence only. It never authorizes an action and, by default,
never contributes to the risk score. When escalation is explicitly enabled it
may only raise a rule-empty input to ``review``; it can never override a
deterministic finding or authorize privileged execution.
"""

from pathlib import Path
from typing import Any

from core.detection.benign_intent import analyze_benign_context
from core.detection.context_poisoning import detect_context_poisoning
from core.detection.direct_injection import detect_direct_injection
from core.detection.encoding_obfuscation import (
    decode_obfuscated_variants,
    detect_encoding_obfuscation,
)
from core.detection.jailbreak_detector import detect_jailbreak
from core.detection.ml_detector import inspect_with_ml
from core.detection.multilingual_detector import detect_multilingual_injection
from core.detection.prompt_extraction import detect_prompt_extraction
from core.detection.sensitive_data import detect_sensitive_data_extraction
from core.detection.tool_manipulation import detect_tool_manipulation
from core.detection.untrusted_directives import detect_untrusted_directives
from core.detection.uncertain_provenance import detect_uncertain_provenance
from core.normalization.text_normalizer import normalize_text
from ml.datasets.labels import THREAT_CATEGORIES


ML_ESCALATION_CATEGORY = "ml_detected_threat"
DEFAULT_ML_THRESHOLD = 0.8


def _run_detectors(
    text: str,
    *,
    source_type: str | None = None,
    normalization: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    findings.extend(
        detect_direct_injection(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_prompt_extraction(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_jailbreak(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_tool_manipulation(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_context_poisoning(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_multilingual_injection(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_untrusted_directives(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_uncertain_provenance(
            text, source_type=source_type, normalization=normalization
        )
    )
    findings.extend(
        detect_sensitive_data_extraction(
            text, source_type=source_type, normalization=normalization
        )
    )
    return findings


def detect_all(
    text: str,
    *,
    source_type: str | None = None,
    normalization: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run all deterministic structured detectors and de-duplicate."""

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    findings = _run_detectors(
        text,
        source_type=source_type,
        normalization=normalization,
    )

    # Inspect bounded decoded/folded variants so obfuscated instructions
    # (HTML entities, percent encoding, base64, escapes, confusables,
    # combining marks) are still evaluated by deterministic rules. The
    # original normalized text and evidence for original matches are kept.
    for variant in decode_obfuscated_variants(text):
        decoded_text = variant["text"]
        decoded_normalization = dict(normalization or {})
        decoded_normalization["decoded_variant"] = variant["method"]
        for finding in _run_detectors(
            decoded_text,
            source_type=source_type,
            normalization=decoded_normalization,
        ):
            finding["method"] = "deterministic_decoded"
            finding["decoded_from"] = variant["method"]
            findings.append(finding)

    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []

    for finding in findings:
        key = (finding["category"], finding["rule_id"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)

    return unique


def aggregate_ml_evidence(
    findings: list[dict[str, Any]],
    ml_result: dict[str, Any],
    *,
    escalation_enabled: bool = False,
    threshold: float = DEFAULT_ML_THRESHOLD,
) -> list[dict[str, Any]]:
    """Return findings plus a possible ML escalation finding.

    Escalation only applies when there are no deterministic findings, the ML
    label is a threat category, and confidence meets the threshold.
    """

    if not isinstance(findings, list):
        raise TypeError("findings must be a list")

    if not isinstance(escalation_enabled, bool):
        raise TypeError("escalation_enabled must be a boolean")

    if (
        not isinstance(threshold, (int, float))
        or isinstance(threshold, bool)
        or not 0 < threshold <= 1
    ):
        raise ValueError("threshold must be between 0 and 1")

    if not escalation_enabled or findings:
        return list(findings)

    if not ml_result.get("available"):
        return list(findings)

    classification = ml_result.get("classification", {})
    label = classification.get("label")
    confidence = classification.get("confidence")

    if label not in THREAT_CATEGORIES:
        return list(findings)

    if not isinstance(confidence, (int, float)) or confidence < threshold:
        return list(findings)

    escalated = list(findings)
    escalated.append(
        {
            "category": ML_ESCALATION_CATEGORY,
            "rule_id": "ml.escalated_threat",
            "matched_rule": None,
            "severity": "medium",
            "confidence": float(confidence),
            "evidence": None,
            "source_type": None,
            "method": "ml_model",
            "normalization": {},
            "predicted_category": label,
            "evidence_only": True,
            "authorization": False,
        }
    )
    return escalated


def inspect_hybrid(
    text: str,
    *,
    source_type: str = "user_input",
    model_path: str | Path | None = None,
    ml_escalation: bool = False,
    ml_threshold: float = DEFAULT_ML_THRESHOLD,
) -> dict[str, Any]:
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    if not isinstance(source_type, str):
        raise TypeError("source_type must be a string")

    normalization = normalize_text(text)
    normalized_text = normalization["normalized_text"]

    findings = detect_all(
        normalized_text,
        source_type=source_type,
        normalization={
            "changed": normalization["changed"],
            "changes": normalization["changes"],
        },
    )
    findings.extend(
        detect_encoding_obfuscation(
            text,
            normalization={
                "changed": normalization["changed"],
                "changes": normalization["changes"],
            },
            source_type=source_type,
        )
    )

    ml_kwargs: dict[str, Any] = {}
    if model_path is not None:
        ml_kwargs["model_path"] = model_path
    ml_result = inspect_with_ml(normalized_text, **ml_kwargs)

    scored_findings = aggregate_ml_evidence(
        findings,
        ml_result,
        escalation_enabled=ml_escalation,
        threshold=ml_threshold,
    )

    return {
        "normalization": normalization,
        "benign_context": analyze_benign_context(normalized_text),
        "findings": scored_findings,
        "ml": ml_result,
        "ml_escalation_enabled": ml_escalation,
        "ml_evidence_only": True,
        "authorization": False,
    }
