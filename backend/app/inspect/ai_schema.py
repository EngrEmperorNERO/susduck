from __future__ import annotations

from typing import Any

AI_LIST_FIELDS = (
    "why_it_matters",
    "benign_possibilities",
    "missing_evidence",
    "recommended_checks",
)

AI_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "assessment": {"type": "string", "maxLength": 600},
        "why_it_matters": {
            "type": "array", "items": {"type": "string", "maxLength": 300}, "maxItems": 3,
        },
        "benign_possibilities": {
            "type": "array", "items": {"type": "string", "maxLength": 300}, "maxItems": 3,
        },
        "missing_evidence": {
            "type": "array", "items": {"type": "string", "maxLength": 300}, "maxItems": 3,
        },
        "recommended_checks": {
            "type": "array", "items": {"type": "string", "maxLength": 300}, "maxItems": 3,
        },
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "requires_human_review": {"type": "boolean"},
    },
    "required": [
        "assessment",
        "why_it_matters",
        "benign_possibilities",
        "missing_evidence",
        "recommended_checks",
        "confidence",
        "requires_human_review",
    ],
}

