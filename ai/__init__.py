"""VisiNet AI package (v0.4.2).

OpenAI-powered narrative insights layered on top of VisiNet's deterministic
diff / risk / decision pipelines.

The AI layer is strictly *additive*: every existing finding, decision, and
report stays exactly as before. The AI only summarizes structured metadata
that VisiNet has already computed — raw configuration text is never sent to
the model.
"""

from ai.insights import (
    InsightsResult,
    InsightsStream,
    AIFeatureStatus,
    VALID_KINDS,
    ai_feature_status,
    generate_change_insights,
    stream_change_insights,
    summarize_backup_compare,
    summarize_drift,
    summarize_quick_check,
)

__all__ = [
    "InsightsResult",
    "InsightsStream",
    "AIFeatureStatus",
    "VALID_KINDS",
    "ai_feature_status",
    "generate_change_insights",
    "stream_change_insights",
    "summarize_backup_compare",
    "summarize_drift",
    "summarize_quick_check",
]
