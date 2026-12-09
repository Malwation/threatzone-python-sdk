"""Contract tests for SDK 1.5.0. One class per task."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

import threatzone
import threatzone.types
from tests.conftest import dynamic_verdict_payload, run_notes_payload, verdict_payload
from threatzone.types import (
    DynamicVerdictBrief,
    Indicator,
    IndicatorRelated,
    RunAnalysisCutShort,
    RunNotes,
    ScoreBreakdown,
    ScoreContributor,
    Verdict,
    VerdictNarrative,
)


class TestScoreAndVerdict:
    def test_contributor_reads_score(self) -> None:
        c = ScoreContributor.model_validate(
            {"source": "indicator", "title": "t", "score": 42.5, "level": "malicious"}
        )
        assert c.score == 42.5
        assert not hasattr(c, "points") and not hasattr(c, "indicator_id")

    def test_breakdown_reads_level(self) -> None:
        b = ScoreBreakdown.model_validate(
            {"level": "suspicious", "score": 55.0, "contributors": []}
        )
        assert b.level == "suspicious"
        assert {"verdict", "deciding_layer", "what_would_change"}.isdisjoint(
            ScoreBreakdown.model_fields
        )

    def test_dynamic_verdict_reads_level_and_summary(self) -> None:
        d = DynamicVerdictBrief.model_validate(dynamic_verdict_payload())
        assert d.level == "malicious"
        assert {"tier", "headline", "tier_reason", "comparison"}.isdisjoint(
            DynamicVerdictBrief.model_fields
        )

    def test_verdict_has_no_prose_tier_or_format(self) -> None:
        v = Verdict.model_validate(verdict_payload())
        assert v.level == "malicious"
        assert {"tier", "format"}.isdisjoint(Verdict.model_fields)
        assert {"headline", "tier_reason", "text"}.isdisjoint(VerdictNarrative.model_fields)
        assert not hasattr(threatzone, "VerdictTier")
        assert not hasattr(threatzone.types, "VerdictTier")

    def test_seconds_suffixes(self) -> None:
        assert Indicator.model_fields["t_offset_seconds"].alias == "tOffsetSeconds"
        assert Indicator.model_fields["span_seconds"].alias == "spanSeconds"
        assert Indicator.model_fields["why_this_level"].alias == "whyThisLevel"
        assert RunAnalysisCutShort.model_fields["ended_at_seconds"].alias == "endedAtSeconds"
        assert {"t_offset_s", "actor"}.isdisjoint(IndicatorRelated.model_fields)
        assert {"summary", "what_happened", "why_it_matters", "why_matched"}.isdisjoint(
            Indicator.model_fields
        )

    def test_network_notes_are_code_and_text(self) -> None:
        notes = RunNotes.model_validate(
            run_notes_payload(
                networkNotes=[
                    {"code": "internet_connection_failed", "text": "The run had no internet."}
                ]
            )
        )
        assert notes.network_notes[0].code == "internet_connection_failed"

    def test_old_names_do_not_parse_into_new_fields(self) -> None:
        with pytest.raises(ValidationError):
            ScoreContributor.model_validate(
                {"source": "indicator", "title": "t", "points": 1.0, "level": "benign"}
            )
