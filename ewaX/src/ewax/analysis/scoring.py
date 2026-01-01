"""Score findings based on context, sanitization, and other factors."""

import logging

from ewax.core.models import Confidence, ContextType, Evidence, SanitizationType

logger = logging.getLogger(__name__)


class FindingScorer:
    """
    Score potential XSS findings.

    Combines multiple factors to assess likelihood and impact.
    """

    # Context risk weights (0-10)
    CONTEXT_WEIGHTS = {
        ContextType.SCRIPT_BLOCK: 10,
        ContextType.HTML_ATTRIBUTE_UNQUOTED: 9,
        ContextType.HTML_ATTRIBUTE: 7,
        ContextType.SCRIPT_STRING: 7,
        ContextType.URL_PARAM: 6,
        ContextType.STYLE_BLOCK: 5,
        ContextType.HTML_TEXT: 4,
        ContextType.JSON_STRING: 3,
        ContextType.COMMENT: 1,
        ContextType.UNKNOWN: 2,
    }

    # Sanitization effectiveness multipliers
    SANITIZATION_MULTIPLIERS = {
        SanitizationType.NONE: 1.0,  # No sanitization
        SanitizationType.HTML_ENCODE: 0.2,  # Strong mitigation
        SanitizationType.JS_ESCAPE: 0.3,  # Good mitigation
        SanitizationType.URL_ENCODE: 0.3,  # Good mitigation
        SanitizationType.FILTERED: 0.5,  # Depends on what's filtered
        SanitizationType.UNKNOWN: 0.6,  # Unknown effectiveness
    }

    def score_finding(
        self,
        context_type: ContextType,
        sanitization: SanitizationType,
        reflection_count: int = 1,
        is_error_page: bool = False,
        dom_verified: bool = False,
    ) -> tuple[float, Confidence]:
        """
        Calculate risk score for a finding.

        Args:
            context_type: Where input is reflected
            sanitization: Type of sanitization detected
            reflection_count: Number of reflections
            is_error_page: Whether response is likely an error page
            dom_verified: Whether presence was verified in DOM

        Returns:
            Tuple of (risk_score, confidence_level)
            risk_score: 0-10 scale
        """
        # Base score from context
        base_score = self.CONTEXT_WEIGHTS.get(context_type, 2)

        # Apply sanitization multiplier
        san_multiplier = self.SANITIZATION_MULTIPLIERS.get(sanitization, 0.6)
        score = base_score * san_multiplier

        # Multiple reflections increase risk slightly
        if reflection_count > 1:
            score = min(10.0, score * 1.1)

        # Error pages are less concerning
        if is_error_page:
            score *= 0.7

        # DOM verification increases confidence
        if dom_verified:
            score = min(10.0, score * 1.2)

        # Determine confidence level
        confidence = self._determine_confidence(
            score, sanitization, context_type, is_error_page, dom_verified
        )

        return round(score, 2), confidence

    def _determine_confidence(
        self,
        score: float,
        sanitization: SanitizationType,
        context_type: ContextType,
        is_error_page: bool,
        dom_verified: bool,
    ) -> Confidence:
        """
        Determine confidence level.

        Args:
            score: Risk score
            sanitization: Sanitization type
            context_type: Context type
            is_error_page: Error page flag
            dom_verified: DOM verification flag

        Returns:
            Confidence level
        """
        # High confidence criteria
        if (
            score >= 7.0
            and sanitization == SanitizationType.NONE
            and context_type
            in [ContextType.SCRIPT_BLOCK, ContextType.HTML_ATTRIBUTE_UNQUOTED]
            and not is_error_page
        ):
            return Confidence.HIGH

        # DOM verified increases confidence
        if dom_verified and score >= 6.0 and sanitization == SanitizationType.NONE:
            return Confidence.HIGH

        # Medium confidence
        if score >= 5.0 and not is_error_page:
            return Confidence.MEDIUM

        if score >= 4.0 and sanitization in [SanitizationType.FILTERED, SanitizationType.UNKNOWN]:
            return Confidence.MEDIUM

        # Low confidence
        if score >= 3.0:
            return Confidence.LOW

        # Informational only
        return Confidence.INFO

    def score_evidence(self, evidence: Evidence) -> tuple[float, Confidence]:
        """
        Score a single Evidence object.

        Args:
            evidence: Evidence object

        Returns:
            Tuple of (risk_score, confidence)
        """
        return self.score_finding(
            context_type=evidence.context_type,
            sanitization=evidence.sanitization,
            reflection_count=1,
        )

    def aggregate_scores(self, evidence_list: list[Evidence]) -> tuple[float, Confidence]:
        """
        Aggregate scores from multiple evidence items.

        Takes the highest risk score and confidence.

        Args:
            evidence_list: List of Evidence objects

        Returns:
            Tuple of (max_risk_score, highest_confidence)
        """
        if not evidence_list:
            return 0.0, Confidence.INFO

        scores = []
        confidences = []

        for evidence in evidence_list:
            score, confidence = self.score_evidence(evidence)
            scores.append(score)
            confidences.append(confidence)

        max_score = max(scores)

        # Determine highest confidence
        confidence_order = [Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW, Confidence.INFO]
        highest_confidence = Confidence.INFO
        for conf_level in confidence_order:
            if conf_level in confidences:
                highest_confidence = conf_level
                break

        return max_score, highest_confidence

    def should_report(
        self, confidence: Confidence, min_confidence: Confidence = Confidence.LOW
    ) -> bool:
        """
        Determine if finding should be reported based on confidence threshold.

        Args:
            confidence: Finding confidence
            min_confidence: Minimum confidence to report

        Returns:
            True if should be reported
        """
        confidence_order = [Confidence.INFO, Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH]

        return confidence_order.index(confidence) >= confidence_order.index(min_confidence)
