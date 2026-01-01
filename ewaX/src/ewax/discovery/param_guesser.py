"""Conservative parameter discovery through safe guessing."""

import logging

from ewax.core.models import DiscoveredInput, HTTPMethod

logger = logging.getLogger(__name__)


class ParamGuesser:
    """
    Discover potential parameters through safe, conservative guessing.

    NOTE: This is OFF by default in config. Only common, safe parameter
    names that are unlikely to cause side effects.
    """

    # Common read-only parameters (safe to test)
    COMMON_PARAMS = [
        # Search/filter
        "q",
        "search",
        "query",
        "filter",
        "keyword",
        "term",
        # Display/view
        "id",
        "page",
        "sort",
        "order",
        "limit",
        "offset",
        "view",
        "tab",
        "category",
        "type",
        # Language/locale
        "lang",
        "locale",
        "language",
        # Tracking (typically safe)
        "ref",
        "source",
        "utm_source",
        "utm_campaign",
    ]

    @staticmethod
    def guess_params(url: str, max_params: int = 5) -> list[DiscoveredInput]:
        """
        Guess common parameters for a URL.

        Args:
            url: Target URL
            max_params: Maximum number of parameters to guess

        Returns:
            List of DiscoveredInput objects
        """
        inputs = []

        logger.debug(f"Guessing parameters for {url}")

        for param_name in ParamGuesser.COMMON_PARAMS[:max_params]:
            inputs.append(
                DiscoveredInput(
                    name=param_name,
                    input_type="query",
                    url=url,
                    method=HTTPMethod.GET,
                    default_value=None,
                )
            )

        logger.debug(f"Guessed {len(inputs)} parameters for {url}")
        return inputs

    @staticmethod
    def guess_json_fields(url: str) -> list[DiscoveredInput]:
        """
        Guess common JSON field names for API endpoints.

        Args:
            url: API endpoint URL

        Returns:
            List of DiscoveredInput objects for JSON fields
        """
        # Common API field names
        json_fields = [
            "name",
            "title",
            "description",
            "message",
            "comment",
            "text",
            "query",
            "search",
        ]

        inputs = []

        for field_name in json_fields:
            inputs.append(
                DiscoveredInput(
                    name=field_name,
                    input_type="json",
                    url=url,
                    method=HTTPMethod.POST,
                    default_value=None,
                )
            )

        return inputs
