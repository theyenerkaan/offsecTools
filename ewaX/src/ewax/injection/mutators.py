"""Generate safe test cases using marker tokens.

NO EXPLOIT PAYLOADS OR WAF BYPASS - only benign markers for reflection testing.
"""

import logging
from typing import Any
from urllib.parse import urlencode

from ewax.core.models import DiscoveredInput, HTTPMethod, RequestSpec
from ewax.injection.marker import MarkerGenerator

logger = logging.getLogger(__name__)


class TestCaseMutator:
    """
    Generate test cases by injecting benign markers into parameters.

    SAFETY: Uses only harmless marker tokens, no exploit payloads.
    """

    def __init__(self, marker_generator: MarkerGenerator):
        """
        Initialize mutator.

        Args:
            marker_generator: Marker generator instance
        """
        self.marker_gen = marker_generator

    def generate_test_cases(self, discovered_input: DiscoveredInput) -> list[RequestSpec]:
        """
        Generate test cases for a discovered input.

        Args:
            discovered_input: Input point to test

        Returns:
            List of RequestSpec objects
        """
        input_type = discovered_input.input_type

        if input_type == "query":
            return self._generate_query_tests(discovered_input)
        elif input_type == "form":
            return self._generate_form_tests(discovered_input)
        elif input_type == "json":
            return self._generate_json_tests(discovered_input)
        elif input_type == "header":
            return self._generate_header_tests(discovered_input)
        else:
            logger.warning(f"Unknown input type: {input_type}")
            return []

    def _generate_query_tests(self, input: DiscoveredInput) -> list[RequestSpec]:
        """Generate test cases for query parameters."""
        test_cases = []

        # Generate marker
        marker = self.marker_gen.generate(input.name)

        # Simple marker injection
        spec = RequestSpec(
            url=input.url,
            method=HTTPMethod.GET,
            params={input.name: marker},
        )
        test_cases.append(spec)

        logger.debug(f"Generated {len(test_cases)} query test cases for {input.name}")
        return test_cases

    def _generate_form_tests(self, input: DiscoveredInput) -> list[RequestSpec]:
        """Generate test cases for form fields."""
        test_cases = []

        marker = self.marker_gen.generate(input.name)

        # Determine content type from form encoding
        if input.form_action:
            url = input.form_action
        else:
            url = input.url

        # For POST forms
        if input.method == HTTPMethod.POST:
            # application/x-www-form-urlencoded
            spec = RequestSpec(
                url=url,
                method=HTTPMethod.POST,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                data={input.name: marker},
            )
            test_cases.append(spec)

        # For GET forms (less common)
        else:
            spec = RequestSpec(
                url=url,
                method=HTTPMethod.GET,
                params={input.name: marker},
            )
            test_cases.append(spec)

        logger.debug(f"Generated {len(test_cases)} form test cases for {input.name}")
        return test_cases

    def _generate_json_tests(self, input: DiscoveredInput) -> list[RequestSpec]:
        """Generate test cases for JSON fields."""
        test_cases = []

        marker = self.marker_gen.generate(input.name)

        # Simple JSON field injection
        spec = RequestSpec(
            url=input.url,
            method=input.method or HTTPMethod.POST,
            headers={"Content-Type": "application/json"},
            json={input.name: marker},
        )
        test_cases.append(spec)

        logger.debug(f"Generated {len(test_cases)} JSON test cases for {input.name}")
        return test_cases

    def _generate_header_tests(self, input: DiscoveredInput) -> list[RequestSpec]:
        """
        Generate test cases for header injection.

        NOTE: Header injection is OFF by default and should be used
        carefully as it's more invasive.
        """
        test_cases = []

        marker = self.marker_gen.generate(input.name)

        # Test specific header
        spec = RequestSpec(
            url=input.url,
            method=input.method or HTTPMethod.GET,
            headers={input.name: marker},
        )
        test_cases.append(spec)

        logger.debug(f"Generated {len(test_cases)} header test cases for {input.name}")
        return test_cases


class RequestBuilder:
    """
    Build complete HTTP requests from test cases.

    Handles proper encoding and formatting.
    """

    @staticmethod
    def build_query_string(params: dict[str, str]) -> str:
        """
        Build URL-encoded query string.

        Args:
            params: Parameter dictionary

        Returns:
            Encoded query string
        """
        return urlencode(params)

    @staticmethod
    def build_form_data(data: dict[str, Any]) -> str:
        """
        Build application/x-www-form-urlencoded data.

        Args:
            data: Form data dictionary

        Returns:
            Encoded form data
        """
        return urlencode(data)

    @staticmethod
    def merge_params(base_params: dict[str, str], test_params: dict[str, str]) -> dict[str, str]:
        """
        Merge base parameters with test parameters.

        Args:
            base_params: Base parameter set
            test_params: Test parameters (override base)

        Returns:
            Merged parameter dictionary
        """
        merged = base_params.copy()
        merged.update(test_params)
        return merged


class TestCaseGenerator:
    """
    High-level test case generator.

    Coordinates marker generation and mutation.
    """

    def __init__(self, marker_prefix: str = "ewax"):
        """
        Initialize test case generator.

        Args:
            marker_prefix: Prefix for markers
        """
        self.marker_gen = MarkerGenerator(prefix=marker_prefix)
        self.mutator = TestCaseMutator(self.marker_gen)

    def generate_all_tests(
        self, inputs: list[DiscoveredInput]
    ) -> dict[str, list[RequestSpec]]:
        """
        Generate all test cases for discovered inputs.

        Args:
            inputs: List of discovered inputs

        Returns:
            Dictionary mapping input names to test cases
        """
        all_tests: dict[str, list[RequestSpec]] = {}

        for input in inputs:
            test_cases = self.mutator.generate_test_cases(input)
            key = f"{input.url}:{input.name}"
            all_tests[key] = test_cases

        total_tests = sum(len(cases) for cases in all_tests.values())
        logger.info(
            f"Generated {total_tests} test cases for {len(inputs)} input points"
        )

        return all_tests

    def get_marker_generator(self) -> MarkerGenerator:
        """Get the marker generator instance."""
        return self.marker_gen
