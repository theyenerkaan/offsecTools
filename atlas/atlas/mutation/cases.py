"""Test case generation for marker-based mutation testing."""

from typing import Any
from urllib.parse import urlencode, parse_qs, urlparse, urlunparse

from atlas.core.models import Endpoint, Form, HTTPMethod
from atlas.mutation.marker import MarkerGenerator


class TestCase:
    """Represents a single test case with marker injection."""

    def __init__(
        self,
        endpoint: str,
        method: HTTPMethod,
        parameter: str,
        marker: str,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        content_type: str = "application/x-www-form-urlencoded",
    ) -> None:
        """Initialize test case."""
        self.endpoint = endpoint
        self.method = method
        self.parameter = parameter
        self.marker = marker
        self.data = data or {}
        self.headers = headers or {}
        self.content_type = content_type

    def __repr__(self) -> str:
        """String representation."""
        return f"TestCase({self.method.value} {self.endpoint} -> {self.parameter}={self.marker})"


class TestCaseGenerator:
    """Generates test cases for mutation testing."""

    def __init__(self, marker_generator: MarkerGenerator) -> None:
        """Initialize with marker generator."""
        self.marker_generator = marker_generator

    def generate_for_endpoint(
        self,
        endpoint: Endpoint,
        max_per_param: int = 3,
    ) -> list[TestCase]:
        """
        Generate test cases for an endpoint.
        
        Args:
            endpoint: Endpoint to test
            max_per_param: Maximum test cases per parameter
            
        Returns:
            List of TestCase objects
        """
        test_cases = []

        # Test query parameters
        if endpoint.parameters:
            for param in endpoint.parameters[:max_per_param]:
                marker = self.marker_generator.generate()
                
                # Inject marker into URL
                parsed = urlparse(endpoint.url)
                query_params = parse_qs(parsed.query)
                query_params[param] = [marker]
                new_query = urlencode(query_params, doseq=True)
                new_url = urlunparse((
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    new_query,
                    "",
                ))
                
                test_case = TestCase(
                    endpoint=new_url,
                    method=endpoint.method,
                    parameter=param,
                    marker=marker,
                )
                test_cases.append(test_case)

        # Test forms
        for form in endpoint.forms:
            form_cases = self.generate_for_form(form, endpoint.url, max_per_param)
            test_cases.extend(form_cases)

        return test_cases

    def generate_for_form(
        self,
        form: Form,
        base_url: str,
        max_per_param: int = 3,
    ) -> list[TestCase]:
        """
        Generate test cases for a form.
        
        Args:
            form: Form object
            base_url: Base URL (used if form action is relative)
            max_per_param: Maximum test cases per input
            
        Returns:
            List of TestCase objects
        """
        test_cases = []
        
        # Limit to first N inputs
        inputs_to_test = form.inputs[:max_per_param]
        
        for input_field in inputs_to_test:
            marker = self.marker_generator.generate()
            
            # Build form data with marker in target field
            form_data = {}
            for inp in form.inputs:
                if inp.name == input_field.name:
                    form_data[inp.name] = marker
                else:
                    # Use default value or empty string
                    form_data[inp.name] = inp.value or ""
            
            # Determine content type and headers
            headers = {}
            content_type = form.enctype
            
            if "multipart" in content_type:
                # For multipart, httpx will set the correct content-type with boundary
                headers["Content-Type"] = content_type
            
            test_case = TestCase(
                endpoint=form.action,
                method=form.method,
                parameter=input_field.name,
                marker=marker,
                data=form_data,
                headers=headers,
                content_type=content_type,
            )
            test_cases.append(test_case)
        
        return test_cases

    def generate_json_test_case(
        self,
        endpoint: str,
        parameter: str,
    ) -> TestCase:
        """
        Generate test case for JSON body parameter.
        
        Args:
            endpoint: URL endpoint
            parameter: JSON field name
            
        Returns:
            TestCase object
        """
        marker = self.marker_generator.generate()
        
        json_data = {parameter: marker}
        
        test_case = TestCase(
            endpoint=endpoint,
            method=HTTPMethod.POST,
            parameter=parameter,
            marker=marker,
            data=json_data,
            headers={"Content-Type": "application/json"},
            content_type="application/json",
        )
        
        return test_case
