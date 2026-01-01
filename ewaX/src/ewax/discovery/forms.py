"""Form extraction from HTML pages."""

import logging
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ewax.core.models import DiscoveredInput, FormInfo, HTTPMethod

logger = logging.getLogger(__name__)


class FormExtractor:
    """
    Extract forms and input fields from HTML.

    Discovers potential injection points from form fields.
    """

    @staticmethod
    def extract_forms(html: str, source_url: str) -> list[FormInfo]:
        """
        Extract all forms from HTML.

        Args:
            html: HTML content
            source_url: URL where HTML was fetched from

        Returns:
            List of FormInfo objects
        """
        forms = []

        try:
            soup = BeautifulSoup(html, "lxml")

            for form_tag in soup.find_all("form"):
                form_info = FormExtractor._parse_form(form_tag, source_url)
                if form_info:
                    forms.append(form_info)
                    logger.debug(
                        f"Extracted form: {form_info.method} {form_info.action} "
                        f"with {len(form_info.inputs)} inputs"
                    )

        except Exception as e:
            logger.warning(f"Error extracting forms from {source_url}: {e}")

        return forms

    @staticmethod
    def _parse_form(form_tag: Any, source_url: str) -> FormInfo | None:
        """
        Parse a single form tag.

        Args:
            form_tag: BeautifulSoup form tag
            source_url: Source URL for resolving relative action

        Returns:
            FormInfo object or None
        """
        try:
            # Get form action
            action = form_tag.get("action", "")
            if not action:
                action = source_url  # Submit to same page
            else:
                action = urljoin(source_url, action)

            # Get method
            method_str = form_tag.get("method", "get").upper()
            try:
                method = HTTPMethod[method_str]
            except KeyError:
                method = HTTPMethod.GET

            # Get encoding
            encoding = form_tag.get("enctype", "application/x-www-form-urlencoded")

            # Extract inputs
            inputs = FormExtractor._extract_inputs(form_tag, action, method)

            return FormInfo(
                action=action,
                method=method,
                encoding=encoding,
                inputs=inputs,
                source_url=source_url,
            )

        except Exception as e:
            logger.warning(f"Error parsing form: {e}")
            return None

    @staticmethod
    def _extract_inputs(
        form_tag: Any, form_action: str, form_method: HTTPMethod
    ) -> list[DiscoveredInput]:
        """
        Extract input fields from form.

        Args:
            form_tag: BeautifulSoup form tag
            form_action: Form action URL
            form_method: Form method

        Returns:
            List of DiscoveredInput objects
        """
        inputs = []

        # Input tags
        for input_tag in form_tag.find_all("input"):
            discovered_input = FormExtractor._parse_input_tag(
                input_tag, form_action, form_method
            )
            if discovered_input:
                inputs.append(discovered_input)

        # Textarea tags
        for textarea in form_tag.find_all("textarea"):
            name = textarea.get("name")
            if name:
                inputs.append(
                    DiscoveredInput(
                        name=name,
                        input_type="form",
                        url=form_action,
                        method=form_method,
                        form_action=form_action,
                        default_value=textarea.get_text(),
                        attributes=FormExtractor._normalize_attributes(dict(textarea.attrs)),
                    )
                )

        # Select tags
        for select in form_tag.find_all("select"):
            name = select.get("name")
            if name:
                # Get selected option if any
                default_value = None
                selected_option = select.find("option", selected=True)
                if selected_option:
                    default_value = selected_option.get("value")
                elif select.find("option"):
                    # Use first option as default
                    first_option = select.find("option")
                    default_value = first_option.get("value")

                inputs.append(
                    DiscoveredInput(
                        name=name,
                        input_type="form",
                        url=form_action,
                        method=form_method,
                        form_action=form_action,
                        default_value=default_value,
                        attributes=FormExtractor._normalize_attributes(dict(select.attrs)),
                    )
                )

        return inputs

    @staticmethod
    def _normalize_attributes(attrs: dict) -> dict[str, str]:
        """
        Normalize HTML attributes for Pydantic validation.
        BeautifulSoup returns 'class' as a list, we need to convert it to string.
        
        Args:
            attrs: Raw attributes from BeautifulSoup
            
        Returns:
            Dictionary with all values as strings
        """
        normalized = {}
        for key, value in attrs.items():
            if isinstance(value, list):
                # Join list values with space (e.g., class="a b c")
                normalized[key] = " ".join(value)
            else:
                normalized[key] = str(value) if value is not None else ""
        return normalized

    @staticmethod
    def _parse_input_tag(
        input_tag: Any, form_action: str, form_method: HTTPMethod
    ) -> DiscoveredInput | None:
        """
        Parse a single input tag.

        Args:
            input_tag: BeautifulSoup input tag
            form_action: Form action URL
            form_method: Form method

        Returns:
            DiscoveredInput or None
        """
        name = input_tag.get("name")
        if not name:
            return None

        input_type = input_tag.get("type", "text").lower()

        # Skip certain input types
        if input_type in ["submit", "button", "reset", "image", "file"]:
            return None

        # Get default value
        default_value = input_tag.get("value")

        return DiscoveredInput(
            name=name,
            input_type="form",
            url=form_action,
            method=form_method,
            form_action=form_action,
            default_value=default_value,
            attributes=FormExtractor._normalize_attributes(dict(input_tag.attrs)),
        )

    @staticmethod
    def extract_query_params(url: str) -> list[DiscoveredInput]:
        """
        Extract query parameters from URL.

        Args:
            url: URL with query string

        Returns:
            List of DiscoveredInput objects
        """
        inputs = []

        try:
            parsed = urlparse(url)
            if not parsed.query:
                return inputs

            # Parse query string
            from urllib.parse import parse_qs

            params = parse_qs(parsed.query, keep_blank_values=True)

            for name, values in params.items():
                # Use first value as default
                default_value = values[0] if values else ""

                inputs.append(
                    DiscoveredInput(
                        name=name,
                        input_type="query",
                        url=url,
                        method=HTTPMethod.GET,
                        default_value=default_value,
                    )
                )

        except Exception as e:
            logger.warning(f"Error extracting query params from {url}: {e}")

        return inputs
