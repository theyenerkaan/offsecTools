"""Form extraction and parsing."""

from bs4 import BeautifulSoup

from atlas.core.models import Form, FormInput, HTTPMethod


class FormExtractor:
    """Extracts and parses HTML forms."""

    @staticmethod
    def extract_forms(html: str, base_url: str) -> list[Form]:
        """
        Extract all forms from HTML content.
        
        Args:
            html: HTML content
            base_url: Base URL for resolving relative actions
            
        Returns:
            List of Form objects
        """
        soup = BeautifulSoup(html, "lxml")
        forms = []

        for form_tag in soup.find_all("form"):
            action = form_tag.get("action", "")
            if not action:
                action = base_url
            elif not action.startswith("http"):
                # Resolve relative URL
                from urllib.parse import urljoin
                action = urljoin(base_url, action)

            method_str = form_tag.get("method", "GET").upper()
            try:
                method = HTTPMethod(method_str)
            except ValueError:
                method = HTTPMethod.GET

            enctype = form_tag.get("enctype", "application/x-www-form-urlencoded")

            inputs = []
            for input_tag in form_tag.find_all(["input", "textarea", "select"]):
                input_name = input_tag.get("name")
                if not input_name:
                    continue

                input_type = input_tag.get("type", "text")
                input_value = input_tag.get("value", "")
                required = input_tag.has_attr("required")

                inputs.append(
                    FormInput(
                        name=input_name,
                        type=input_type,
                        value=input_value,
                        required=required,
                    )
                )

            form = Form(
                action=action,
                method=method,
                inputs=inputs,
                enctype=enctype,
            )
            forms.append(form)

        return forms

    @staticmethod
    def extract_input_names(form: Form) -> list[str]:
        """Extract all input names from a form."""
        return [input_field.name for input_field in form.inputs]
