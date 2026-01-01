"""OpenAPI/Swagger specification parser for discovering endpoints."""

import logging
from typing import Any
from urllib.parse import urljoin

import httpx
import yaml

from ewax.core.models import DiscoveredInput, HTTPMethod

logger = logging.getLogger(__name__)


class OpenAPIParser:
    """
    Parse OpenAPI/Swagger specifications to discover endpoints and parameters.

    This provides a comprehensive way to discover API endpoints when
    specification is available.
    """

    @staticmethod
    async def parse_from_url(spec_url: str) -> list[DiscoveredInput]:
        """
        Fetch and parse OpenAPI spec from URL.

        Args:
            spec_url: URL to OpenAPI/Swagger JSON or YAML

        Returns:
            List of discovered inputs
        """
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(spec_url)
                response.raise_for_status()

                content_type = response.headers.get("content-type", "")

                if "json" in content_type:
                    spec = response.json()
                else:
                    spec = yaml.safe_load(response.text)

                return OpenAPIParser.parse_spec(spec, spec_url)

        except Exception as e:
            logger.error(f"Failed to parse OpenAPI spec from {spec_url}: {e}")
            return []

    @staticmethod
    def parse_spec(spec: dict[str, Any], base_url: str) -> list[DiscoveredInput]:
        """
        Parse OpenAPI specification dict.

        Args:
            spec: OpenAPI specification dictionary
            base_url: Base URL for resolving paths

        Returns:
            List of discovered inputs
        """
        inputs = []

        try:
            # Get base path
            servers = spec.get("servers", [])
            if servers:
                base_path = servers[0].get("url", "")
            else:
                base_path = spec.get("basePath", "")

            # Parse paths
            paths = spec.get("paths", {})

            for path, path_item in paths.items():
                # Resolve full URL
                full_path = urljoin(base_url, base_path + path)

                # Iterate over HTTP methods
                for method in ["get", "post", "put", "patch", "delete"]:
                    if method not in path_item:
                        continue

                    operation = path_item[method]

                    try:
                        http_method = HTTPMethod[method.upper()]
                    except KeyError:
                        continue

                    # Extract parameters
                    parameters = operation.get("parameters", [])

                    for param in parameters:
                        param_name = param.get("name")
                        param_in = param.get("in")  # query, header, path, cookie

                        if not param_name or not param_in:
                            continue

                        # Map OpenAPI location to our input type
                        input_type = "query"
                        if param_in == "query":
                            input_type = "query"
                        elif param_in == "header":
                            input_type = "header"
                        elif param_in == "path":
                            input_type = "path"
                        elif param_in == "cookie":
                            input_type = "cookie"

                        inputs.append(
                            DiscoveredInput(
                                name=param_name,
                                input_type=input_type,
                                url=full_path,
                                method=http_method,
                                default_value=param.get("example"),
                                attributes={
                                    "schema": param.get("schema", {}),
                                    "required": param.get("required", False),
                                },
                            )
                        )

                    # Extract request body fields (JSON)
                    request_body = operation.get("requestBody")
                    if request_body:
                        content = request_body.get("content", {})
                        json_content = content.get("application/json")

                        if json_content:
                            schema = json_content.get("schema", {})
                            properties = schema.get("properties", {})

                            for field_name, field_schema in properties.items():
                                inputs.append(
                                    DiscoveredInput(
                                        name=field_name,
                                        input_type="json",
                                        url=full_path,
                                        method=http_method,
                                        default_value=field_schema.get("example"),
                                        attributes={"schema": field_schema},
                                    )
                                )

        except Exception as e:
            logger.error(f"Error parsing OpenAPI spec: {e}")

        logger.info(f"Discovered {len(inputs)} inputs from OpenAPI spec")
        return inputs

    @staticmethod
    def discover_spec_urls(base_url: str) -> list[str]:
        """
        Get common OpenAPI spec URL patterns.

        Args:
            base_url: Base URL of the API

        Returns:
            List of potential spec URLs to try
        """
        common_paths = [
            "/openapi.json",
            "/openapi.yaml",
            "/swagger.json",
            "/swagger.yaml",
            "/api/openapi.json",
            "/api/swagger.json",
            "/v1/openapi.json",
            "/v2/swagger.json",
            "/api-docs",
            "/api/docs",
            "/docs/openapi.json",
        ]

        return [urljoin(base_url, path) for path in common_paths]
