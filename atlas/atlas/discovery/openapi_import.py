"""OpenAPI/Swagger specification import (optional feature)."""

from typing import Any
from urllib.parse import urljoin

import yaml

from atlas.core.models import Endpoint, HTTPMethod


class OpenAPIImporter:
    """Import endpoints from OpenAPI/Swagger specifications."""

    @staticmethod
    def parse_spec(spec_data: dict[str, Any], base_url: str) -> list[Endpoint]:
        """
        Parse OpenAPI specification and extract endpoints.
        
        Args:
            spec_data: Parsed OpenAPI spec (dict)
            base_url: Base URL for the API
            
        Returns:
            List of Endpoint objects
        """
        endpoints = []
        
        # Get servers (OpenAPI 3.0) or basePath (Swagger 2.0)
        servers = spec_data.get("servers", [])
        if servers:
            base_url = servers[0].get("url", base_url)
        else:
            base_path = spec_data.get("basePath", "")
            base_url = urljoin(base_url, base_path)

        paths = spec_data.get("paths", {})
        
        for path, methods in paths.items():
            full_url = urljoin(base_url, path.lstrip("/"))
            
            for method, details in methods.items():
                if method.upper() not in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]:
                    continue
                
                try:
                    http_method = HTTPMethod(method.upper())
                except ValueError:
                    continue
                
                # Extract parameters
                parameters = []
                params = details.get("parameters", [])
                for param in params:
                    param_name = param.get("name")
                    if param_name:
                        parameters.append(param_name)
                
                endpoint = Endpoint(
                    url=full_url,
                    method=http_method,
                    parameters=parameters,
                    source="openapi",
                )
                endpoints.append(endpoint)
        
        return endpoints

    @staticmethod
    def from_url(url: str, http_client: Any) -> list[Endpoint]:
        """
        Fetch and parse OpenAPI spec from URL.
        
        Args:
            url: URL to OpenAPI spec (JSON or YAML)
            http_client: HTTP client instance
            
        Returns:
            List of Endpoint objects
        """
        try:
            response = http_client.get(url)
            response.raise_for_status()
            
            content_type = response.headers.get("content-type", "")
            
            if "json" in content_type:
                spec_data = response.json()
            else:
                spec_data = yaml.safe_load(response.text)
            
            # Extract base URL from the spec URL
            from urllib.parse import urlparse
            parsed = urlparse(url)
            base_url = f"{parsed.scheme}://{parsed.netloc}"
            
            return OpenAPIImporter.parse_spec(spec_data, base_url)
            
        except Exception as e:
            print(f"Error importing OpenAPI spec: {e}")
            return []

    @staticmethod
    def common_spec_paths() -> list[str]:
        """Return common OpenAPI spec paths to try."""
        return [
            "/openapi.json",
            "/openapi.yaml",
            "/swagger.json",
            "/swagger.yaml",
            "/api-docs",
            "/api/swagger.json",
            "/api/v1/swagger.json",
            "/v1/api-docs",
            "/v2/api-docs",
        ]
