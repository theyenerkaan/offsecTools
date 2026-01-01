"""Test configuration and fixtures."""

import pytest

from ewax.core.config import Config, ScopeConfig
from ewax.core.models import HTTPMethod, Target


@pytest.fixture
def sample_config() -> Config:
    """Create a sample configuration for testing."""
    return Config(
        scope=ScopeConfig(
            allowlist=["http://localhost:3000", "https://example.com"],
            block_private=True,
        )
    )


@pytest.fixture
def sample_target() -> Target:
    """Create a sample target for testing."""
    return Target(
        url="http://localhost:3000/test",
        method=HTTPMethod.GET,
    )


@pytest.fixture
def sample_html() -> str:
    """Sample HTML for testing."""
    return """
    <!DOCTYPE html>
    <html>
    <head><title>Test Page</title></head>
    <body>
        <h1>Test</h1>
        <form action="/submit" method="post">
            <input type="text" name="username" />
            <input type="password" name="password" />
            <input type="submit" value="Login" />
        </form>
        <div id="content">Hello World</div>
        <script>
            var data = "test";
        </script>
    </body>
    </html>
    """
