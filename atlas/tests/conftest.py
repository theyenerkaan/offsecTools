"""Pytest configuration."""

import pytest


@pytest.fixture
def sample_html():
    """Sample HTML for testing."""
    return """
    <html>
    <head><title>Test</title></head>
    <body>
        <h1>Test Page</h1>
        <a href="/page1">Link 1</a>
        <a href="/page2">Link 2</a>
        <form action="/submit" method="POST">
            <input type="text" name="username" />
            <input type="password" name="password" />
            <button type="submit">Submit</button>
        </form>
    </body>
    </html>
    """


@pytest.fixture
def sample_config_dict():
    """Sample configuration dictionary."""
    return {
        "scope": {
            "allowed_hosts": ["test.local", "localhost"],
            "allowed_networks": ["127.0.0.0/8", "10.0.0.0/8"],
        },
        "rate_limit": {
            "requests_per_second": 10.0,
            "max_concurrent": 5,
        },
        "crawler": {
            "max_depth": 3,
            "max_pages": 100,
        },
    }
