"""Pytest configuration."""

import pytest


@pytest.fixture
def sample_html():
    """Sample HTML for testing."""
    return """
    <html>
        <head><title>Test</title></head>
        <body>
            <form action="/submit" method="POST">
                <input type="text" name="username" value="">
                <input type="password" name="password" value="">
                <input type="submit" value="Login">
            </form>
            <a href="/page1">Link 1</a>
            <a href="/page2">Link 2</a>
        </body>
    </html>
    """


@pytest.fixture
def sample_config():
    """Sample configuration for testing."""
    return {
        "authorization": {
            "allowed_targets": ["localhost", "127.0.0.1"],
            "allow_private_ips": True,
        },
        "crawler": {
            "max_depth": 2,
            "max_urls": 50,
            "timeout": 5,
        },
        "concurrency": {
            "max_concurrent_requests": 3,
            "request_delay": 0.1,
            "rate_limit_per_minute": 60,
        },
    }
