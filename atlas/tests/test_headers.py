"""Tests for security header analysis."""

import pytest
from atlas.analysis.headers import SecurityHeadersAnalyzer
from atlas.core.models import SeverityLevel


def test_missing_csp_detected():
    """Test detection of missing Content-Security-Policy."""
    headers = {
        "Content-Type": "text/html",
    }
    
    findings = SecurityHeadersAnalyzer.analyze("http://test.local", headers)
    
    csp_findings = [f for f in findings if "Content-Security-Policy" in f.title]
    assert len(csp_findings) > 0
    assert csp_findings[0].severity == SeverityLevel.HIGH


def test_missing_xframe_detected():
    """Test detection of missing X-Frame-Options."""
    headers = {}
    
    findings = SecurityHeadersAnalyzer.analyze("http://test.local", headers)
    
    xframe_findings = [f for f in findings if "X-Frame-Options" in f.title]
    assert len(xframe_findings) > 0


def test_weak_csp_detected():
    """Test detection of weak CSP with unsafe-inline."""
    headers = {
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline'"
    }
    
    findings = SecurityHeadersAnalyzer.analyze("http://test.local", headers)
    
    weak_csp = [f for f in findings if "Weak" in f.title and "CSP" in f.title]
    assert len(weak_csp) > 0


def test_all_headers_present():
    """Test when all security headers are properly configured."""
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }
    
    findings = SecurityHeadersAnalyzer.analyze("http://test.local", headers)
    
    # Should not report missing headers
    missing_findings = [f for f in findings if "Missing" in f.title]
    assert len(missing_findings) == 0
