"""ewaX - Responsible XSS Discovery Framework."""

__version__ = "1.0.0"
__author__ = "ewaX Contributors"
__license__ = "MIT"

from ewax.core.models import Finding, ScanResult, Target

__all__ = ["Finding", "ScanResult", "Target", "__version__"]
