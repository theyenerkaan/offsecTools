"""
waX - Web Application XSS Scanner
A modular framework for ethical XSS detection in authorized lab environments.
"""

__version__ = "0.1.0"
__author__ = "waX Contributors"

from wax.core.config import Config
from wax.core.authorization import AuthorizationGate

__all__ = ["Config", "AuthorizationGate", "__version__"]
