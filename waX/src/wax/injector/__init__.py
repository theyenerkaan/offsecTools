"""Injector module for waX scanner."""

from wax.injector.generator import TestCaseGenerator, TestCase
from wax.injector.executor import TestExecutor, TestResult

__all__ = ["TestCaseGenerator", "TestCase", "TestExecutor", "TestResult"]
