"""Test case executor for waX scanner."""

import logging
import requests
from typing import Optional, Dict
from dataclasses import dataclass

from wax.injector.generator import TestCase
from wax.core.rate_limiter import RateLimiter
from wax.core.authorization import AuthorizationGate

logger = logging.getLogger(__name__)


@dataclass
class TestResult:
    """Result of executing a test case."""

    test_case: TestCase
    response_code: int
    response_body: str
    response_headers: Dict[str, str]
    success: bool
    error: Optional[str] = None
    execution_time: float = 0.0

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "test_case": self.test_case.to_dict(),
            "response_code": self.response_code,
            "response_body_length": len(self.response_body),
            "success": self.success,
            "error": self.error,
            "execution_time": self.execution_time,
        }


class TestExecutor:
    """
    Executes test cases by sending HTTP requests.
    """

    def __init__(
        self,
        auth_gate: AuthorizationGate,
        rate_limiter: RateLimiter,
        timeout: int = 10,
        user_agent: Optional[str] = None,
        session_headers: Optional[Dict[str, str]] = None,
        verify_ssl: bool = True,
    ) -> None:
        """Initialize test executor.

        Args:
            auth_gate: Authorization gate for checking permissions.
            rate_limiter: Rate limiter instance.
            timeout: Request timeout in seconds.
            user_agent: User agent string.
            session_headers: Additional headers for all requests.
            verify_ssl: Whether to verify SSL certificates.
        """
        self.auth_gate = auth_gate
        self.rate_limiter = rate_limiter
        self.timeout = timeout
        self.verify_ssl = verify_ssl

        # Setup session
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent or "waX-Scanner/0.1.0 (Authorized Security Testing)",
        })

        if session_headers:
            self.session.headers.update(session_headers)

        # Statistics
        self.stats = {
            "total_tests": 0,
            "successful": 0,
            "failed": 0,
            "unauthorized": 0,
        }

        logger.info("Test executor initialized")

    def execute(self, test_case: TestCase) -> Optional[TestResult]:
        """Execute a single test case.

        Args:
            test_case: Test case to execute.

        Returns:
            TestResult or None if unauthorized.
        """
        self.stats["total_tests"] += 1

        # Authorization check
        if not self.auth_gate.is_authorized(test_case.url):
            logger.warning(f"UNAUTHORIZED test case: {test_case.url}")
            self.stats["unauthorized"] += 1
            return None

        # Rate limiting
        self.rate_limiter.wait_if_needed()

        logger.debug(
            f"Executing test: {test_case.method} {test_case.url} "
            f"(param={test_case.parameter}, context={test_case.context})"
        )

        try:
            import time
            start_time = time.time()

            # Prepare request
            request_kwargs = {
                "timeout": self.timeout,
                "allow_redirects": True,
                "verify": self.verify_ssl,
            }

            # Add test-specific headers if any
            if test_case.headers:
                request_kwargs["headers"] = test_case.headers

            # Execute based on method
            if test_case.method.upper() == "POST":
                response = self.session.post(
                    test_case.url,
                    data=test_case.data,
                    **request_kwargs
                )
            else:
                response = self.session.get(
                    test_case.url,
                    **request_kwargs
                )

            execution_time = time.time() - start_time

            # Create result
            result = TestResult(
                test_case=test_case,
                response_code=response.status_code,
                response_body=response.text,
                response_headers=dict(response.headers),
                success=True,
                execution_time=execution_time,
            )

            self.stats["successful"] += 1
            logger.debug(
                f"Test completed: {response.status_code} "
                f"({len(response.text)} bytes, {execution_time:.2f}s)"
            )

            return result

        except requests.RequestException as e:
            logger.error(f"Request failed for {test_case.url}: {e}")
            self.stats["failed"] += 1

            return TestResult(
                test_case=test_case,
                response_code=0,
                response_body="",
                response_headers={},
                success=False,
                error=str(e),
            )

        except Exception as e:
            logger.error(f"Unexpected error executing test case: {e}")
            self.stats["failed"] += 1

            return TestResult(
                test_case=test_case,
                response_code=0,
                response_body="",
                response_headers={},
                success=False,
                error=str(e),
            )

    def execute_batch(self, test_cases: list[TestCase]) -> list[TestResult]:
        """Execute multiple test cases.

        Args:
            test_cases: List of test cases.

        Returns:
            List of test results.
        """
        results = []

        for test_case in test_cases:
            result = self.execute(test_case)
            if result:
                results.append(result)

        logger.info(f"Executed {len(results)} test cases")
        return results

    def get_statistics(self) -> dict:
        """Get execution statistics.

        Returns:
            Statistics dictionary.
        """
        return self.stats.copy()

    def reset_statistics(self) -> None:
        """Reset statistics counters."""
        self.stats = {
            "total_tests": 0,
            "successful": 0,
            "failed": 0,
            "unauthorized": 0,
        }

    def __repr__(self) -> str:
        """String representation."""
        return f"TestExecutor(timeout={self.timeout}s, stats={self.stats})"
