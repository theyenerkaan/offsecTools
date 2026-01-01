"""DOM verification using Playwright - NO JAVASCRIPT EXECUTION.

This module uses a headless browser to verify marker presence in the DOM
WITHOUT executing any custom JavaScript payloads.
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)

# Playwright is optional
try:
    from playwright.async_api import async_playwright, Browser, Page, TimeoutError
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    logger.warning("Playwright not installed. DOM verification will be disabled.")


class DOMVerifier:
    """
    Verify marker presence in DOM using headless browser.

    CRITICAL: This ONLY reads the DOM. No custom JavaScript is executed.
    """

    def __init__(self, timeout: int = 10):
        """
        Initialize DOM verifier.

        Args:
            timeout: Page load timeout in seconds
        """
        if not PLAYWRIGHT_AVAILABLE:
            raise ImportError(
                "Playwright is required for DOM verification. "
                "Install with: pip install playwright && playwright install chromium"
            )

        self.timeout = timeout * 1000  # Convert to milliseconds
        self.browser: Browser | None = None
        self.playwright: Any = None

    async def __aenter__(self) -> "DOMVerifier":
        """Start browser."""
        await self.start()
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Stop browser."""
        await self.stop()

    async def start(self) -> None:
        """Start the headless browser."""
        if not PLAYWRIGHT_AVAILABLE:
            return

        self.playwright = await async_playwright().start()
        self.browser = await self.playwright.chromium.launch(
            headless=True,
            args=[
                "--disable-javascript",  # CRITICAL: Disable JS execution
                "--disable-plugins",
                "--disable-images",  # Faster loading
            ],
        )
        logger.info("Started headless browser (JavaScript DISABLED)")

    async def stop(self) -> None:
        """Stop the headless browser."""
        if self.browser:
            await self.browser.close()
        if self.playwright:
            await self.playwright.stop()
        logger.info("Stopped headless browser")

    async def verify_in_dom(
        self, url: str, marker: str, method: str = "GET", data: dict[str, str] | None = None
    ) -> dict[str, Any]:
        """
        Verify if marker appears in DOM.

        Args:
            url: Target URL
            marker: Marker to search for
            method: HTTP method
            data: POST data if applicable

        Returns:
            Dictionary with verification results
        """
        if not PLAYWRIGHT_AVAILABLE or not self.browser:
            return {
                "verified": False,
                "error": "Playwright not available",
            }

        page = await self.browser.new_page()

        try:
            # Navigate to page
            if method == "GET":
                response = await page.goto(url, timeout=self.timeout, wait_until="domcontentloaded")
            else:
                # For POST, we'd need to use page.evaluate with fetch
                # But we're avoiding JavaScript execution
                logger.warning(f"DOM verification for {method} not fully supported")
                return {
                    "verified": False,
                    "error": f"{method} verification not supported",
                }

            if not response or not response.ok:
                return {
                    "verified": False,
                    "error": f"HTTP {response.status if response else 'error'}",
                }

            # Get page content (rendered HTML)
            content = await page.content()

            # Search for marker in content
            found_in_html = marker in content

            # Also check in page text
            page_text = await page.text_content("body")
            found_in_text = marker in (page_text or "")

            # Try to find elements containing marker (without executing JS)
            elements = await page.query_selector_all(f"text={marker}")
            found_elements = len(elements)

            result = {
                "verified": found_in_html or found_in_text or found_elements > 0,
                "found_in_html": found_in_html,
                "found_in_text": found_in_text,
                "found_elements": found_elements,
                "page_title": await page.title(),
                "final_url": page.url,  # May differ if redirected
            }

            logger.debug(f"DOM verification for {url}: {result['verified']}")
            return result

        except TimeoutError:
            logger.warning(f"DOM verification timeout for {url}")
            return {
                "verified": False,
                "error": "Page load timeout",
            }

        except Exception as e:
            logger.error(f"DOM verification error for {url}: {e}")
            return {
                "verified": False,
                "error": str(e),
            }

        finally:
            await page.close()

    async def get_page_screenshot(self, url: str, output_path: str) -> bool:
        """
        Take a screenshot of the page (for manual analysis).

        Args:
            url: Target URL
            output_path: Path to save screenshot

        Returns:
            True if successful
        """
        if not PLAYWRIGHT_AVAILABLE or not self.browser:
            return False

        page = await self.browser.new_page()

        try:
            await page.goto(url, timeout=self.timeout, wait_until="domcontentloaded")
            await page.screenshot(path=output_path, full_page=True)
            logger.info(f"Screenshot saved to {output_path}")
            return True

        except Exception as e:
            logger.error(f"Screenshot error: {e}")
            return False

        finally:
            await page.close()


async def verify_finding_in_dom(
    url: str, marker: str, timeout: int = 10
) -> dict[str, Any]:
    """
    Convenience function to verify a single finding.

    Args:
        url: Target URL
        marker: Marker to verify
        timeout: Timeout in seconds

    Returns:
        Verification results
    """
    if not PLAYWRIGHT_AVAILABLE:
        return {
            "verified": False,
            "error": "Playwright not available",
        }

    async with DOMVerifier(timeout=timeout) as verifier:
        return await verifier.verify_in_dom(url, marker)
