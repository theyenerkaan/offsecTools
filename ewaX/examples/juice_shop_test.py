"""Example script for testing against OWASP Juice Shop."""

import asyncio
import sys
from pathlib import Path

from ewax.core.config import Config, ScopeConfig
from ewax.core.http_client import HTTPClient
from ewax.discovery.forms import FormExtractor
from ewax.injection.mutators import TestCaseGenerator


async def test_juice_shop() -> None:
    """
    Example of testing OWASP Juice Shop locally.

    Prerequisites:
    1. Start Juice Shop: docker-compose up -d juice-shop
    2. Wait for it to be ready on http://localhost:3000
    """
    # Create configuration
    config = Config(
        scope=ScopeConfig(
            allowlist=["http://localhost:3000"],
            block_private=False,  # Allow localhost
        )
    )

    print("🧪 Testing ewaX against OWASP Juice Shop")
    print("=" * 50)
    print()

    target_url = "http://localhost:3000"

    async with HTTPClient(config) as client:
        # Test connectivity
        print(f"📡 Checking connectivity to {target_url}...")
        try:
            response = await client.get(target_url)
            print(f"✅ Connected! Status: {response.status_code}")
        except Exception as e:
            print(f"❌ Connection failed: {e}")
            print("\nMake sure Juice Shop is running:")
            print("  docker-compose up -d juice-shop")
            sys.exit(1)

        print()

        # Discover forms on homepage
        print("🔍 Discovering forms...")
        forms = FormExtractor.extract_forms(response.text, target_url)
        print(f"Found {len(forms)} forms")

        for i, form in enumerate(forms, 1):
            print(f"  {i}. {form.method.value} {form.action}")
            print(f"     Inputs: {', '.join(inp.name for inp in form.inputs)}")

        print()

        # Test search functionality
        search_url = "http://localhost:3000/#/search"
        print(f"🎯 Testing search endpoint...")

        # Generate test cases
        test_gen = TestCaseGenerator(marker_prefix="ewax_test")

        # Simulate discovered search parameter
        from ewax.core.models import DiscoveredInput, HTTPMethod

        search_input = DiscoveredInput(
            name="q",
            input_type="query",
            url="http://localhost:3000/rest/products/search",
            method=HTTPMethod.GET,
        )

        test_cases = test_gen.mutator.generate_test_cases(search_input)

        print(f"Generated {len(test_cases)} test cases")

        # Execute one test case
        if test_cases:
            test_case = test_cases[0]
            marker = list(test_case.params.values())[0] if test_case.params else "ewax_test"

            print(f"\n🧪 Executing test with marker: {marker}")

            try:
                response = await client.execute_request_spec(test_case)
                print(f"Response status: {response.status_code}")

                # Check for reflection
                if marker in response.text:
                    print(f"✅ MARKER REFLECTED in response!")
                    print(f"   (This would be analyzed further in a real scan)")
                else:
                    print(f"ℹ️  Marker not reflected (may be filtered/encoded)")

            except Exception as e:
                print(f"❌ Test failed: {e}")

    print()
    print("=" * 50)
    print("✅ Example test complete!")
    print()
    print("To run a full scan:")
    print(f"  ewax scan --config examples/juice-shop-config.yml --url {target_url}")


if __name__ == "__main__":
    asyncio.run(test_juice_shop())
