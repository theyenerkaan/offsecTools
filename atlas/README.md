# ATLAS - Attack Surface Mapper & Security Findings Framework

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Status](https://img.shields.io/badge/status-beta-yellow.svg)

**ATLAS** is a portfolio-grade offensive security tool for **authorized** attack surface enumeration and evidence-based security findings. It performs non-exploitative testing with strict scope enforcement.

## ⚠️ Legal Disclaimer

**AUTHORIZATION REQUIRED**: Only use ATLAS on systems you own or have explicit written permission to test. Unauthorized security testing may be illegal in your jurisdiction. You are solely responsible for ensuring you have proper authorization.

## ✨ Features

### 🔍 Attack Surface Discovery
- **Web Crawler**: Depth-limited crawling with URL normalization and deduplication
- **Form Extraction**: Automatic detection of HTML forms and input fields
- **JavaScript Analysis**: Safe heuristic-based endpoint extraction from JS files
- **OpenAPI Import**: Import endpoints from Swagger/OpenAPI specifications

### 🧪 Evidence-Based Testing
- **Marker-Based Reflection**: Benign token injection for reflection detection (NO exploit payloads)
- **Context Classification**: Identifies reflection contexts (HTML, attribute, script, JSON)
- **Security Headers**: Analyzes missing or misconfigured security headers
- **CORS Misconfiguration**: Detects permissive CORS policies
- **Information Exposure**: Identifies leaked stack traces, debug info, and sensitive data

### 🛡️ Security Features
- **Mandatory Scope Enforcement**: Refuses to run without explicit target authorization
- **Rate Limiting**: Configurable request rate and concurrency limits
- **Timeout Protection**: Prevents hung requests
- **Redaction**: Automatically redacts potential secrets in evidence

### 📊 Reporting
- **JSON**: Machine-readable structured output
- **Markdown**: Human-readable reports with severity categorization
- **SARIF**: IDE integration (GitHub, VS Code, etc.)

### 🔌 Plugin System
- Extensible architecture for custom analyzers
- Built-in technology fingerprinting plugin
- Hooks for discovery, analysis, and reporting phases

## 📦 Installation

### Requirements
- Python 3.11 or higher
- pip

### Install from source

```bash
git clone https://github.com/your-org/atlas.git
cd atlas
pip install -e .
```

### Development installation

```bash
pip install -e ".[dev]"
```

## 🚀 Quick Start

### 1. Create Configuration

```bash
atlas config-init --output atlas-config.yml
```

Edit `atlas-config.yml` and add your target to `allowed_hosts`:

```yaml
scope:
  allowed_hosts:
    - "localhost"
    - "127.0.0.1"
    - "your-authorized-target.com"
  allowed_networks:
    - "127.0.0.0/8"
    - "10.0.0.0/8"
    - "172.16.0.0/12"
    - "192.168.0.0/16"
```

### 2. Run a Scan

```bash
atlas scan http://localhost:3000 --config atlas-config.yml
```

### 3. View Report

Reports are generated in `./reports/` by default:

```bash
# View Markdown report
cat reports/atlas-report-*.md

# Or open JSON in your editor
code reports/atlas-report-*.json
```

## 📖 Usage Examples

### Crawl Only

Discover endpoints without security analysis:

```bash
atlas crawl http://localhost:3000 --config atlas-config.yml --depth 3 --max-pages 100
```

### Full Security Scan

```bash
atlas scan http://localhost:3000 \
  --config atlas-config.yml \
  --output-dir ./my-reports \
  --formats json markdown sarif
```

### Generate Report from Results

```bash
atlas report results.json --format markdown --output report.md
```

## 🧪 Testing Against OWASP Juice Shop

ATLAS works great with intentionally vulnerable applications for learning. Here's how to test against OWASP Juice Shop:

### 1. Start Juice Shop

```bash
docker run -d -p 3000:3000 bkimminich/juice-shop
```

### 2. Configure ATLAS

```yaml
# atlas-config.yml
scope:
  allowed_hosts:
    - "localhost"
  allowed_networks:
    - "127.0.0.0/8"

rate_limit:
  requests_per_second: 5.0
  max_concurrent: 5

crawler:
  max_depth: 3
  max_pages: 200
```

### 3. Run Scan

```bash
atlas scan http://localhost:3000 --config atlas-config.yml
```

ATLAS will discover:
- Multiple XSS reflection points (evidence-based, no exploitation)
- Missing security headers
- Information exposure issues
- Technology stack details

## ⚙️ Configuration

### Complete Configuration Example

```yaml
scope:
  allowed_hosts:
    - "target.local"
  allowed_networks:
    - "127.0.0.0/8"
  block_private: false

rate_limit:
  requests_per_second: 10.0
  max_concurrent: 10
  timeout_seconds: 30.0
  max_retries: 3

crawler:
  max_depth: 3
  max_pages: 500
  follow_redirects: true
  respect_robots_txt: true
  user_agent: "ATLAS/0.1.0 (Security Research Tool)"

mutation:
  marker_prefix: "ATLASMARKER"
  max_mutations_per_param: 5
  test_methods:
    - "GET"
    - "POST"

analysis:
  check_reflection: true
  check_headers: true
  check_cors: true
  check_exposure: true
  check_cookies: true

reporting:
  output_dir: "./reports"
  formats:
    - "json"
    - "markdown"
    - "sarif"
  redact_secrets: true
  max_evidence_length: 200
```

## 🧩 Plugin Development

Create custom analyzers by extending `BasePlugin`:

```python
from atlas.plugins.base import BasePlugin
from atlas.core.models import Finding, Endpoint

class MyCustomPlugin(BasePlugin):
    @property
    def name(self) -> str:
        return "my_custom_plugin"
    
    @property
    def description(self) -> str:
        return "My custom security analyzer"
    
    def analyze_custom(self, endpoint: Endpoint, http_client) -> list[Finding]:
        # Your custom analysis logic
        findings = []
        # ... analyze endpoint ...
        return findings
```

Register in your scan script:

```python
from atlas.plugins.registry import get_registry

registry = get_registry()
registry.register(MyCustomPlugin())
```

## 🛠️ Development

### Run Tests

```bash
pytest tests/ -v
```

### Linting and Type Checking

```bash
# Lint
ruff check atlas tests

# Type check
mypy atlas
```

### Code Coverage

```bash
pytest tests/ --cov=atlas --cov-report=html
open htmlcov/index.html
```

## 📊 Architecture

```
atlas/
├── core/              # Core components (config, scope, HTTP client)
├── discovery/         # Attack surface enumeration
├── mutation/          # Marker generation and test case creation
├── analysis/          # Security analysis modules
├── reporting/         # Report generators
├── plugins/           # Plugin system
└── cli/              # Command-line interface
```

## 🤝 Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass and code is linted
5. Submit a pull request

## 📄 License

MIT License - see [LICENSE](LICENSE) file for details.

## 🔒 Security Philosophy

ATLAS follows these principles:

1. **Evidence over Exploitation**: Detects issues without exploiting them
2. **Marker-Based Testing**: Uses benign unique tokens instead of attack payloads
3. **Scope Enforcement**: Mandatory authorization configuration
4. **Transparency**: Clear consent banners and usage disclaimers
5. **Responsible Disclosure**: Findings should be verified and responsibly disclosed

## 🙏 Acknowledgments

- OWASP for security testing methodologies
- The security research community
- Open source contributors

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/your-org/atlas/issues)
- **Discussions**: [GitHub Discussions](https://github.com/your-org/atlas/discussions)

---

**Remember**: With great power comes great responsibility. Always obtain proper authorization before testing.
