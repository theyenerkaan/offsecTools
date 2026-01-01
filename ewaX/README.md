# ewaX - Responsible XSS Discovery Framework

[![CI](https://github.com/yourusername/ewax/actions/workflows/ci.yml/badge.svg)](https://github.com/yourusername/ewax/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**ewaX** (Ethical Web Application XSS) is a production-quality, safety-first framework for discovering potential XSS vulnerabilities in web applications **with explicit authorization only**.

## ⚠️ Authorized Use Only

This tool is designed for:
- Security professionals conducting authorized penetration tests
- Bug bounty hunters working within program scope
- Development teams testing their own applications
- Security researchers with explicit written permission

**Unauthorized testing is illegal and unethical. Always obtain written authorization before scanning any target.**

## 🛡️ Safety Design Principles

ewaX is built with responsibility as the core principle:

1. **No Exploitation**: Uses benign marker tokens only, never executes JavaScript
2. **No WAF Bypass**: No evasion, obfuscation, or filter circumvention techniques
3. **Strict Scope Enforcement**: Allowlist-based with automatic RFC1918/localhost blocking
4. **Conservative Scanning**: Rate limiting, concurrency limits, timeouts
5. **Transparent Reporting**: Evidence-based findings with remediation guidance
6. **Consent Banner**: Explicit confirmation required before scanning

## 🎯 Features

- **Intelligent Discovery**: Crawls sites, extracts forms, discovers parameters
- **Context-Aware Analysis**: Classifies reflection contexts (HTML, attribute, script, JSON, URL)
- **DOM Verification**: Optional headless browser check (without JS execution)
- **Multiple Input Types**: GET/POST parameters, JSON bodies, headers
- **Rich Reporting**: JSON, Markdown, and SARIF output formats
- **Modular Architecture**: Plugin-based design for extensibility
- **Comprehensive Testing**: Full test suite with CI/CD integration

## 📦 Installation

### Prerequisites
- Python 3.12+
- Optional: Docker for test targets

### Install from source

```bash
git clone https://github.com/yourusername/ewax.git
cd ewax
pip install -e .
```

### Install with Playwright (for DOM verification)

```bash
pip install -e ".[playwright]"
playwright install chromium
```

## 🚀 Quick Start

### 1. Generate Configuration Template

```bash
ewax init-config --output config.yml
```

### 2. Edit Configuration

Edit `config.yml` to set your authorized target scope:

```yaml
scope:
  allowlist:
    - "http://localhost:3000"
    - "https://testapp.example.com"
  
consent:
  required: true
  message: "You are about to scan {target}. Ensure you have written authorization."
```

### 3. Run a Scan

```bash
ewax scan --config config.yml --url http://localhost:3000
```

### 4. Generate Report

```bash
ewax report --input results.json --format markdown --output report.md
```

## 🧪 Testing with OWASP Juice Shop

We provide a docker-compose configuration for local testing:

```bash
docker-compose up -d
ewax scan --config examples/juice-shop-config.yml --url http://localhost:3000
```

## 📖 Usage Examples

### Basic Crawl and Scan

```bash
# Crawl only (discovery phase)
ewax crawl --url http://localhost:3000 --depth 2 --output discovered.json

# Scan specific URL with form discovery
ewax scan --config config.yml --url http://localhost:3000/login --forms-only
```

### Advanced Scanning

```bash
# Scan with DOM verification
ewax scan --config config.yml --url http://localhost:3000 --verify-dom

# Scan with custom headers
ewax scan --config config.yml --url http://localhost:3000 --header "Authorization: Bearer token"

# Scan with rate limiting
ewax scan --config config.yml --url http://localhost:3000 --rate-limit 10
```

### Report Generation

```bash
# JSON report (default)
ewax report --input results.json --format json --output report.json

# Markdown report
ewax report --input results.json --format markdown --output report.md

# SARIF for GitHub Code Scanning
ewax report --input results.json --format sarif --output report.sarif
```

## 🏗️ Architecture

```
┌─────────────────┐
│   CLI Interface │
└────────┬────────┘
         │
    ┌────▼─────────────────────────────┐
    │  Core (Config, Scope, HTTP)      │
    └────┬─────────────────────────────┘
         │
    ┌────▼────────┐  ┌─────────────┐  ┌──────────────┐
    │  Discovery  │  │  Injection  │  │   Analysis   │
    │  (Crawl,    │─▶│  (Markers,  │─▶│  (Context,   │
    │   Forms)    │  │   Mutators) │  │   Scoring)   │
    └─────────────┘  └─────────────┘  └──────┬───────┘
                                              │
                     ┌────────────────────────┼─────────┐
                     │                        │         │
                ┌────▼─────────┐    ┌────────▼──────┐  │
                │ Verification │    │   Reporting   │◀─┘
                │    (DOM)     │    │ (JSON/MD/SARIF│
                └──────────────┘    └───────────────┘
```

## 🔧 Configuration

Key configuration sections:

- **scope**: Allowlist domains, IP ranges, path restrictions
- **auth**: Authentication credentials (Basic, Bearer, cookies)
- **rate**: Requests per second, concurrent workers
- **discovery**: Crawl depth, form extraction options
- **injection**: Test parameters, header injection settings
- **verification**: DOM check options
- **reporting**: Output formats and paths

See `config.example.yml` for full documentation.

## 🧪 Development

### Run tests

```bash
pytest tests/ -v --cov=ewax
```

### Linting and type checking

```bash
ruff check src/
mypy src/
```

### Format code

```bash
ruff format src/
```

## 🔒 Security & Limitations

### What This Tool Does NOT Do

- ❌ Bypass WAFs or security filters
- ❌ Execute malicious JavaScript
- ❌ Provide exploit payloads
- ❌ Test without explicit scope configuration
- ❌ Guarantee absence of false positives/negatives

### What This Tool DOES

- ✅ Discover potential reflection points
- ✅ Classify contexts where input appears
- ✅ Assess sanitization effectiveness
- ✅ Provide evidence for manual verification
- ✅ Generate responsible disclosure reports

### False Positives/Negatives

- **False Positives**: Reflection alone doesn't confirm exploitability
- **False Negatives**: Complex client-side sinks may be missed
- **Manual Verification**: Always required for confirmation

## 📄 Output Formats

### JSON
Structured data for automation and further processing.

### Markdown
Human-readable report with reproduction steps.

### SARIF
Static Analysis Results Interchange Format for CI/CD integration.

## 🤝 Contributing

Contributions welcome! Please:
1. Follow the safety-first design principles
2. Include tests for new features
3. Update documentation
4. Ensure CI passes

## 📜 License

MIT License - see LICENSE file for details.

## ⚖️ Legal Disclaimer

This tool is provided for lawful security testing only. Users are solely responsible for obtaining proper authorization and complying with all applicable laws. The authors assume no liability for misuse.

## 📧 Contact

For responsible disclosure of issues with this tool: security@example.com

---

**Remember: With great power comes great responsibility. Always get authorization before scanning.**
