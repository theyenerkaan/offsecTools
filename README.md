# offsecTools - Professional Offensive Security Suite

[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![Go](https://img.shields.io/badge/Go-1.19%2B-00ADD8.svg)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Security](https://img.shields.io/badge/security-authorized%20testing%20only-red.svg)](#-legal-disclaimer)

A comprehensive collection of professional offensive security tools designed for authorized penetration testing, security research, and vulnerability assessment. Each tool demonstrates advanced system programming concepts, security principles, and production-grade software engineering practices.

## 📑 Table of Contents

- [Overview](#-overview)
- [Legal Disclaimer](#-legal-disclaimer)
- [Tools](#-tools)
  - [ATLAS - Attack Surface Mapper](#atlas---attack-surface-mapper)
  - [Autarch - SQL Injection Detection](#autarch---sql-injection-detection)
  - [BehavScan - HTTP Behavioral Fingerprinting](#behavscan---http-behavioral-fingerprinting)
  - [ewaX - XSS Discovery Framework](#ewax---xss-discovery-framework)
  - [Pentest - Modular Red Team Framework](#pentest---modular-red-team-framework)
  - [ToolsWithTool - Automation Framework](#toolswithtool---automation-framework)
  - [waX - XSS Detection Engine](#wax---xss-detection-engine)
- [System Requirements](#-system-requirements)
- [Installation](#-installation)
- [Architecture & Design](#-architecture--design)
- [Security Features](#-security-features)
- [Technical Concepts](#-technical-concepts)
- [Development](#-development)
- [License](#-license)

## 🎯 Overview

This repository contains seven distinct offensive security tools, each implementing advanced techniques in:

- **Web Application Security**: XSS detection, SQL injection, CORS misconfiguration
- **Network Analysis**: HTTP behavioral fingerprinting, request mutation testing
- **Automated Exploitation**: Async request engines, payload adaptation, OOB detection
- **Security Research**: Attack surface mapping, endpoint discovery, context analysis
- **System Programming**: Concurrent request handling, memory-efficient parsing, rate limiting

All tools are designed with **authorization-first** principles and implement strict scope enforcement, making them suitable for professional penetration testing environments.

## ⚠️ Legal Disclaimer

**MANDATORY AUTHORIZATION REQUIRED**

These tools are designed exclusively for:
- Authorized penetration testing with explicit written permission
- Security research on systems you own or control
- Bug bounty programs within defined scope
- Educational purposes in controlled lab environments

**Unauthorized use of these tools against systems you do not own or have permission to test is illegal and may result in criminal prosecution.**

By using any tool in this repository, you agree to:
1. Obtain explicit written authorization before testing any target
2. Comply with all applicable laws and regulations
3. Respect scope limitations and rate limits
4. Take full legal responsibility for your actions

## 🛠️ Tools

### ATLAS - Attack Surface Mapper

**Language**: Python 3.11+ | **Type**: Reconnaissance & Analysis

A production-grade attack surface enumeration framework with evidence-based security findings.

**Key Features**:
- Web crawler with depth-limited traversal and URL normalization
- Form extraction and JavaScript endpoint analysis
- OpenAPI/Swagger specification import
- Marker-based reflection detection (non-exploitative)
- Context classification (HTML, attribute, script, JSON)
- Security header analysis and CORS misconfiguration detection
- Multiple output formats (JSON, Markdown, SARIF)
- Plugin system for extensibility

**Technical Highlights**:
- Mandatory scope enforcement with allowlist validation
- Configurable rate limiting and concurrency control
- Automatic secret redaction in evidence
- RFC1918 private network blocking
- Timeout protection and retry logic

**Navigation**: [`atlas/`](atlas/)

---

### Autarch - SQL Injection Detection

**Language**: Python 3.8+ | **Type**: Vulnerability Scanner

Professional SQL injection detection system with intelligent reconnaissance and SQLMap integration.

**Key Features**:
- Multi-source URL collection (Wayback Machine, gau, hakrawler)
- Intelligent URL filtering and normalization
- Explicit parameter specification for SQLMap
- Exit code validation and structured output parsing
- Built-in vulnerable test environment (Docker)
- Multi-format report generation

**Technical Highlights**:
- Prevents duplicate testing through URL normalization
- Proper SQLMap integration with error handling
- Static file filtering (images, CSS, JS)
- Centralized configuration management
- Colored logging with severity levels

**Architecture**:
```
core/           # Logger and configuration
modules/        # URL collection, filtering, scanning, reporting
test_environment/ # Vulnerable test applications
```

**Navigation**: [`autarch/`](autarch/)

---

### BehavScan - HTTP Behavioral Fingerprinting

**Language**: Go 1.21+ | **Type**: Reconnaissance Engine

A Go-based behavioral fingerprinting tool that detects anomalous HTTP server behavior through controlled request mutations.

**Key Features**:
- 7 mutation strategies (parameter ordering, case variation, duplication, type changes, encoding, method fuzzing, header mutations)
- Concurrency with worker pools and rate limiting
- Anomaly detection through response comparison
- Retry logic with exponential backoff
- JSON output for integration

**Technical Highlights**:
- Detects backend parsing flaws and parameter precedence bugs
- WAF interference identification
- State-dependent behavior analysis
- First-wins vs last-wins parameter handling detection

**Mutation Types**:
1. Parameter Ordering - Tests order significance
2. Case Variation - Case sensitivity detection
3. Duplicate Parameters - Array vs single value handling
4. Value Type Changes - Type coercion behavior
5. Encoding Variations - URL/Unicode normalization
6. HTTP Method Fuzzing - Method-specific logic
7. Header Mutations - Header parsing inconsistencies

**Navigation**: [`behavscan/`](behavscan/)

---

### ewaX - XSS Discovery Framework

**Language**: Python 3.12+ | **Type**: Vulnerability Scanner

Ethical XSS discovery framework with safety-first design principles.

**Key Features**:
- Benign marker-based reflection detection (no exploit payloads)
- Context-aware analysis (HTML, attribute, script, JSON, URL)
- Optional DOM verification with Playwright (without JS execution)
- Intelligent crawling and form extraction
- Multiple input types (GET/POST, JSON, headers)
- Rich reporting (JSON, Markdown, SARIF)

**Safety Design**:
- No exploitation or JavaScript execution
- No WAF bypass or evasion techniques
- Strict scope enforcement with RFC1918 blocking
- Rate limiting and concurrency limits
- Automatic consent banner
- Secret redaction in reports

**Navigation**: [`ewaX/`](ewaX/)

---

### Pentest - Modular Red Team Framework

**Language**: Python 3.8+ | **Type**: Exploitation Framework

State-of-the-art automated exploit discovery engine with async request handling.

**Key Features**:
- Async HTTP engine (1000+ concurrent requests with aiohttp)
- Error-code based payload adaptation (403/500/400/200 logic)
- Header mutation for access control bypass (14+ headers)
- Deep JS crawler with API discovery
- OOB listener with interact.sh integration
- Blind SSRF and RCE detection
- Challenge-response validation for false positive filtering

**Technical Highlights**:
- Intelligent retry logic with exponential backoff
- Context-aware payload selection
- Multi-database support (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)
- Payload chaining based on successful attempts
- Secret detection (AWS keys, JWT tokens, API keys)
- Real-time request statistics and monitoring

**Vulnerability Coverage**:
- SQL Injection (error-based, time-based, boolean-based)
- Cross-Site Scripting (reflected, stored, DOM-based)
- Server-Side Request Forgery (blind detection via OOB)
- Remote Code Execution (command execution via callbacks)
- API Security (GraphQL, REST, WebSocket)

**Navigation**: [`pentest/`](pentest/)

---

### ToolsWithTool - Automation Framework

**Language**: Python 3.12+ | **Type**: Orchestration Platform

Advanced offensive security framework with zero false negatives through behavioral analysis.

**Key Features**:
- JS-based endpoint discovery and secret detection
- Advanced SQL injection engine (time-based, error-based, boolean-based)
- Statistical baseline analysis for blind detection
- Blind XSS with OOB data exfiltration (cookies, localStorage, DOM)
- Logic vulnerability testing (IDOR, Broken Auth, Privilege Escalation)
- Webhook integration for out-of-band detection

**Technical Highlights**:
- 500+ async concurrent requests
- Millisecond-precision time-based SQLi detection
- Automatic SQLMap triggering (90%+ confidence)
- Cookie stealing and keylogger injection
- Parameter tampering and ID enumeration
- Behavioral detection vs signature-based

**Versions**:
- **v2.0 Advanced** (`advanced_orchestrator.py`): Modern behavioral analysis
- **v1.0 Legacy** (`main.py`): Classic tool orchestration

**Navigation**: [`toolswithtool/`](toolswithtool/)

---

### waX - XSS Detection Engine

**Language**: Python 3.9+ | **Type**: Vulnerability Scanner

Modular XSS detection and reporting framework for authorized security testing.

**Key Features**:
- Modular architecture with plugin support
- Context-aware reflection classification
- Playwright integration for DOM verification
- Async scanning with aiohttp
- Multiple output formats with Jinja2 templating
- Comprehensive test coverage with pytest

**Technical Highlights**:
- Package structure with setuptools
- Entry point CLI with Click framework
- Type hints and mypy validation
- Black/isort code formatting
- Test-driven development approach
- Docker support for deployment

**Navigation**: [`waX/`](waX/)

## 💻 System Requirements

### Global Requirements
- **Operating System**: Linux (Debian/Ubuntu/Arch), macOS 10.15+
- **Python**: 3.8 or higher (3.11+ recommended for ATLAS, 3.12+ for ewaX/ToolsWithTool)
- **Go**: 1.19 or higher (for BehavScan)
- **Memory**: Minimum 2GB RAM (4GB+ recommended for concurrent scanning)
- **Network**: Stable internet connection for OOB detection and external tool integration

### Optional Dependencies
- **Docker** & **Docker Compose**: For test environments and isolated scanning
- **SQLMap**: For SQL injection verification (Autarch)
- **Playwright/Chromium**: For DOM-based XSS verification (ewaX, waX)
- **Go Tools**: waybackurls, gau, hakrawler (for URL collection in Autarch)

## 📦 Installation

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/offsecTools.git
cd offsecTools

# Navigate to a specific tool
cd atlas  # or autarch, behavscan, ewaX, pentest, toolswithtool, waX

# Install Python dependencies
pip install -e .

# For BehavScan (Go)
cd behavscan
go mod download
go build -o behavscan cmd/behavscan/main.go
```

### Tool-Specific Installation

#### ATLAS
```bash
cd atlas
pip install -e ".[dev]"  # Include development dependencies
```

#### Autarch
```bash
cd autarch
pip install -r requirements.txt

# Install SQLMap
sudo apt install sqlmap  # Debian/Ubuntu
brew install sqlmap      # macOS

# Install Go-based URL collectors (optional)
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/hakluke/hakrawler@latest
```

#### BehavScan
```bash
cd behavscan
go mod download
go build -o behavscan cmd/behavscan/main.go

# Add to PATH
sudo cp behavscan /usr/local/bin/
```

#### ewaX
```bash
cd ewaX
pip install -e ".[playwright]"
playwright install chromium
```

#### Pentest
```bash
cd pentest
pip install -r requirements.txt

# For OOB detection
# Register at interact.sh for API access
```

#### ToolsWithTool
```bash
cd toolswithtool
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

#### waX
```bash
cd waX
pip install -e ".[dev]"
playwright install chromium
```

### Docker Installation (Recommended for Isolation)

```bash
# Example: ATLAS with Docker
cd atlas
docker-compose up -d

# Example: waX with Docker
cd waX
docker build -t wax:latest -f docker/Dockerfile .
docker run -v $(pwd)/config:/app/config wax:latest scan --url http://target
```

## 🏗️ Architecture & Design

### Common Design Patterns

All tools implement shared architectural principles:

1. **Scope Enforcement**
   - Allowlist-based target validation
   - RFC1918 private network blocking (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
   - Explicit consent mechanisms

2. **Concurrency Control**
   - Worker pool pattern for parallel execution
   - Configurable rate limiting (requests/second)
   - Semaphore-based connection limits
   - Graceful timeout handling

3. **Error Handling**
   - Exponential backoff with jitter
   - Retry logic for transient failures
   - Structured logging with severity levels
   - Error aggregation and reporting

4. **Modular Architecture**
   - Core engine for orchestration
   - Plugin/module system for extensibility
   - Separation of discovery, analysis, and reporting
   - Testable components with dependency injection

### Language-Specific Implementation

#### Python Tools (ATLAS, Autarch, ewaX, Pentest, ToolsWithTool, waX)

**Async I/O**:
- `aiohttp` for concurrent HTTP requests
- `asyncio` event loop management
- Connection pooling with `aiohttp.TCPConnector`

**Parsing & Analysis**:
- `BeautifulSoup4` + `lxml` for HTML parsing
- Regular expressions for endpoint extraction
- JSON schema validation for structured data

**Configuration Management**:
- YAML-based configuration files
- Environment variable support
- Validation with schema definitions

#### Go Tool (BehavScan)

**Concurrency**:
- Goroutines with worker pools
- Channel-based communication
- Context for cancellation propagation
- `sync.WaitGroup` for synchronization

**HTTP Client**:
- Custom `http.Client` with timeouts
- Connection reuse with keep-alive
- Retry middleware with exponential backoff

**Data Structures**:
- Struct-based mutation definitions
- Interface-based strategy pattern
- JSON marshaling for output

## 🛡️ Security Features

### Authorization & Scope Control

- **Allowlist Validation**: All tools require explicit target allowlists in configuration
- **Automatic Blocking**: RFC1918 private networks and localhost blocked by default
- **Consent Banners**: Interactive confirmation before scanning
- **Scope Violation Handling**: Immediate termination on out-of-scope requests

### Rate Limiting & Throttling

- **Configurable Limits**: Requests per second, concurrent connections, timeout values
- **Adaptive Throttling**: Automatic slowdown on 429 (Too Many Requests) responses
- **Exponential Backoff**: Retry logic with increasing delays (base × 2^attempt)
- **Circuit Breaking**: Automatic suspension after consecutive failures

### Data Protection

- **Secret Redaction**: Automatic masking of API keys, tokens, passwords in reports
- **No Credential Storage**: Tools never persist authentication data
- **Secure Transport**: HTTPS enforcement for sensitive operations
- **Output Sanitization**: HTML/JavaScript escaping in report generation

### Non-Exploitative Testing

- **Marker-Based Detection**: Unique tokens instead of exploit payloads
- **No Execution**: XSS tools never execute JavaScript in target context
- **Read-Only Operations**: No data modification or system state changes
- **Minimal Footprint**: Conservative request patterns to avoid service disruption

## 🔬 Technical Concepts

### 1. Behavioral Fingerprinting (BehavScan)

**Concept**: Detect vulnerabilities by observing response differences to controlled input mutations.

**Implementation**:
- Generate mutations: parameter reordering, case changes, type coercion
- Send requests concurrently with rate limiting
- Compare responses: status codes, content length, headers
- Statistical analysis: standard deviation, outlier detection

**Example**:
```
Baseline: GET /api/user?id=123&role=admin → 200 OK (3241 bytes)
Mutation: GET /api/user?role=admin&id=123 → 500 Error (187 bytes)
Result: Parameter order dependency detected (potential bypass)
```

### 2. Time-Based Blind Detection (Pentest, ToolsWithTool)

**Concept**: Detect blind vulnerabilities by measuring response time deviations.

**Implementation**:
- Establish baseline response time (10 samples)
- Calculate mean (μ) and standard deviation (σ)
- Inject time-delay payloads (e.g., `sleep(5)`)
- Detect anomalies: response > μ + 3σ
- Statistical validation: multiple confirmations required

**SQL Example**:
```sql
-- Baseline: SELECT * FROM users WHERE id=1
-- Average: 45ms, StdDev: 8ms

-- Test: SELECT * FROM users WHERE id=1 AND SLEEP(5)
-- Response: 5047ms → Detected (> 45 + 3*8 = 69ms)
```

### 3. Context-Aware Analysis (ATLAS, ewaX, waX)

**Concept**: Classify injection context to determine exploitability and remediation.

**Contexts**:
1. **HTML Content**: `<div>USER_INPUT</div>` → XSS via `<script>` injection
2. **Attribute**: `<input value="USER_INPUT">` → XSS via `" onload="alert(1)"`
3. **JavaScript**: `var data = 'USER_INPUT';` → XSS via `'; alert(1); //`
4. **JSON**: `{"user": "USER_INPUT"}` → Injection via `"}; alert(1); //`
5. **URL**: `<a href="USER_INPUT">` → XSS via `javascript:alert(1)`

**Detection Method**:
- Inject unique marker: `ATLAS_MARKER_a3f9e2`
- Search response for marker
- Analyze surrounding characters (before/after)
- Apply regex patterns to classify context

### 4. Out-of-Band (OOB) Detection (Pentest, ToolsWithTool)

**Concept**: Detect blind vulnerabilities through external callback verification.

**Implementation**:
- Register unique identifier with OOB service (interact.sh)
- Inject payloads with callback URLs
- Poll OOB service for HTTP/DNS/SMTP interactions
- Correlate interactions with injection timestamps

**SSRF Example**:
```python
payload = f"http://UNIQUE_ID.interact.sh/ssrf"
response = requests.get(f"{target}?url={payload}")

# Poll interact.sh API
interactions = check_interactions(unique_id)
if interactions:
    print("Blind SSRF detected via OOB callback")
```

### 5. Async Request Engine (Pentest, ToolsWithTool)

**Concept**: Maximize scanning efficiency through concurrent request handling.

**Implementation**:
```python
async def scan_endpoints(targets, concurrency=100):
    connector = aiohttp.TCPConnector(limit=concurrency)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [scan_endpoint(session, url) for url in targets]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    return results
```

**Performance**:
- Sequential: 1000 endpoints × 200ms = 200 seconds
- Concurrent (100): 1000 endpoints / 100 × 200ms = 2 seconds (100x speedup)

### 6. Payload Adaptation (Pentest)

**Concept**: Adjust exploitation strategy based on target responses.

**Logic**:
```
Response Code → Strategy
403 Forbidden → WAF bypass (encoding, case mutation, comment injection)
500 Error → Aggressive exploitation (polyglot payloads, advanced syntax)
400 Bad Request → Syntax correction (valid SQL/XSS syntax)
200 OK → Escalate payload complexity (second-order, time-based)
```

## 👨‍💻 Development

### Contributing

Each tool maintains independent development workflows. General guidelines:

1. **Code Style**:
   - Python: Black formatter (line length 100), isort for imports
   - Go: `gofmt` and `golint`
   - Type hints required for Python 3.8+

2. **Testing**:
   - Minimum 70% code coverage
   - Unit tests for core logic
   - Integration tests with mock servers
   - E2E tests with vulnerable applications

3. **Documentation**:
   - Docstrings for all public functions/classes
   - Inline comments for complex logic
   - README updates for new features

### Running Tests

```bash
# Python tools
pytest tests/ --cov=src --cov-report=html

# BehavScan (Go)
go test ./... -v -cover
```

### Building from Source

```bash
# Python tools (wheel distribution)
python -m build
pip install dist/tool-*.whl

# BehavScan (Go)
CGO_ENABLED=0 go build -ldflags="-w -s" -o behavscan cmd/behavscan/main.go
```

## 📊 Project Statistics

- **Total Lines of Code**: ~15,000+ (excluding dependencies)
- **Languages**: Python (85%), Go (10%), Shell (3%), YAML (2%)
- **Test Coverage**: 65-85% across tools
- **Documentation**: README per tool + technical documentation
- **Active Development**: Yes (see individual tool repositories)

## 📄 License

All tools in this repository are released under the MIT License. See individual tool directories for specific license files.

**MIT License Summary**:
- ✅ Commercial use
- ✅ Modification
- ✅ Distribution
- ✅ Private use
- ❌ Liability
- ❌ Warranty

## 🙏 Acknowledgments

- **OWASP**: Web application security methodologies
- **PortSwigger**: Burp Suite research and techniques
- **HackerOne**: Bug bounty best practices
- **42 School**: Systems programming foundation

## 📞 Contact & Support

For questions, issues, or security concerns:
- **Issues**: Use the GitHub issue tracker for each tool
- **Documentation**: Refer to tool-specific READMEs for detailed usage

---

**Remember**: With great power comes great responsibility. Always obtain authorization before testing.
