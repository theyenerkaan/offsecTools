# BehavScan - HTTP Behavioral Fingerprinting Engine

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> A professional offensive security reconnaissance tool that detects anomalous HTTP server behavior through controlled request mutations.

## 🎯 What is Behavioral Fingerprinting?

Behavioral fingerprinting is a reconnaissance technique that **observes how a server responds to controlled variations of the same request**. Unlike traditional vulnerability scanners that look for known signatures, behavioral fingerprinting identifies **inconsistencies** in:

- Input handling logic
- Parameter parsing
- HTTP method processing
- Header interpretation
- Character encoding

These inconsistencies often indicate:
- ❗ **Backend parsing flaws** (e.g., parameter precedence bugs)
- 🛡️ **WAF interference** (e.g., rules triggered by specific mutations)
- 🔀 **State-dependent behavior** (e.g., caching or load balancer inconsistencies)
- 🔓 **Potential vulnerability surfaces** for manual investigation

## 🚨 Why Traditional Scanners Miss These Signals

Traditional vulnerability scanners:
- Focus on **known payload signatures** (XSS, SQLi patterns)
- Look for **expected responses** (error messages, stack traces)
- Often **miss subtle behavioral differences** that require manual interpretation

BehavScan operates differently:
- Sends **controlled mutations** to the same endpoint
- **Compares response characteristics** (status codes, lengths, headers)
- Flags **meaningful deviations** without claiming exploitation
- Assists **manual vulnerability discovery** by highlighting anomalies

### Example Scenario

Consider this endpoint:
```
https://api.example.com/user?id=123&role=admin
```

**Traditional Scanner**: Sends payloads like `id=123'OR'1'='1`, looks for SQL error messages  
**BehavScan**: Tests behavioral differences:

| Mutation | Status | Length | Interpretation |
|----------|--------|--------|----------------|
| `?id=123&role=admin` | 200 | 3241 | Baseline |
| `?role=admin&id=123` | 500 | 187 | ⚠️ Parameter order matters (parsing bug?) |
| `?ID=123&role=admin` | 403 | 412 | ⚠️ Case sensitivity issue (bypass vector?) |
| `?id=123&id=456&role=admin` | 200 | 3241 | ✓ Duplicate params ignored |

The reordering mutation reveals a **parameter parsing inconsistency** - potentially exploitable, but requires manual investigation.

## 🏗️ Architecture

```
cmd/
  behavscan/
    main.go                  # CLI entry point
internal/
  engine/
    dispatcher.go            # Orchestration & concurrency
    mutations.go             # All 7 mutation strategies
    analyzer.go              # Anomaly detection logic
  httpclient/
    client.go                # HTTP client with retries
  models/
    models.go                # Data structures
output/                      # JSON results directory
```

## 🧬 Mutation Strategies

BehavScan implements **7 mutation types**:

### 1. **Parameter Ordering**
```
Original: ?id=1&user=admin
Mutated:  ?user=admin&id=1
```
Detects: Backend systems that treat parameter order as significant

### 2. **Parameter Case Variation**
```
Original: ?id=1
Mutated:  ?ID=1, ?Id=1
```
Detects: Case-sensitive vs case-insensitive parameter handling

### 3. **Duplicate Parameters**
```
Original: ?id=1
Mutated:  ?id=1&id=2
```
Detects: First-wins vs last-wins vs array parsing behavior

### 4. **Value Type Changes**
```
Original: ?id=123
Mutated:  ?id=, ?id=<script>, ?id[]=123
```
Detects: Type validation, input sanitization, array handling

### 5. **HTTP Method Variation**
```
Original: GET /?id=1
Mutated:  POST / (body: id=1)
```
Detects: Method-based routing differences, access control bypasses

### 6. **Header Mutation**
```
Added:    X-Forwarded-For: 127.0.0.1
Modified: User-Agent variations
Removed:  User-Agent header
```
Detects: Header-based routing, IP whitelisting, client fingerprinting

### 7. **URL Encoding Variants**
```
Original: ?name=test
Mutated:  ?name=test (double-encoded)
```
Detects: Encoding normalization issues, WAF bypasses

## 📦 Installation

### Prerequisites
- Go 1.21 or higher
- Linux/macOS/Windows

### Build from source
```bash
git clone https://github.com/offsec/behavscan
cd behavscan
go mod download
go build -o behavscan cmd/behavscan/main.go
```

### Quick test
```bash
./behavscan --version
```

## 🚀 Usage

### Basic Scan
```bash
./behavscan -u 'https://example.com/api/user?id=123'
```

### Scan with Debug Logging
```bash
./behavscan -u 'https://example.com/search?q=test' -l DEBUG
```

### Scan Multiple URLs
Create a file `targets.txt`:
```
https://api.example.com/user?id=1
https://api.example.com/product?pid=42&category=electronics
https://example.com/search?q=test&sort=date
```

Run:
```bash
./behavscan -f targets.txt -c 5 -o results.json
```

### Custom Configuration
```bash
./behavscan \
  -u 'https://api.example.com/data?id=1' \
  --user-agent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' \
  --timeout 15 \
  --retries 2 \
  --concurrency 8 \
  -o scan_results.json
```

## 🎛️ Command-Line Options

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--url` | `-u` | Single target URL | - |
| `--url-file` | `-f` | File with URLs (one per line) | - |
| `--concurrency` | `-c` | Concurrent requests | 10 |
| `--timeout` | `-t` | Request timeout (seconds) | 10 |
| `--retries` | `-r` | Retry attempts | 1 |
| `--output` | `-o` | JSON output file | `output/scan_TIMESTAMP.json` |
| `--log-level` | `-l` | Log level (INFO/DEBUG) | INFO |
| `--user-agent` | - | Custom User-Agent | `BehavScan/1.0` |
| `--follow-redirects` | - | Follow HTTP redirects | false |
| `--version` | `-v` | Show version | - |
| `--help` | `-h` | Show help | - |

## 📊 Output Format

### Console Output
```
================================================================================
BEHAVIORAL FINGERPRINTING SCAN RESULTS
================================================================================

📍 Target: https://api.example.com/user?id=123
⏱️  Duration: 2.45s
📊 Total Requests: 23
✓ Baseline: HTTP 200, 3241 bytes

🚨 Found 2 anomalies:

  [1] HIGH - PARAM_ORDERING
      Mutation: Reversed parameter order: role&id
      Details: HTTP status changed from 200 to 500; Response length changed by -3054 bytes

  [2] MEDIUM - PARAM_CASE
      Mutation: Parameter 'id' → 'ID' (uppercase)
      Details: HTTP status changed from 200 to 403
```

### JSON Output
```json
[
  {
    "TargetURL": "https://api.example.com/user?id=123",
    "Timestamp": "2025-12-29T10:30:00Z",
    "Baseline": {
      "Type": "BASELINE",
      "Description": "Baseline request",
      "Response": {
        "StatusCode": 200,
        "BodyLength": 3241,
        "BodyHash": "a3f5...",
        "ResponseTime": 245000000
      }
    },
    "Mutations": [...],
    "Anomalies": [
      {
        "MutationType": "PARAM_ORDERING",
        "Description": "Reversed parameter order",
        "Severity": "HIGH",
        "StatusChange": true,
        "StatusBefore": 200,
        "StatusAfter": 500,
        "Details": "HTTP status changed from 200 to 500; Response length changed by -3054 bytes"
      }
    ],
    "TotalRequests": 23,
    "Duration": 2450000000
  }
]
```

## 🔬 Anomaly Detection Logic

BehavScan flags an anomaly when:

1. **Status Code Changes**
   - `200 → 500`: HIGH severity (server error introduced)
   - `200 → 403/400`: MEDIUM severity (access control difference)

2. **Significant Length Difference**
   - `> 10%` change OR `> 1000 bytes`: Likely different response

3. **Body Hash Mismatch**
   - Different content with similar length: Subtle behavioral change

4. **Header Differences**
   - `Content-Type`, `Set-Cookie`, `WWW-Authenticate` changes: Security-relevant

### Severity Levels
- **HIGH**: Status code change to error state (500, 403, 400)
- **MEDIUM**: Significant length change or important header differences
- **LOW**: Minor content differences (hash mismatch only)

## ⚠️ What This Tool Intentionally Does NOT Do

❌ **Does NOT exploit vulnerabilities**  
✅ Identifies behavioral inconsistencies for manual investigation

❌ **Does NOT claim specific vulnerabilities exist**  
✅ Reports deviations and suggests areas for deeper analysis

❌ **Does NOT perform automated attacks**  
✅ Sends controlled, read-only mutations

❌ **Does NOT replace manual testing**  
✅ Assists penetration testers by highlighting interesting behaviors

## 🛡️ Ethical Use & Legal Disclaimer

### ⚖️ You Must:
- **Only scan systems you own or have explicit written permission to test**
- Comply with local laws and regulations
- Respect rate limits and server resources
- Use responsibly as part of authorized security assessments

### 🚫 You Must Not:
- Scan systems without authorization
- Use this tool for malicious purposes
- Claim vulnerabilities based solely on anomalies
- Ignore terms of service or acceptable use policies

**This tool is for authorized security testing only. Unauthorized use may violate laws including the Computer Fraud and Abuse Act (CFAA) or equivalent legislation in your jurisdiction.**

## 🧪 Example Test Cases

### Test Against a Vulnerable Endpoint

Create a simple vulnerable test server (Python Flask):
```python
from flask import Flask, request
app = Flask(__name__)

@app.route('/api/user')
def user():
    # Vulnerable: different behavior based on parameter order
    params = list(request.args.keys())
    if params == ['id', 'role']:
        return {'user': 'admin', 'data': 'sensitive'}, 200
    elif params == ['role', 'id']:
        return {'error': 'Invalid request'}, 500
    return {'user': 'guest'}, 200

if __name__ == '__main__':
    app.run(port=5000)
```

Run BehavScan:
```bash
./behavscan -u 'http://localhost:5000/api/user?id=1&role=admin' -l DEBUG
```

**Expected Result**: Detects HIGH severity anomaly when parameter order is reversed.

## 🤝 Contributing

This is a portfolio/educational project. Contributions are welcome:
- Bug reports and feature requests via Issues
- Code improvements via Pull Requests
- New mutation strategies
- Better anomaly detection heuristics

## 📚 References & Further Reading

- [HTTP Parameter Pollution](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution)
- [HTTP Request Smuggling](https://portswigger.net/web-security/request-smuggling)
- [WAF Bypass Techniques](https://github.com/0xInfection/Awesome-WAF)
- [Differential Analysis in Security Testing](https://www.usenix.org/conference/usenixsecurity20/presentation/fonseca)

## 📄 License

MIT License - See LICENSE file for details

## 👤 Author

**Offensive Security Portfolio Project**

Built to demonstrate:
- Professional Go development practices
- Security engineering thinking
- Reconnaissance methodology understanding
- Ethical tool design

---

**Remember**: With great power comes great responsibility. Use this tool wisely and ethically.
