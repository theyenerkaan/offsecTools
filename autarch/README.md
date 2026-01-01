# SQL Injection Reconnaissance & Detection Tool

> A professional offensive security tool for discovering and detecting SQL injection vulnerabilities through intelligent reconnaissance and testing.

## 🎯 Project Goal

This is **not a script kiddie tool**. It's a professionally engineered SQL injection detection system designed to be defensible in technical interviews and usable in real penetration tests.

## 🔍 Why This Tool Exists

### The Problem with Naive Approaches

Most automated SQLi scanners fail because they:

1. **Blindly run SQLMap** without understanding the target
2. **Don't filter URLs properly** - waste time on static files
3. **Miss parameters** - SQLMap won't test what it doesn't see
4. **Ignore false negatives** - assume "not detected" means "not vulnerable"
5. **Lack verification** - no way to validate the tool actually works

### This Tool's Approach

```
Historical URLs → Filter & Normalize → Explicit Parameter Testing → Verified Detection
```

**Key Design Decisions:**

- ✅ **Explicit parameter specification** - Tell SQLMap exactly what to test
- ✅ **Aggressive filtering** - Remove noise before scanning
- ✅ **Proper normalization** - Prevent duplicate testing
- ✅ **Exit code validation** - Catch SQLMap failures
- ✅ **Structured output parsing** - Reliable vulnerability detection
- ✅ **Built-in test environment** - Prove the tool works

## 🏗️ Architecture

```
sqli_recon.py           # Main entry point
├── core/
│   ├── logger.py       # Colored logging with levels
│   └── config.py       # Centralized configuration
├── modules/
│   ├── url_collector.py    # Multi-source URL gathering
│   ├── url_filter.py       # Intelligent URL filtering
│   ├── sqlmap_scanner.py   # Professional SQLMap integration
│   └── reporter.py         # Multi-format report generation
└── test_environment/       # Vulnerable test applications
```

## 📋 Requirements

### System Dependencies

```bash
# Core tools
python3 (>= 3.8)
sqlmap

# URL collection tools (optional but recommended)
waybackurls  # Historical URLs from Wayback Machine
gau          # GetAllUrls - multiple sources
hakrawler    # Active crawling

# Testing environment
docker
docker-compose
```

### Installation

```bash
# 1. Clone the repository
cd ~/Desktop/project/offsec

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Install SQLMap (if not already installed)
# Debian/Ubuntu:
sudo apt install sqlmap

# macOS:
brew install sqlmap

# Or via pip:
pip install sqlmap

# 4. Install Go-based URL collectors (optional)
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/hakluke/hakrawler@latest

# 5. Make sure Go binaries are in PATH
export PATH=$PATH:$(go env GOPATH)/bin
```

## 🚀 Usage

### Basic Usage

```bash
# Test a single URL
./sqli_recon.py -u "http://target.com/page.php?id=1"

# Scan a domain (collect URLs from Wayback)
./sqli_recon.py -d target.com

# Test URLs from a file
./sqli_recon.py -l urls.txt

# Increase detection level
./sqli_recon.py -d target.com --level 3 --risk 2

# Use multiple collection sources
./sqli_recon.py -d target.com --use-gau --use-hakrawler
```

### Advanced Options

```bash
# Only collect URLs, don't scan
./sqli_recon.py -d target.com --skip-scan

# Skip Wayback, use only gau
./sqli_recon.py -d target.com --skip-wayback --use-gau

# Verbose output
./sqli_recon.py -d target.com -v

# Debug mode (maximum detail)
./sqli_recon.py -d target.com --debug

# Custom output directory
./sqli_recon.py -d target.com -o custom_results
```

## 🧪 Testing & Verification

### Start Test Environment

```bash
# Start vulnerable applications
cd test_environment
./start_test_env.sh

# This starts:
# - DVWA at http://localhost:8080
# - Custom vulnerable app at http://localhost:8081
```

### Run Verification

```bash
# Quick verification test
./verify_tool.sh

# Manual testing
./sqli_recon.py -l test_environment/test_urls.txt -v
```

### Expected Results

The tool **must detect** these intentionally vulnerable endpoints:

1. ✅ `http://localhost:8081/user.php?id=1` - Numeric injection
2. ✅ `http://localhost:8081/search.php?name=admin` - String injection
3. ✅ `http://localhost:8081/products.php?category=electronics&sort=price` - Multiple parameters
4. ✅ `http://localhost:8081/autocomplete.php?query=test` - LIKE injection
5. ✅ `http://localhost:8081/check.php?username=admin` - Time-based blind

If any of these are **not detected**, there's a bug that must be fixed.

## 📊 Output

### Generated Files

```
results/
├── filtered_urls.txt       # URLs after filtering
├── vulnerable_urls.txt     # Confirmed vulnerable endpoints
├── scan_results.json       # Detailed results (machine-readable)
├── scan_results.csv        # Results for spreadsheet analysis
├── scan_report.txt         # Human-readable summary
└── sqlmap_logs/            # Full SQLMap output for debugging
    ├── url1.txt
    ├── url2.txt
    └── ...
```

### Understanding Results

**Vulnerable**: SQLMap confirmed SQL injection with specific techniques
**Not Vulnerable**: SQLMap tested but found no vulnerabilities
**Error**: Testing failed (timeout, network error, etc.)

## 🔬 Technical Deep Dive

### Why WaybackURLs Alone Fails

**Problem**: Historical data is incomplete and may miss live endpoints.

**Solution**: Combine multiple sources:
- WaybackURLs: Historical archived URLs
- gau: Aggregates Wayback + Common Crawl + OTX
- hakrawler: Active crawling of live site

### Why SQLMap Often Fails

| Issue | Cause | Our Solution |
|-------|-------|--------------|
| Missing parameters | SQLMap doesn't find them | Explicit `-p` flag with all params |
| Wrong injection point | Tests wrong location | Parse URL, extract all params |
| Insufficient depth | Default level too low | Configurable level/risk |
| Timeout on blind SQLi | Takes too long | Proper timeout handling |
| False negatives | Misses subtle injections | Multiple technique testing |

### Parameter Handling

```python
# ❌ Bad: Let SQLMap figure it out
sqlmap -u "http://site.com/page.php?id=1&name=test"

# ✅ Good: Explicit parameter specification
sqlmap -u "http://site.com/page.php?id=1&name=test" -p "id,name"
```

Our tool **always** uses explicit parameter specification.

### URL Normalization

```python
# Before normalization (duplicates):
http://site.com/page.php?name=test&id=1
http://site.com/page.php?id=1&name=test

# After normalization (deduplicated):
http://site.com/page.php?id=1&name=test
```

This prevents wasting time testing the same endpoint multiple times.

## 🛡️ Common Failure Scenarios

### 1. Authentication Required

**Problem**: Target requires login

**Detection**: 401/403 responses or login redirects

**Solution**: Add cookie/header support (not yet implemented)

```python
# Future enhancement:
cmd.extend(["--cookie", "session=abc123"])
cmd.extend(["--header", "Authorization: Bearer token"])
```

### 2. WAF Detection

**Problem**: Web Application Firewall blocks SQLMap

**Detection**: 403 Forbidden or unusual responses

**Solution**:
- Use `--random-agent` (already implemented)
- Add tamper scripts: `--tamper=space2comment`
- Reduce aggressiveness: `--level=1 --risk=1`

### 3. Parameter Encoding

**Problem**: Special characters in URLs

**Detection**: URL parsing errors

**Solution**: Proper URL encoding in filter module (implemented)

### 4. Rate Limiting

**Problem**: Too many requests trigger blocking

**Solution**: Reduce thread count with `--threads=1`

## 📝 Development Philosophy

### Code Quality Standards

1. **Explicit over implicit** - No magic, clear intent
2. **Fail loudly** - Don't hide errors
3. **Defensive programming** - Validate everything
4. **Comprehensive logging** - Debug without guessing
5. **Type hints** - Self-documenting code

### Design Patterns

- **Dataclasses** for configuration and results
- **Dependency injection** for testability
- **Separation of concerns** - Each module has one job
- **Error boundaries** - Failures don't cascade

## 🎓 Interview Preparedness

If asked about this project:

### Architecture Questions

**Q**: Why separate URL collection from filtering?

**A**: Modularity. Different sources have different formats. Centralized filtering ensures consistent quality regardless of source.

### Security Questions

**Q**: How do you prevent false positives?

**A**: We don't generate results - SQLMap does. We parse its output carefully using multiple patterns and validate against known vulnerability indicators.

### Scalability Questions

**Q**: How would you scale this to 10,000 URLs?

**A**: 
1. Implement async SQLMap execution
2. Add distributed queue (Celery/RabbitMQ)
3. Database for results instead of files
4. Caching layer for deduplication

### Reliability Questions

**Q**: What if SQLMap crashes?

**A**: 
1. We capture exit codes
2. Timeout protection (10 min per URL)
3. Error boundaries - one failure doesn't stop the scan
4. Full logging for post-mortem analysis

## 🔧 Troubleshooting

### SQLMap Not Found

```bash
which sqlmap
# If empty, install it
pip install sqlmap
# Or
sudo apt install sqlmap
```

### No URLs Collected

1. Check if tools are installed: `which waybackurls`
2. Verify domain is correct
3. Try alternative sources: `--use-gau`
4. Check network connectivity

### No Vulnerabilities Detected (but you expect some)

1. Run verification: `./verify_tool.sh`
2. Check SQLMap logs: `results/sqlmap_logs/`
3. Increase level/risk: `--level 3 --risk 2`
4. Test manually: `sqlmap -u "URL" --batch`

### Docker Issues

```bash
# Check if Docker is running
docker ps

# Rebuild containers
cd test_environment
docker-compose down
docker-compose up --build
```

## 📚 References

- [SQLMap Documentation](https://github.com/sqlmapproject/sqlmap/wiki)
- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [PortSwigger SQL Injection Cheat Sheet](https://portswigger.net/web-security/sql-injection/cheat-sheet)

## ⚖️ Legal Disclaimer

This tool is for **authorized security testing only**.

- ✅ Your own applications
- ✅ Bug bounty programs with explicit authorization
- ✅ Controlled test environments
- ❌ Unauthorized penetration testing
- ❌ Production systems without permission

**Unauthorized access to computer systems is illegal.**

## 🤝 Contributing

This is a personal project for portfolio purposes. However, if you find bugs or have suggestions:

1. Test with the built-in verification: `./verify_tool.sh`
2. Document the issue with full output
3. Suggest a solution with rationale

## 📄 License

MIT License - See LICENSE file

---

**Author**: Kaan  
**Purpose**: Professional offensive security tool development  
**Status**: Production-ready with verified detection capability
