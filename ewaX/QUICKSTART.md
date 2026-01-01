# ewaX - Quick Start Guide

This guide will help you get started with ewaX for authorized security testing.

## Installation

### Basic Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/ewax.git
cd ewax

# Install in development mode
pip install -e .
```

### With DOM Verification (Optional)

```bash
# Install with Playwright support
pip install -e ".[playwright]"

# Install browser
playwright install chromium
```

## First Scan

### 1. Set Up Test Environment

Start OWASP Juice Shop for testing:

```bash
docker-compose up -d juice-shop
```

Wait for it to be ready at http://localhost:3000

### 2. Generate Configuration

```bash
ewax init-config --output my-config.yml
```

### 3. Edit Configuration

The generated `my-config.yml` will have safe defaults. The most important section is:

```yaml
scope:
  allowlist:
    - "http://localhost:3000"  # Your authorized target
```

**⚠️ Only add targets you have explicit authorization to scan!**

### 4. Run Your First Scan

```bash
ewax scan --config my-config.yml --url http://localhost:3000 --output results.json
```

### 5. Generate Report

```bash
# Markdown report (human-readable)
ewax report --input results.json --format markdown --output report.md

# SARIF report (for GitHub Code Scanning)
ewax report --input results.json --format sarif --output report.sarif
```

## Common Workflows

### Crawl Only (Discovery Phase)

```bash
ewax crawl --config my-config.yml --url http://localhost:3000 --depth 2 --output urls.txt
```

### Scan Specific Endpoint

```bash
ewax scan --config my-config.yml --url http://localhost:3000/search?q=test
```

### Forms Only (Skip Crawling)

```bash
ewax scan --config my-config.yml --url http://localhost:3000/login --forms-only
```

### With DOM Verification

```bash
ewax scan --config my-config.yml --url http://localhost:3000 --verify-dom
```

## Configuration Tips

### Rate Limiting

Adjust based on target capacity:

```yaml
rate:
  requests_per_second: 5.0  # Lower for fragile targets
  concurrent_requests: 3
  request_timeout: 30
```

### Authentication

#### Basic Auth
```yaml
auth:
  type: "basic"
  username: "testuser"
  password: "testpass"
```

#### Bearer Token
```yaml
auth:
  type: "bearer"
  token: "your-api-token-here"
```

#### Cookies
```yaml
auth:
  type: "cookie"
  cookies:
    session: "abc123"
    auth_token: "xyz789"
```

### Custom Headers

```yaml
custom_headers:
  X-API-Key: "your-api-key"
  X-Custom-Header: "value"
```

## Understanding Results

### Confidence Levels

- **🔴 High:** Clear reflection in dangerous context, likely exploitable
- **🟡 Medium:** Reflection with some mitigation or moderate-risk context
- **🔵 Low:** Reflection in safer context or with strong sanitization
- **⚪ Info:** Informational only, manual review required

### Risk Scores

- **8.0 - 10.0:** Critical - immediate attention required
- **5.0 - 7.9:** High - should be addressed soon
- **3.0 - 4.9:** Medium - address when possible
- **0.0 - 2.9:** Low - informational

## Best Practices

### Before Scanning

1. ✅ Obtain explicit written authorization
2. ✅ Review scope configuration carefully
3. ✅ Test on staging/dev environment first
4. ✅ Verify rate limits are appropriate
5. ✅ Coordinate with target system owners

### During Scanning

1. 📊 Monitor scan progress
2. 📉 Watch target system health
3. ⏸️ Pause if issues detected (Ctrl+C)
4. 📝 Note any anomalies

### After Scanning

1. 🔍 **Manually verify ALL findings**
2. 📋 Review full report carefully
3. 🎯 Prioritize by confidence and risk score
4. 📧 Report responsibly to appropriate parties
5. 🔒 Store results securely

## Troubleshooting

### "Target not in scope" Error

- Check `allowlist` in config
- Verify URL format (http/https)
- Ensure no typos in domain

### Connection Timeout

- Increase `request_timeout` in config
- Check target is accessible
- Verify network connectivity

### No Findings

- Verify forms/inputs exist on target
- Check if parameters are in URL
- Enable parameter guessing (carefully)
- Review logs for errors

### Rate Limiting Issues

- Reduce `requests_per_second`
- Reduce `concurrent_requests`
- Increase delays between requests

## Example: API Testing

For testing APIs:

```yaml
injection:
  test_query_params: true
  test_json_fields: true  # Enable for JSON APIs
  test_form_fields: false # Disable if no forms

discovery:
  extract_forms: false    # Skip form extraction
  guess_params: true      # Enable parameter guessing
```

Then scan API endpoints:

```bash
ewax scan --config api-config.yml --url https://api.example.com/v1/users
```

## Getting Help

- 📖 Read the full README.md
- 🐛 Report issues on GitHub
- 💬 Check existing issues for solutions
- 📧 Contact maintainers for serious issues

## Legal Reminder

🚨 **IMPORTANT** 🚨

- Only scan targets with explicit written authorization
- Unauthorized scanning may be illegal
- Users are solely responsible for their actions
- This tool is for ethical security testing only

---

Happy (authorized) testing! 🔒
