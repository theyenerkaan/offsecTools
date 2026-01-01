# BehavScan - Quick Start Guide

## 🚀 Get Started in 2 Minutes

### 1. Build the Tool
```bash
cd /home/kaan/Desktop/project/offsec/new
go build -o behavscan cmd/behavscan/main.go
```

### 2. Run Your First Scan
```bash
# Test against httpbin.org (safe testing service)
./behavscan -u 'https://httpbin.org/get?id=1&user=admin'
```

### 3. View Results
```bash
# Check the JSON output
cat output/scan_*.json | jq .
```

## 📋 Common Usage Patterns

### Scan a Single Endpoint
```bash
./behavscan -u 'https://example.com/api/user?id=123'
```

### Scan Multiple Targets
```bash
# Create targets.txt with URLs (one per line)
echo "https://httpbin.org/get?id=1&name=test" > targets.txt
echo "https://httpbin.org/get?search=query&page=1" >> targets.txt

# Run scan
./behavscan -f targets.txt -o my_results.json
```

### Debug Mode
```bash
./behavscan -u 'https://api.example.com/data?id=1' -l DEBUG
```

### Custom Configuration
```bash
./behavscan \
  -u 'https://api.example.com/endpoint?param=value' \
  --concurrency 5 \
  --timeout 15 \
  --retries 2 \
  --user-agent 'Mozilla/5.0' \
  -o output/custom_scan.json
```

## 🧪 Test with Vulnerable Server

### Start Test Server
```bash
# Terminal 1
python3 test_server.py
```

### Scan Vulnerable Endpoints
```bash
# Terminal 2
./behavscan -u 'http://localhost:5000/api/user?id=1&role=admin'
./behavscan -u 'http://localhost:5000/api/search?query=test'
./behavscan -u 'http://localhost:5000/api/product?id=42'
```

## 📊 Understanding Output

### Console Output
- **GREEN** ([INFO]): Normal operation
- **YELLOW** ([WARN]): Warnings
- **RED** ([ERROR]): Errors
- **GRAY** ([DEBUG]): Detailed debug info (with -l DEBUG)

### Severity Levels
- **HIGH**: Status code change to error (200→500, 200→403)
- **MEDIUM**: Significant length change or header differences
- **LOW**: Minor content variations

### Example Output
```
🚨 Found 2 anomalies:

  [1] HIGH - PARAM_ORDERING
      Mutation: Reversed parameter order: role&id
      Details: HTTP status changed from 200 to 500

  [2] MEDIUM - PARAM_CASE
      Mutation: Parameter 'id' → 'ID' (uppercase)
      Details: HTTP status changed from 200 to 403
```

## 🎯 What to Look For

### High-Priority Findings
1. **Status 200 → 500**: Server error introduced by mutation
2. **Status 200 → 403/401**: Access control bypass potential
3. **Large length differences**: Different execution paths
4. **Header changes**: Set-Cookie, Content-Type variations

### Investigation Steps
When an anomaly is found:
1. Review the mutation that triggered it
2. Check the JSON output for full request/response details
3. Manually reproduce with curl/Burp Suite
4. Investigate why the server behaves differently
5. Determine if it's exploitable or just informational

## 🛠️ Troubleshooting

### Build Errors
```bash
# Update dependencies
go mod tidy
go mod download

# Rebuild
go build -o behavscan cmd/behavscan/main.go
```

### SSL/TLS Errors
By default, BehavScan skips certificate verification (for pentesting).
If you need strict validation, modify `internal/httpclient/client.go`:
```go
TLSClientConfig: &tls.Config{
    InsecureSkipVerify: false, // Enable cert verification
}
```

### Timeout Issues
Increase timeout for slow servers:
```bash
./behavscan -u 'https://slow-server.com/api?id=1' --timeout 30
```

### Rate Limiting
Reduce concurrency to avoid rate limits:
```bash
./behavscan -f targets.txt --concurrency 3
```

## 📝 Tips & Best Practices

1. **Start Small**: Test one URL first, then scale to multiple
2. **Use Debug Mode**: `-l DEBUG` helps understand what's happening
3. **Save Results**: Always use `-o` to save JSON for later analysis
4. **Be Respectful**: Use reasonable concurrency and timeouts
5. **Get Permission**: Only scan systems you're authorized to test

## 🔗 Quick Reference

| Command | Description |
|---------|-------------|
| `./behavscan --help` | Show help |
| `./behavscan --version` | Show version |
| `./behavscan -u URL` | Scan single URL |
| `./behavscan -f FILE` | Scan URLs from file |
| `./behavscan -l DEBUG` | Enable debug logging |
| `./behavscan -c N` | Set concurrency to N |
| `./behavscan -o FILE` | Save results to FILE |

## ⚠️ Legal Reminder

**Always obtain explicit permission before scanning any system you don't own.**

Unauthorized access is illegal. This tool is for:
- ✅ Your own systems
- ✅ Authorized penetration testing
- ✅ Bug bounty programs (within scope)
- ✅ Educational environments

---

Happy Hunting! 🎯
