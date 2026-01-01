package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/offsec/behavscan/internal/httpclient"
	"github.com/offsec/behavscan/internal/models"
)

// Dispatcher orchestrates the scanning process
type Dispatcher struct {
	client     *httpclient.Client
	mutator    *MutationGenerator
	analyzer   *Analyzer
	config     *models.Config
	logger     models.Logger
}

// NewDispatcher creates a new dispatcher instance
func NewDispatcher(config *models.Config, logger models.Logger) *Dispatcher {
	client := httpclient.NewClient(
		config.Timeout,
		config.FollowRedirects,
		config.RetryAttempts,
		logger,
	)

	return &Dispatcher{
		client:   client,
		mutator:  NewMutationGenerator(logger),
		analyzer: NewAnalyzer(logger),
		config:   config,
		logger:   logger,
	}
}

// ScanURL performs a complete behavioral scan on a single URL
func (d *Dispatcher) ScanURL(ctx context.Context, targetURL string) (*models.ScanResult, error) {
	d.logger.Info("Starting scan for: %s", targetURL)
	startTime := time.Now()

	result := &models.ScanResult{
		TargetURL: targetURL,
		Timestamp: startTime,
	}

	// Generate baseline request
	baselineReq, err := d.mutator.GenerateBaseline(targetURL, d.config.CustomHeaders)
	if err != nil {
		return nil, fmt.Errorf("failed to generate baseline: %w", err)
	}

	// Execute baseline
	d.logger.Info("Executing baseline request...")
	baselineResp := d.client.Execute(ctx, baselineReq)
	
	result.Baseline = &models.Mutation{
		Type:        models.MutationBaseline,
		Description: "Baseline request",
		Request:     baselineReq,
		Response:    baselineResp,
	}
	result.TotalRequests++

	if baselineResp.Error != nil {
		d.logger.Error("Baseline request failed: %v", baselineResp.Error)
		return result, fmt.Errorf("baseline request failed: %w", baselineResp.Error)
	}

	d.logger.Info("Baseline: HTTP %d, %d bytes, %.2fs",
		baselineResp.StatusCode, baselineResp.BodyLength, baselineResp.ResponseTime.Seconds())

	// Generate mutations
	d.logger.Info("Generating mutations...")
	mutationReqs, err := d.mutator.GenerateAll(targetURL, d.config.CustomHeaders)
	if err != nil {
		return nil, fmt.Errorf("failed to generate mutations: %w", err)
	}

	if len(mutationReqs) == 0 {
		d.logger.Warn("No mutations generated for this URL")
		result.Duration = time.Since(startTime)
		return result, nil
	}

	// Execute mutations concurrently
	d.logger.Info("Executing %d mutations with concurrency=%d...", 
		len(mutationReqs), d.config.Concurrency)

	mutations := d.client.ExecuteBatch(ctx, mutationReqs, d.config.Concurrency)
	result.Mutations = mutations
	result.TotalRequests += len(mutations)

	// Log mutation results
	for _, mut := range mutations {
		if mut.Response.Error != nil {
			d.logger.Debug("Mutation failed - %s: %v", mut.Description, mut.Response.Error)
		} else {
			d.logger.Debug("Mutation completed - %s: HTTP %d, %d bytes",
				mut.Description, mut.Response.StatusCode, mut.Response.BodyLength)
		}
	}

	// Analyze responses
	d.logger.Info("Analyzing responses for anomalies...")
	anomalies := d.analyzer.AnalyzeAll(result.Baseline, mutations)
	result.Anomalies = anomalies

	result.Duration = time.Since(startTime)

	// Log summary
	summary := d.analyzer.GenerateSummary(anomalies)
	if len(anomalies) > 0 {
		d.logger.Info("🚨 %s", summary)
		for _, anomaly := range anomalies {
			d.logger.Info("  [%s] %s - %s", anomaly.Severity, anomaly.MutationType, anomaly.Details)
		}
	} else {
		d.logger.Info("✓ %s", summary)
	}

	d.logger.Info("Scan completed in %.2fs (%d total requests)", 
		result.Duration.Seconds(), result.TotalRequests)

	return result, nil
}

// ScanAll scans multiple URLs sequentially
func (d *Dispatcher) ScanAll(ctx context.Context) ([]*models.ScanResult, error) {
	results := make([]*models.ScanResult, 0, len(d.config.URLs))

	for i, url := range d.config.URLs {
		select {
		case <-ctx.Done():
			d.logger.Warn("Scan cancelled by context")
			return results, ctx.Err()
		default:
		}

		d.logger.Info("=== Scanning URL %d/%d ===", i+1, len(d.config.URLs))
		
		result, err := d.ScanURL(ctx, url)
		if err != nil {
			d.logger.Error("Scan failed for %s: %v", url, err)
			// Continue with next URL even if this one failed
			continue
		}

		results = append(results, result)

		// Small delay between scans to be respectful
		if i < len(d.config.URLs)-1 {
			time.Sleep(500 * time.Millisecond)
		}
	}

	return results, nil
}

// ExportResults saves scan results to JSON file
func (d *Dispatcher) ExportResults(results []*models.ScanResult, outputPath string) error {
	d.logger.Info("Exporting results to: %s", outputPath)

	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(results); err != nil {
		return fmt.Errorf("failed to encode results: %w", err)
	}

	d.logger.Info("Results exported successfully")
	return nil
}

// PrintResults prints scan results to stdout in a human-readable format
func (d *Dispatcher) PrintResults(results []*models.ScanResult) {
	fmt.Println("\n" + repeatString("=", 80))
	fmt.Println("BEHAVIORAL FINGERPRINTING SCAN RESULTS")
	fmt.Println(repeatString("=", 80))

	for _, result := range results {
		fmt.Printf("\n📍 Target: %s\n", result.TargetURL)
		fmt.Printf("⏱️  Duration: %.2fs\n", result.Duration.Seconds())
		fmt.Printf("📊 Total Requests: %d\n", result.TotalRequests)

		if result.Baseline != nil && result.Baseline.Response != nil {
			if result.Baseline.Response.Error != nil {
				fmt.Printf("❌ Baseline: FAILED - %v\n", result.Baseline.Response.Error)
			} else {
				fmt.Printf("✓ Baseline: HTTP %d, %d bytes\n",
					result.Baseline.Response.StatusCode,
					result.Baseline.Response.BodyLength)
			}
		}

		if len(result.Anomalies) == 0 {
			fmt.Println("\n✓ No behavioral anomalies detected")
			fmt.Println("  Server responses are consistent across all mutations")
		} else {
			fmt.Printf("\n🚨 Found %d anomalies:\n\n", len(result.Anomalies))

			for i, anomaly := range result.Anomalies {
				fmt.Printf("  [%d] %s - %s\n", i+1, anomaly.Severity, anomaly.MutationType)
				fmt.Printf("      Mutation: %s\n", anomaly.Description)
				fmt.Printf("      Details: %s\n", anomaly.Details)
				fmt.Println()
			}
		}

		fmt.Println(repeatString("-", 80))
	}

	fmt.Println()
}

// repeatString is a helper function to repeat a string n times
func repeatString(s string, count int) string {
	return strings.Repeat(s, count)
}
