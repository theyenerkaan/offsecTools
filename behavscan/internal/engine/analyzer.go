package engine

import (
	"fmt"
	"math"
	"strings"

	"github.com/offsec/behavscan/internal/models"
)

// Analyzer detects behavioral anomalies between baseline and mutated requests
type Analyzer struct {
	logger models.Logger
}

// NewAnalyzer creates a new analyzer instance
func NewAnalyzer(logger models.Logger) *Analyzer {
	return &Analyzer{logger: logger}
}

// AnalyzeAll compares all mutations against the baseline and detects anomalies
func (a *Analyzer) AnalyzeAll(baseline *models.Mutation, mutations []*models.Mutation) []*models.Anomaly {
	anomalies := []*models.Anomaly{}

	if baseline == nil || baseline.Response == nil {
		a.logger.Error("Baseline mutation or response is nil")
		return anomalies
	}

	if baseline.Response.Error != nil {
		a.logger.Warn("Baseline request failed: %v", baseline.Response.Error)
		return anomalies
	}

	for _, mutation := range mutations {
		if mutation == nil || mutation.Response == nil {
			continue
		}

		if mutation.Response.Error != nil {
			// Request error is itself an anomaly if baseline succeeded
			anomaly := &models.Anomaly{
				MutationType: mutation.Type,
				Description:  mutation.Description,
				Severity:     "MEDIUM",
				Details:      fmt.Sprintf("Request failed while baseline succeeded: %v", mutation.Response.Error),
			}
			anomalies = append(anomalies, anomaly)
			continue
		}

		// Compare responses
		anomaly := a.compareResponses(baseline, mutation)
		if anomaly != nil {
			anomalies = append(anomalies, anomaly)
		}
	}

	a.logger.Info("Detected %d anomalies", len(anomalies))
	return anomalies
}

// compareResponses compares baseline response with mutation response
func (a *Analyzer) compareResponses(baseline, mutation *models.Mutation) *models.Anomaly {
	baseResp := baseline.Response
	mutResp := mutation.Response

	anomaly := &models.Anomaly{
		MutationType: mutation.Type,
		Description:  mutation.Description,
	}

	hasAnomaly := false

	// 1. Status code change
	if baseResp.StatusCode != mutResp.StatusCode {
		anomaly.StatusChange = true
		anomaly.StatusBefore = baseResp.StatusCode
		anomaly.StatusAfter = mutResp.StatusCode
		hasAnomaly = true

		a.logger.Debug("Status code change detected: %d → %d (%s)", 
			baseResp.StatusCode, mutResp.StatusCode, mutation.Description)
	}

	// 2. Body length significant difference (>10% change or >1000 bytes)
	lengthDiff := mutResp.BodyLength - baseResp.BodyLength
	anomaly.LengthDiff = lengthDiff
	anomaly.LengthBefore = baseResp.BodyLength
	anomaly.LengthAfter = mutResp.BodyLength

	if baseResp.BodyLength > 0 {
		percentChange := math.Abs(float64(lengthDiff)) / float64(baseResp.BodyLength) * 100
		if percentChange > 10 || math.Abs(float64(lengthDiff)) > 1000 {
			hasAnomaly = true
			a.logger.Debug("Significant length change: %d → %d bytes (%.2f%%) (%s)",
				baseResp.BodyLength, mutResp.BodyLength, percentChange, mutation.Description)
		}
	} else if lengthDiff != 0 {
		hasAnomaly = true
		a.logger.Debug("Length change from zero: %d bytes (%s)", 
			mutResp.BodyLength, mutation.Description)
	}

	// 3. Body hash mismatch
	if baseResp.BodyHash != mutResp.BodyHash {
		anomaly.HashMismatch = true
		// Only flag if not already flagged by status or significant length change
		if !anomaly.StatusChange && math.Abs(float64(lengthDiff)) < 100 {
			hasAnomaly = true
			a.logger.Debug("Body hash mismatch with minimal length change (%s)", 
				mutation.Description)
		}
	}

	// 4. Header differences
	headerDiffs := a.compareHeaders(baseResp.Headers, mutResp.Headers)
	if len(headerDiffs) > 0 {
		anomaly.HeaderDiff = headerDiffs
		// Interesting headers that suggest behavioral change
		for _, diff := range headerDiffs {
			if strings.Contains(diff, "Content-Type") || 
			   strings.Contains(diff, "Set-Cookie") ||
			   strings.Contains(diff, "WWW-Authenticate") ||
			   strings.Contains(diff, "X-") {
				hasAnomaly = true
				a.logger.Debug("Significant header change: %s (%s)", 
					diff, mutation.Description)
				break
			}
		}
	}

	// Determine severity
	if hasAnomaly {
		anomaly.Severity = a.calculateSeverity(anomaly)
		anomaly.Details = a.generateDetails(anomaly)
		return anomaly
	}

	return nil
}

// compareHeaders finds differences between two header sets
func (a *Analyzer) compareHeaders(base, mut map[string][]string) []string {
	diffs := []string{}

	// Check for headers in base but not in mutation
	for key := range base {
		if _, exists := mut[key]; !exists {
			diffs = append(diffs, fmt.Sprintf("Missing: %s", key))
		}
	}

	// Check for headers in mutation but not in base
	for key := range mut {
		if _, exists := base[key]; !exists {
			diffs = append(diffs, fmt.Sprintf("Added: %s", key))
		}
	}

	// Check for value changes (only for interesting headers)
	interestingHeaders := []string{"Content-Type", "Set-Cookie", "WWW-Authenticate", "X-Frame-Options"}
	for _, key := range interestingHeaders {
		baseVal, baseExists := base[key]
		mutVal, mutExists := mut[key]

		if baseExists && mutExists {
			if len(baseVal) != len(mutVal) || fmt.Sprint(baseVal) != fmt.Sprint(mutVal) {
				diffs = append(diffs, fmt.Sprintf("Changed: %s", key))
			}
		}
	}

	return diffs
}

// calculateSeverity determines the severity of an anomaly
func (a *Analyzer) calculateSeverity(anomaly *models.Anomaly) string {
	// HIGH: Status code change to error state
	if anomaly.StatusChange {
		if (anomaly.StatusBefore >= 200 && anomaly.StatusBefore < 300) &&
		   (anomaly.StatusAfter >= 500 || anomaly.StatusAfter == 400 || anomaly.StatusAfter == 403) {
			return "HIGH"
		}
		if (anomaly.StatusBefore >= 200 && anomaly.StatusBefore < 300) &&
		   (anomaly.StatusAfter >= 400 && anomaly.StatusAfter < 500) {
			return "MEDIUM"
		}
	}

	// MEDIUM: Significant length change
	if math.Abs(float64(anomaly.LengthDiff)) > 1000 {
		return "MEDIUM"
	}

	// MEDIUM: Important header changes
	for _, diff := range anomaly.HeaderDiff {
		if strings.Contains(diff, "Content-Type") || strings.Contains(diff, "Set-Cookie") {
			return "MEDIUM"
		}
	}

	return "LOW"
}

// generateDetails creates a human-readable description of the anomaly
func (a *Analyzer) generateDetails(anomaly *models.Anomaly) string {
	details := []string{}

	if anomaly.StatusChange {
		details = append(details, fmt.Sprintf(
			"HTTP status changed from %d to %d",
			anomaly.StatusBefore, anomaly.StatusAfter))
	}

	if anomaly.LengthDiff != 0 {
		percentChange := 0.0
		if anomaly.LengthBefore > 0 {
			percentChange = float64(anomaly.LengthDiff) / float64(anomaly.LengthBefore) * 100
		}
		details = append(details, fmt.Sprintf(
			"Response length changed by %d bytes (%.1f%%) from %d to %d",
			anomaly.LengthDiff, percentChange, anomaly.LengthBefore, anomaly.LengthAfter))
	}

	if anomaly.HashMismatch && len(details) == 0 {
		details = append(details, "Response body content differs (hash mismatch)")
	}

	if len(anomaly.HeaderDiff) > 0 {
		details = append(details, fmt.Sprintf(
			"Header differences: %s", strings.Join(anomaly.HeaderDiff, ", ")))
	}

	if len(details) == 0 {
		details = append(details, "Behavioral anomaly detected")
	}

	return strings.Join(details, "; ")
}

// GenerateSummary creates a summary of findings
func (a *Analyzer) GenerateSummary(anomalies []*models.Anomaly) string {
	if len(anomalies) == 0 {
		return "No behavioral anomalies detected. Server responses are consistent across all mutations."
	}

	high := 0
	medium := 0
	low := 0

	for _, anomaly := range anomalies {
		switch anomaly.Severity {
		case "HIGH":
			high++
		case "MEDIUM":
			medium++
		case "LOW":
			low++
		}
	}

	return fmt.Sprintf(
		"Found %d anomalies: %d HIGH, %d MEDIUM, %d LOW severity",
		len(anomalies), high, medium, low)
}
