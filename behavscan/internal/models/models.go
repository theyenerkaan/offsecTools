package models

import (
	"time"
)

// MutationType identifies the type of mutation applied to a request
type MutationType string

const (
	MutationBaseline          MutationType = "BASELINE"
	MutationParamOrdering     MutationType = "PARAM_ORDERING"
	MutationParamCase         MutationType = "PARAM_CASE"
	MutationParamDuplicate    MutationType = "PARAM_DUPLICATE"
	MutationValueType         MutationType = "VALUE_TYPE"
	MutationMethodVariation   MutationType = "METHOD_VARIATION"
	MutationHeaderVariation   MutationType = "HEADER_VARIATION"
	MutationURLEncoding       MutationType = "URL_ENCODING"
)

// Request represents an HTTP request to be executed
type Request struct {
	Method      string
	URL         string
	Headers     map[string]string
	Body        string
	MutationType MutationType
	Description string
}

// Response captures the HTTP response characteristics
type Response struct {
	StatusCode    int
	Headers       map[string][]string
	BodyLength    int
	BodyHash      string
	ResponseTime  time.Duration
	Error         error
}

// Mutation represents a single mutated request and its response
type Mutation struct {
	Type        MutationType
	Description string
	Request     *Request
	Response    *Response
}

// Anomaly represents a detected behavioral difference
type Anomaly struct {
	MutationType    MutationType
	Description     string
	Severity        string // "LOW", "MEDIUM", "HIGH"
	StatusChange    bool
	StatusBefore    int
	StatusAfter     int
	LengthDiff      int
	LengthBefore    int
	LengthAfter     int
	HashMismatch    bool
	HeaderDiff      []string
	Details         string
}

// ScanResult contains all results for a single endpoint scan
type ScanResult struct {
	TargetURL    string
	Timestamp    time.Time
	Baseline     *Mutation
	Mutations    []*Mutation
	Anomalies    []*Anomaly
	TotalRequests int
	Duration     time.Duration
}

// Config holds the scanning configuration
type Config struct {
	URLs           []string
	Concurrency    int
	Timeout        time.Duration
	RetryAttempts  int
	CustomHeaders  map[string]string
	UserAgent      string
	FollowRedirects bool
	OutputFile     string
	LogLevel       string
}

// Logger interface for structured logging
type Logger interface {
	Info(format string, args ...interface{})
	Debug(format string, args ...interface{})
	Error(format string, args ...interface{})
	Warn(format string, args ...interface{})
}
