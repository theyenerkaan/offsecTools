package httpclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/offsec/behavscan/internal/models"
)

// Client wraps http.Client with additional functionality for behavioral scanning
type Client struct {
	httpClient *http.Client
	logger     models.Logger
	retries    int
}

// NewClient creates a new HTTP client with sensible defaults
func NewClient(timeout time.Duration, followRedirects bool, retries int, logger models.Logger) *Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // For pentesting purposes
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
	}

	var checkRedirect func(req *http.Request, via []*http.Request) error
	if !followRedirects {
		checkRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	return &Client{
		httpClient: &http.Client{
			Timeout:       timeout,
			Transport:     transport,
			CheckRedirect: checkRedirect,
		},
		logger:  logger,
		retries: retries,
	}
}

// Execute sends an HTTP request and captures the response characteristics
func (c *Client) Execute(ctx context.Context, req *models.Request) *models.Response {
	start := time.Now()

	var lastErr error
	var resp *models.Response

	// Retry logic
	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 {
			c.logger.Debug("Retry attempt %d for %s %s", attempt, req.Method, req.URL)
			// Exponential backoff
			backoff := time.Duration(attempt) * time.Second
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return &models.Response{Error: ctx.Err()}
			}
		}

		resp, lastErr = c.executeOnce(ctx, req)
		if lastErr == nil && resp.Error == nil {
			resp.ResponseTime = time.Since(start)
			return resp
		}

		if lastErr != nil {
			c.logger.Debug("Request failed: %v", lastErr)
		}
	}

	// All retries exhausted
	if resp == nil {
		resp = &models.Response{}
	}
	if lastErr != nil {
		resp.Error = fmt.Errorf("all retry attempts failed: %w", lastErr)
	}
	resp.ResponseTime = time.Since(start)
	return resp
}

// executeOnce performs a single HTTP request
func (c *Client) executeOnce(ctx context.Context, req *models.Request) (*models.Response, error) {
	// Create HTTP request
	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set headers
	for key, value := range req.Headers {
		httpReq.Header.Set(key, value)
	}

	// If POST request and no Content-Type, set default
	if req.Method == "POST" && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	// Execute request
	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer httpResp.Body.Close()

	// Read response body
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	// Calculate hash
	hash := sha256.Sum256(body)
	hashStr := fmt.Sprintf("%x", hash)

	// Build response object
	response := &models.Response{
		StatusCode: httpResp.StatusCode,
		Headers:    httpResp.Header,
		BodyLength: len(body),
		BodyHash:   hashStr,
		Error:      nil,
	}

	return response, nil
}

// ExecuteBatch executes multiple requests concurrently with rate limiting
func (c *Client) ExecuteBatch(ctx context.Context, requests []*models.Request, concurrency int) []*models.Mutation {
	results := make([]*models.Mutation, len(requests))
	semaphore := make(chan struct{}, concurrency)

	for i, req := range requests {
		// Check context cancellation
		select {
		case <-ctx.Done():
			c.logger.Warn("Batch execution cancelled")
			return results
		default:
		}

		semaphore <- struct{}{} // Acquire

		go func(index int, request *models.Request) {
			defer func() { <-semaphore }() // Release

			c.logger.Debug("Executing mutation: %s - %s", request.MutationType, request.Description)
			resp := c.Execute(ctx, request)

			results[index] = &models.Mutation{
				Type:        request.MutationType,
				Description: request.Description,
				Request:     request,
				Response:    resp,
			}
		}(i, req)
	}

	// Wait for all goroutines to complete
	for i := 0; i < cap(semaphore); i++ {
		semaphore <- struct{}{}
	}

	return results
}
