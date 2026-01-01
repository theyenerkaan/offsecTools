package engine

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/offsec/behavscan/internal/models"
)

// MutationGenerator generates all mutation variants for a given request
type MutationGenerator struct {
	logger models.Logger
}

// NewMutationGenerator creates a new mutation generator
func NewMutationGenerator(logger models.Logger) *MutationGenerator {
	return &MutationGenerator{logger: logger}
}

// GenerateBaseline creates the baseline request
func (mg *MutationGenerator) GenerateBaseline(targetURL string, headers map[string]string) (*models.Request, error) {
	if headers == nil {
		headers = make(map[string]string)
	}

	if _, exists := headers["User-Agent"]; !exists {
		headers["User-Agent"] = "BehavScan/1.0"
	}

	return &models.Request{
		Method:      "GET",
		URL:         targetURL,
		Headers:     headers,
		MutationType: models.MutationBaseline,
		Description: "Baseline request - no mutations applied",
	}, nil
}

// GenerateAll creates all mutation variants for the target URL
func (mg *MutationGenerator) GenerateAll(targetURL string, baseHeaders map[string]string) ([]*models.Request, error) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}

	mutations := []*models.Request{}

	if len(parsedURL.Query()) > 1 {
		mutations = append(mutations, mg.mutateParamOrdering(parsedURL, baseHeaders)...)
	}

	if len(parsedURL.Query()) > 0 {
		mutations = append(mutations, mg.mutateParamCase(parsedURL, baseHeaders)...)
		mutations = append(mutations, mg.mutateParamDuplicate(parsedURL, baseHeaders)...)
		mutations = append(mutations, mg.mutateValueType(parsedURL, baseHeaders)...)
	}

	mutations = append(mutations, mg.mutateMethod(parsedURL, baseHeaders)...)
	mutations = append(mutations, mg.mutateHeaders(parsedURL, baseHeaders)...)

	if len(parsedURL.Query()) > 0 {
		mutations = append(mutations, mg.mutateEncoding(parsedURL, baseHeaders)...)
	}

	mg.logger.Info("Generated %d mutations for %s", len(mutations), targetURL)
	return mutations, nil
}

func (mg *MutationGenerator) mutateParamOrdering(parsedURL *url.URL, headers map[string]string) []*models.Request {
	query := parsedURL.Query()
	if len(query) <= 1 {
		return nil
	}

	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}

	for i, j := 0, len(keys)-1; i < j; i, j = i+1, j-1 {
		keys[i], keys[j] = keys[j], keys[i]
	}

	newQuery := url.Values{}
	for _, key := range keys {
		newQuery[key] = query[key]
	}

	mutatedURL := *parsedURL
	mutatedURL.RawQuery = newQuery.Encode()

	return []*models.Request{{
		Method:      "GET",
		URL:         mutatedURL.String(),
		Headers:     copyHeaders(headers),
		MutationType: models.MutationParamOrdering,
		Description: fmt.Sprintf("Reversed parameter order: %s", strings.Join(keys, "&")),
	}}
}

func (mg *MutationGenerator) mutateParamCase(parsedURL *url.URL, headers map[string]string) []*models.Request {
	query := parsedURL.Query()
	mutations := []*models.Request{}

	for key := range query {
		upperQuery := url.Values{}
		for k, v := range query {
			if k == key {
				upperQuery[strings.ToUpper(k)] = v
			} else {
				upperQuery[k] = v
			}
		}

		mutatedURL := *parsedURL
		mutatedURL.RawQuery = upperQuery.Encode()

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationParamCase,
			Description: fmt.Sprintf("Parameter '%s' → '%s' (uppercase)", key, strings.ToUpper(key)),
		})

		titleQuery := url.Values{}
		for k, v := range query {
			if k == key {
				titleQuery[strings.Title(strings.ToLower(k))] = v
			} else {
				titleQuery[k] = v
			}
		}

		mutatedURL = *parsedURL
		mutatedURL.RawQuery = titleQuery.Encode()

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationParamCase,
			Description: fmt.Sprintf("Parameter '%s' → '%s' (title case)", key, strings.Title(strings.ToLower(key))),
		})
	}

	return mutations
}

func (mg *MutationGenerator) mutateParamDuplicate(parsedURL *url.URL, headers map[string]string) []*models.Request {
	query := parsedURL.Query()
	mutations := []*models.Request{}

	for key, values := range query {
		if len(values) == 0 {
			continue
		}

		dupQuery := url.Values{}
		for k, v := range query {
			dupQuery[k] = v
		}

		dupQuery.Add(key, values[0]+"_dup")

		mutatedURL := *parsedURL
		mutatedURL.RawQuery = dupQuery.Encode()

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationParamDuplicate,
			Description: fmt.Sprintf("Duplicated parameter '%s'", key),
		})
	}

	return mutations
}

func (mg *MutationGenerator) mutateValueType(parsedURL *url.URL, headers map[string]string) []*models.Request {
	query := parsedURL.Query()
	mutations := []*models.Request{}

	for key, values := range query {
		if len(values) == 0 {
			continue
		}

		originalValue := values[0]

		emptyQuery := url.Values{}
		for k, v := range query {
			if k == key {
				emptyQuery[k] = []string{""}
			} else {
				emptyQuery[k] = v
			}
		}

		mutatedURL := *parsedURL
		mutatedURL.RawQuery = emptyQuery.Encode()

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationValueType,
			Description: fmt.Sprintf("Parameter '%s': '%s' → '' (empty)", key, originalValue),
		})

		specialQuery := url.Values{}
		for k, v := range query {
			if k == key {
				specialQuery[k] = []string{"<script>alert(1)</script>"}
			} else {
				specialQuery[k] = v
			}
		}

		mutatedURL = *parsedURL
		mutatedURL.RawQuery = specialQuery.Encode()

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationValueType,
			Description: fmt.Sprintf("Parameter '%s': special chars test", key),
		})

		arrayQuery := url.Values{}
		for k, v := range query {
			if k == key {
				arrayQuery[k+"[]"] = v
			} else {
				arrayQuery[k] = v
			}
		}

		mutatedURL = *parsedURL
		mutatedURL.RawQuery = arrayQuery.Encode()

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationValueType,
			Description: fmt.Sprintf("Parameter '%s' → '%s[]' (array notation)", key, key),
		})
	}

	return mutations
}

func (mg *MutationGenerator) mutateMethod(parsedURL *url.URL, headers map[string]string) []*models.Request {
	query := parsedURL.Query()
	if len(query) == 0 {
		return nil
	}

	baseURL := *parsedURL
	baseURL.RawQuery = ""

	postHeaders := copyHeaders(headers)
	postHeaders["Content-Type"] = "application/x-www-form-urlencoded"

	return []*models.Request{{
		Method:      "POST",
		URL:         baseURL.String(),
		Headers:     postHeaders,
		Body:        parsedURL.RawQuery,
		MutationType: models.MutationMethodVariation,
		Description: "GET → POST (params in body)",
	}}
}

func (mg *MutationGenerator) mutateHeaders(parsedURL *url.URL, headers map[string]string) []*models.Request {
	mutations := []*models.Request{}

	uaHeaders := copyHeaders(headers)
	uaHeaders["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

	mutations = append(mutations, &models.Request{
		Method:      "GET",
		URL:         parsedURL.String(),
		Headers:     uaHeaders,
		MutationType: models.MutationHeaderVariation,
		Description: "Modified User-Agent header",
	})

	xffHeaders := copyHeaders(headers)
	xffHeaders["X-Forwarded-For"] = "127.0.0.1"

	mutations = append(mutations, &models.Request{
		Method:      "GET",
		URL:         parsedURL.String(),
		Headers:     xffHeaders,
		MutationType: models.MutationHeaderVariation,
		Description: "Added X-Forwarded-For: 127.0.0.1",
	})

	noUAHeaders := copyHeaders(headers)
	delete(noUAHeaders, "User-Agent")

	mutations = append(mutations, &models.Request{
		Method:      "GET",
		URL:         parsedURL.String(),
		Headers:     noUAHeaders,
		MutationType: models.MutationHeaderVariation,
		Description: "Removed User-Agent header",
	})

	return mutations
}

func (mg *MutationGenerator) mutateEncoding(parsedURL *url.URL, headers map[string]string) []*models.Request {
	query := parsedURL.Query()
	mutations := []*models.Request{}

	for key, values := range query {
		if len(values) == 0 {
			continue
		}

		doubleQuery := url.Values{}
		for k, v := range query {
			if k == key {
				encoded := url.QueryEscape(url.QueryEscape(v[0]))
				doubleQuery[k] = []string{encoded}
			} else {
				doubleQuery[k] = v
			}
		}

		queryStr := ""
		for k, v := range doubleQuery {
			if queryStr != "" {
				queryStr += "&"
			}
			queryStr += k + "=" + v[0]
		}

		mutatedURL := *parsedURL
		mutatedURL.RawQuery = queryStr

		mutations = append(mutations, &models.Request{
			Method:      "GET",
			URL:         mutatedURL.String(),
			Headers:     copyHeaders(headers),
			MutationType: models.MutationURLEncoding,
			Description: fmt.Sprintf("Double URL-encoded parameter '%s'", key),
		})
	}

	return mutations
}

func copyHeaders(headers map[string]string) map[string]string {
	if headers == nil {
		return make(map[string]string)
	}

	copied := make(map[string]string, len(headers))
	for k, v := range headers {
		copied[k] = v
	}
	return copied
}
