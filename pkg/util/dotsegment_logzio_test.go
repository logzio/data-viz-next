// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package util

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHasDotSegment(t *testing.T) {
	refused := []string{
		"..",
		".",
		"../456/api/v1/query",
		"123/../456/api/v1/query",
		"/api/datasources/uid/u/resources/../456/api/v1/query",
		"./api/v1/query",
		"api/v1/..",
		"%2e%2e/456",
		"%2E%2E/456",
		"123%2f..%2f456",
		"%252e%252e/456",
		"%25252e%25252e/456",
		`123\..\456`,
		"123%5c..%5c456",
		"..;x/456",
		"123/..;jsessionid=1/456",
		"/./api",
	}
	for _, p := range refused {
		require.True(t, HasDotSegment(p), "should be refused: %q", p)
	}

	allowed := []string{
		"",
		"/",
		"api/v1/query",
		"api/v1/label/__name__/values",
		"123/_mapping",
		".kibana/_mapping",
		"logs-2026.12.31/_mapping",
		"a..b",
		"...",
		"_msearch",
		"api/v1/query%20x",
	}
	for _, p := range allowed {
		require.False(t, HasDotSegment(p), "should be allowed: %q", p)
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
