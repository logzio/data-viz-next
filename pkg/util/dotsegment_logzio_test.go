// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package util

import (
	"strings"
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
		// Review: an invalid escape in another segment must not stop the decoding of this one.
		"resources/%252e%252e/456/api/v1/labels/%25zz",
		"resources/%2e%2e/456/api/v1/labels/%zz",
		"%zz/%2e%2e/456",
		// A decoded segment is split again: "..%2f" decodes to "../".
		"..%2f456",
		"%2e%2e%2f456",
		"%252e%252e%252f456",
		"..%5c456",
		// ";params" hidden by encoding.
		"..%3bx/456",
		// Still changing after the decode limit: refused (fail closed).
		nestedEncode("..", 12),
		// Within the limit: decoded to ".." and refused.
		nestedEncode("..", 5),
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
		// A literal "%" (invalid escape) is fine: it stays as it is.
		"api/v1/label/job/values/100%",
		"label%value",
		"%zz",
		"%25zz",
		// ".." with other text in the same segment is a name, not a dot segment.
		"%2e%2e%zz",
		"..%zz",
		"a%2fb",
	}
	for _, p := range allowed {
		require.False(t, HasDotSegment(p), "should be allowed: %q", p)
	}
}

// nestedEncode encodes s, then encodes the result again (rounds-1 more times): "." becomes "%2e", "%252e", ...
func nestedEncode(s string, rounds int) string {
	s = strings.ReplaceAll(s, ".", "%2e")
	for i := 1; i < rounds; i++ {
		s = strings.ReplaceAll(s, "%", "%25")
	}
	return s
}

// LOGZ.IO GRAFANA CHANGE :: End
