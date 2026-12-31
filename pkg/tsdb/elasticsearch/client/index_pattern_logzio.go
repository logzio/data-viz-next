// LOGZ.IO GRAFANA CHANGE :: APPZ-4201 - permit _mapping only for the index of the data source
package es

import (
	"regexp"
	"strings"
)

// Date tokens of an index pattern match only letters and digits. This keeps
// separators such as "/", ",", "*" and ".." out of a matching index name.
const indexDatePartRegex = "[0-9A-Za-z]+"

// IndexMatchesPattern reports whether index is a name that the index pattern of a
// data source can produce. Without an interval the index must equal the pattern.
// With an interval, the literal parts ("[...]") must match exactly and each date
// token must match letters and digits only.
func IndexMatchesPattern(interval, pattern, index string) bool {
	if index == "" || pattern == "" {
		return false
	}
	if interval == noInterval {
		return index == pattern
	}

	re, err := indexPatternToRegex(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(index)
}

func indexPatternToRegex(pattern string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString("^")

	rest := pattern
	for rest != "" {
		start := strings.Index(rest, "[")
		if start == -1 {
			sb.WriteString(datePartToRegex(rest))
			break
		}
		sb.WriteString(datePartToRegex(rest[:start]))

		end := strings.Index(rest[start:], "]")
		if end == -1 {
			// Unclosed bracket: treat the remainder as literal text.
			sb.WriteString(regexp.QuoteMeta(rest[start+1:]))
			break
		}
		sb.WriteString(regexp.QuoteMeta(rest[start+1 : start+end]))
		rest = rest[start+end+1:]
	}

	sb.WriteString("$")
	return regexp.Compile(sb.String())
}

func datePartToRegex(part string) string {
	if part == "" {
		return ""
	}
	var sb strings.Builder
	last := 0
	for _, loc := range datePatternRegex.FindAllStringIndex(part, -1) {
		sb.WriteString(regexp.QuoteMeta(part[last:loc[0]]))
		sb.WriteString(indexDatePartRegex)
		last = loc[1]
	}
	sb.WriteString(regexp.QuoteMeta(part[last:]))
	return sb.String()
}

// LOGZ.IO GRAFANA CHANGE :: End
