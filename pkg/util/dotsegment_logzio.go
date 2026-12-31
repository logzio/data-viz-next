// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package util

import (
	"strings"
)

// maxDotSegmentDecodeDepth bounds the decoding of nested escapes (%252e...). A segment that still changes
// after this many rounds is refused: no real path is encoded that many times.
const maxDotSegmentDecodeDepth = 10

// HasDotSegment reports whether a request path has a "." or ".." segment. A data source's URL ends with the
// account id, and the requested path is joined to it, so a ".." segment could point at another account.
//
// Each segment is checked on its own and decoded until it stops changing (double encoding), so an invalid
// escape in one segment cannot stop the decoding of another. Decoding is lenient: valid %XX escapes are
// decoded and invalid ones kept, so a literal "%" (for example in a label value) is fine. A decoded segment is
// split again, as "..%2f" decodes to "../". "/" and "\" are separators, and a segment's ";params" are ignored
// (some servers read "..;x" as ".."). Dots inside a name (".kibana", "a..b") are fine.
func HasDotSegment(p string) bool {
	return hasDotSegment(p, 0)
}

func hasDotSegment(p string, depth int) bool {
	for _, segment := range splitPathSegments(p) {
		name := segment
		if i := strings.IndexByte(name, ';'); i >= 0 {
			name = name[:i]
		}
		if name == "." || name == ".." {
			return true
		}
		decoded := lenientPathUnescape(segment)
		if decoded == segment {
			continue
		}
		if depth >= maxDotSegmentDecodeDepth || hasDotSegment(decoded, depth+1) {
			return true
		}
	}
	return false
}

func splitPathSegments(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
}

// lenientPathUnescape decodes the valid %XX escapes of s and keeps every other byte as it is.
func lenientPathUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
