// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - refuse data source paths that leave the data source's address
package util

import (
	"net/url"
	"strings"
)

// HasDotSegment reports whether a request path has a "." or ".." segment. A data source's URL ends with the
// account id, and the requested path is joined to it, so a ".." segment could point at another account.
// The path is decoded until it stops changing (double encoding), "\" counts as a separator, and a segment's
// ";params" are ignored (some servers read "..;x" as ".."). Dots inside a name (".kibana", "a..b") are fine.
func HasDotSegment(p string) bool {
	for i := 0; i < 10; i++ {
		decoded, err := url.PathUnescape(p)
		if err != nil || decoded == p {
			break
		}
		p = decoded
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for _, segment := range strings.Split(p, "/") {
		if i := strings.IndexByte(segment, ';'); i >= 0 {
			segment = segment[:i]
		}
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// LOGZ.IO GRAFANA CHANGE :: End
