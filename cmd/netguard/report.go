package main

import (
	"strings"
)

// Never print connection details. The file and line locate the literal
// without revealing userinfo, query tokens, database paths or fragments.
func safeLiteral(literal string) string {
	scheme, rest, ok := strings.Cut(literal, "://")
	if !ok {
		return literal
	}
	if strings.ContainsAny(rest, "@?#") || scheme != "http" && scheme != "https" {
		return scheme + "://[redacted]"
	}
	return literal
}
