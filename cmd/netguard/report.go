package main

import (
	"regexp"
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

// Parser messages may quote offending tokens. Only their line and column are
// needed for a diagnostic in a CI log.
var sourceCoordinate = regexp.MustCompile(`\b[0-9]+:[0-9]+\b`)

func safePosition(err error) string {
	if loc := sourceCoordinate.FindString(err.Error()); loc != "" {
		return ":" + loc
	}
	return ""
}
