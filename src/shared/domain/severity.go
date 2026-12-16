package domain

import "strings"

// SeverityRank returns an ordered severity rank where CRITICAL < HIGH < MEDIUM < LOW.
// "MODERATE" is normalized to "MEDIUM"; unknown values rank lowest (4).
func SeverityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

// NormalizeSeverity canonicalizes a severity string to CRITICAL, HIGH, MEDIUM, or LOW.
// Returns "" for unrecognized values.
func NormalizeSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM", "MODERATE":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return ""
	}
}

// NormalizeSeverityOrDefault canonicalizes sev, falling back to "HIGH" when unrecognized.
func NormalizeSeverityOrDefault(sev string) string {
	if n := NormalizeSeverity(sev); n != "" {
		return n
	}
	return "HIGH"
}

// MeetsMinSeverity reports whether sev is at least as severe as minSev.
// Unrecognized minSev values default to "HIGH".
func MeetsMinSeverity(sev, minSev string) bool {
	sevRank := SeverityRank(sev)
	if sevRank >= 4 {
		return false
	}
	minRank := SeverityRank(minSev)
	if minRank >= 4 {
		minRank = SeverityRank("HIGH")
	}
	return sevRank <= minRank
}
