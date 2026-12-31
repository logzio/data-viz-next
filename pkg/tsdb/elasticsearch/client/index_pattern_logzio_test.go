// LOGZ.IO GRAFANA CHANGE :: APPZ-4201 - permit _mapping only for the index of the data source
package es

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIndexMatchesPattern(t *testing.T) {
	tt := []struct {
		name     string
		interval string
		pattern  string
		index    string
		expected bool
	}{
		{name: "no interval, same index", pattern: "123", index: "123", expected: true},
		{name: "no interval, other index", pattern: "123", index: "456", expected: false},
		{name: "no interval, prefix of index", pattern: "123", index: "1234", expected: false},
		{name: "no interval, wildcard", pattern: "123", index: "*", expected: false},
		{name: "no interval, comma list configured", pattern: "123,456", index: "123,456", expected: true},
		{name: "no interval, comma list not configured", pattern: "123", index: "123,456", expected: false},
		{name: "empty index", pattern: "123", index: "", expected: false},
		{name: "empty pattern", pattern: "", index: "123", expected: false},
		{name: "daily, matching date", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "logs-2026.12.28", expected: true},
		{name: "daily, other prefix", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "other-2026.12.28", expected: false},
		{name: "daily, prefix only", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "logs-", expected: false},
		{name: "daily, wildcard in date", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "logs-*", expected: false},
		{name: "daily, comma in date", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "logs-2026.12.28,other-2026.12.28", expected: false},
		{name: "daily, slash in date", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "logs-2026.12.28/../456", expected: false},
		{name: "daily, literal dot is not a wildcard", interval: "Daily", pattern: "[logs-]YYYY.MM.DD", index: "logs-2026x12x28", expected: false},
		{name: "hourly, date first", interval: "Hourly", pattern: "YYYY.MM.DD.HH[-logs]", index: "2026.12.28.10-logs", expected: true},
		{name: "weekly", interval: "Weekly", pattern: "[logs-]GGGG.WW", index: "logs-2026.52", expected: true},
		{name: "monthly, suffix", interval: "Monthly", pattern: "[logs-]YYYY.MM[-x]", index: "logs-2026.12-x", expected: true},
		{name: "monthly, wrong suffix", interval: "Monthly", pattern: "[logs-]YYYY.MM[-x]", index: "logs-2026.12-y", expected: false},
	}

	for _, test := range tt {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.expected, IndexMatchesPattern(test.interval, test.pattern, test.index))
		})
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
