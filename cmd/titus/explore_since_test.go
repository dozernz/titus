package main

import (
	"testing"
	"time"
)

func TestParseSinceDate(t *testing.T) {
	for in, want := range map[string]time.Time{
		"2024":       time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		"2024-03":    time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC),
		"2024-03-09": time.Date(2024, 3, 9, 0, 0, 0, 0, time.UTC),
		"":           {},
	} {
		got, err := parseSinceDate(in)
		if err != nil || !got.Equal(want) {
			t.Errorf("parseSinceDate(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := parseSinceDate("last year"); err == nil {
		t.Error("expected an error")
	}
}
