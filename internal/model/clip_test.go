package model

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// A device's message is kept to MaxText bytes, cut at a character boundary. Security audit 2026-12-14.
func TestClipKeepsShortTextAndCutsLongTextCleanly(t *testing.T) {
	if Clip("short") != "short" {
		t.Error("short text changed")
	}
	long := strings.Repeat("é", MaxText) // two bytes each
	got := Clip(long)
	if len(got) > MaxText+len(" … (cut short)") || !strings.HasSuffix(got, "(cut short)") || !utf8.ValidString(got) {
		t.Errorf("clipped to %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}
