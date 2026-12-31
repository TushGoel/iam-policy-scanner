package report

import (
	"reflect"
	"strings"
	"testing"
)

func TestWrapBreaksOnSpace(t *testing.T) {
	s := `Resource "*" applies permissions to all resources — scope to specific ARNs`
	got := wrap(s, 65)
	if !strings.Contains(got, "\n") {
		t.Fatalf("expected a line break, got %q", got)
	}
	if !reflect.DeepEqual(strings.Fields(got), strings.Fields(s)) {
		t.Errorf("wrap split a word: %q", got)
	}
}

func TestWrapShortStringUnchanged(t *testing.T) {
	if got := wrap("short detail", 65); got != "short detail" {
		t.Errorf("got %q", got)
	}
}
