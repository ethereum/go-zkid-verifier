package main

import (
	"testing"
	"time"
)

func TestEnvDuration(t *testing.T) {
	const def = 10 * time.Minute
	for name, tc := range map[string]struct {
		val  string
		set  bool
		want time.Duration
	}{
		"unset":       {set: false, want: def},
		"empty":       {val: "", set: true, want: def},
		"valid":       {val: "30s", set: true, want: 30 * time.Second},
		"valid hours": {val: "36h", set: true, want: 36 * time.Hour},
		"negative":    {val: "-5m", set: true, want: def},
		"zero":        {val: "0s", set: true, want: def},
		"bare number": {val: "600", set: true, want: def},
		"garbage":     {val: "ten minutes", set: true, want: def},
		"whitespace":  {val: " 5m ", set: true, want: def},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.set {
				t.Setenv("TEST_ENV_DURATION", tc.val)
			}
			if got := envDuration("TEST_ENV_DURATION", def); got != tc.want {
				t.Errorf("envDuration(%q) = %s, want %s", tc.val, got, tc.want)
			}
		})
	}
}
