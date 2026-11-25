package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func TestDurationFlag(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"0": 0, "1": time.Second, "30": 30 * time.Second, "0.5": 500 * time.Millisecond, ".25": 250 * time.Millisecond, "1.5": 1500 * time.Millisecond,
		"250ms": 250 * time.Millisecond, "1s": time.Second, "2m": 2 * time.Minute, "1h30m": 90 * time.Minute,
		// A number too large for a duration is the longest there is.
		// Overflowed, it came out negative.
		"9223372036":   9223372036 * time.Second, // the most whole seconds that fit
		"9223372037":   1<<63 - 1,
		"100000000000": 1<<63 - 1,
	} {
		var d time.Duration
		if err := (&durationValue{&d}).Set(in); err != nil || d != want {
			t.Errorf("--wait %s = %v, %v; want %v", in, d, err, want)
		}
	}
	// A negative length is refused, and says so. No flag means anything
	// by one, and `exec --wait` used to read one as "at once".
	for _, in := range []string{"-1", "-0.5", "-1s", "-250ms"} {
		var d time.Duration
		if err := (&durationValue{&d}).Set(in); err == nil || !strings.Contains(err.Error(), "not negative") || d != 0 {
			t.Errorf("--wait %q = %v, %v; want it refused", in, d, err)
		}
	}
	for _, in := range []string{"", "s", "1e3", "NaN", "Inf", "abc", "1 s", "1s5"} {
		var d time.Duration
		if err := (&durationValue{&d}).Set(in); err == nil || !strings.Contains(err.Error(), "number of seconds") {
			t.Errorf("--wait %q = %v, %v; want it refused, and to say what is wanted", in, d, err)
		}
	}

	// Through a flag set, as a command line gives it, with the default
	// shown in the help.
	var wait time.Duration
	fs := pflag.NewFlagSet("exec", pflag.ContinueOnError)
	durationFlag(fs, &wait, "wait", 10*time.Second, "how long to wait")
	if err := fs.Parse([]string{"--wait", "1", "bench-01"}); err != nil || wait != time.Second || fs.NArg() != 1 {
		t.Errorf("Parse(--wait 1) = %v, %v, %d left", wait, err, fs.NArg())
	}
	if err := fs.Parse([]string{"--wait=250ms"}); err != nil || wait != 250*time.Millisecond {
		t.Errorf("Parse(--wait=250ms) = %v, %v", wait, err)
	}
	if def := fs.Lookup("wait").DefValue; def != "10s" {
		t.Errorf("the default shown in the help is %q, want 10s", def)
	}
}
