package cli

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	"github.com/spf13/pflag"
)

// bareSeconds is a length of time as a number of seconds and nothing else:
// "1", "0.5", "30". Not "1e3", which is a number to strconv and a puzzle to
// everyone else.
var bareSeconds = regexp.MustCompile(`^[+-]?(?:\d+\.?\d*|\.\d+)$`)

// durationFlag registers a flag that names a length of time: with a unit,
// as Go spells one ("1s", "250ms", "2m"), or as a bare number of seconds.
// The protocol and the MCP tools count seconds, and so does whoever types
// `tailpaw exec dev cmd --wait 1`: that must not fail for the want of an
// "s".
func durationFlag(f *pflag.FlagSet, p *time.Duration, name string, value time.Duration, usage string) {
	*p = value
	f.Var(&durationValue{p}, name, usage)
}

// durationValue is pflag's durationValue with a bare number meaning
// seconds.
type durationValue struct{ p *time.Duration }

func (d *durationValue) String() string { return time.Duration(*d.p).String() }

// Set reads a length of time. It is never negative: no flag means anything
// by one, and `exec --wait` used to read a negative wait as "at once".
func (d *durationValue) Set(s string) error {
	if bareSeconds.MatchString(s) {
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			if n < 0 {
				return fmt.Errorf("%q: a length of time is not negative; want a number of seconds, such as 1 or 0.5", s)
			}
			*d.p = secondsToDuration(n)
			return nil
		}
	} else if v, err := time.ParseDuration(s); err == nil {
		if v < 0 {
			return fmt.Errorf("%q: a length of time is not negative; want a time with a unit, such as 250ms", s)
		}
		*d.p = v
		return nil
	}
	return fmt.Errorf("%q: want a number of seconds, such as 1 or 0.5, or a time with a unit, such as 250ms", s)
}

// secondsToDuration is n seconds as a duration. A number too large for one
// is the longest there is. Overflowed instead, it came out negative, which
// no flag means anything by, and some read as "at once".
func secondsToDuration(n float64) time.Duration {
	if n >= float64(math.MaxInt64)/float64(time.Second) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(n * float64(time.Second))
}

func (d *durationValue) Type() string { return "duration" }
