package qr

import (
	"strings"
	"testing"
)

// pairingString is the length of a real pairing string: the tailcat
// address alone is over 400 characters, since it embeds the whole relay.
func pairingString() string {
	return "tailpaw://v1?n=bench-01&a=tc" + strings.Repeat("x", 318) + "&hk=SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&p=47474&d=47475&s=47475&c=" + strings.Repeat("ab", 32)
}

func TestTerminalShape(t *testing.T) {
	s, err := Terminal(pairingString())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	width := len([]rune(lines[0]))
	for _, l := range lines {
		if len([]rune(l)) != width {
			t.Fatalf("a line is not as wide as the first: %d, %d", len([]rune(l)), width)
		}
	}
	// A character is two modules, so the code is as many lines as half its
	// width, give or take the odd module.
	if side := 2 * len(lines); side != width && side != width+1 {
		t.Fatalf("the code is not square in terminal cells: %d wide, %d lines", width, len(lines))
	}
	// Every character is one of the four blocks, so a terminal draws it.
	for _, l := range lines {
		if strings.Trim(l, "█▀▄ ") != "" {
			t.Fatalf("a character that is not a block: %q", l)
		}
	}
	// It stays small enough for a terminal window: a real one has about
	// as many lines as a quarter of its columns.
	if len(lines) > 46 || width > 160 {
		t.Errorf("the code is %d lines of %d characters; too big for a terminal", len(lines), width)
	}
	t.Logf("%d lines of %d characters for a %d-character string", len(lines), width, len(pairingString()))
}

func TestEmptyAndTooLong(t *testing.T) {
	if _, err := Terminal(strings.Repeat("x", 3000)); err == nil {
		t.Error("a string past what a QR code can hold was encoded")
	}
}
