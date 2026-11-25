// Package qr draws a QR code with terminal characters, for a pairing
// string a phone or another computer is to scan straight off the device's
// screen.
package qr

import (
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// Terminal draws text as a QR code, one line of string per two rows of
// modules: each character is a block that is full, or dark on top, or
// dark at the bottom. That keeps the square square in a terminal, whose
// characters are about twice as tall as they are wide, at half the
// height of one character per module. The code has a quiet zone of two
// modules around it, which scanners expect.
func Terminal(text string) (string, error) {
	code, err := qrcode.New(text, qrcode.Low)
	if err != nil {
		return "", fmt.Errorf("qr: %w", err)
	}
	bm := code.Bitmap()
	const quiet = 2
	side := len(bm) + 2*quiet
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < len(bm) && y < len(bm) && bm[y][x]
	}
	var b strings.Builder
	for y := 0; y < side; y += 2 {
		for x := 0; x < side; x++ {
			switch top, bottom := dark(x, y), dark(x, y+1); {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}
