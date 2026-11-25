package tunnel

import (
	"testing"

	"tailpaw/internal/tunnel/tunneltest"
)

// TestMain keeps the tests hermetic; see tunneltest.Main.
func TestMain(m *testing.M) { tunneltest.Main(m) }
