package agent

import (
	"testing"

	"tailpaw/internal/tunnel/tunneltest"
)

// TestMain keeps the tests hermetic: an agent links the tunnel, whose
// network stack would otherwise probe the real network. See tunneltest.Main.
func TestMain(m *testing.M) { tunneltest.Main(m) }
