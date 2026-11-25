// Package testenv keeps what tests start out of the user's own setup.
//
// Import it for what it does when it is linked in, from a test file of every
// package whose tests start a shell, a terminal above all:
//
//	import _ "tailpaw/internal/testenv"
//
// A terminal's shell keeps a history, by default in a file of the user's
// own, and it was the user's history that tests typing into a shell ended
// in: lines such as `echo tailpaw-shell-up` among what the user typed
// themselves. It has nothing to be called for, so that no package has to
// remember to; a test binary started again as a program under test, an
// agent started by `tailpaw agent start`, inherits what was set here.
//
// On Windows there is nothing for it to do: a PowerShell started by
// shellrun.Interactive keeps no history of its own (see there), tests' or
// anyone's.
package testenv

func init() { shells() }
