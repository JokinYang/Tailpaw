// Package agentinstall installs the Tailpaw agent on a device so that it
// starts by itself and other devices can reach it on the LAN: autostart,
// firewall rules, and the diagnosis of both.
//
// The agent runs in one of two modes. User mode, the default, runs it in
// the logged-in user's session and starts it at login: debugging software
// with a user interface needs that session and the user's environment, and
// the mode needs no administrator. Service mode registers a system service
// for unattended machines; on Windows a service runs in session 0, which
// has no desktop and a different environment.
//
// Nothing here touches the system directly. Every command goes through a
// Runner, every platform fact through injectable probes, and the registry,
// the service manager and the file system through small interfaces. That
// is what keeps the tests free of real system calls, on either platform. A
// dry run (Options.DryRun) lists everything that would be done and does
// none of it.
package agentinstall
