// Package winsvc runs the agent as a Windows service.
//
// A process that the service manager starts has to introduce itself to the
// manager and keep it told: say that it is starting, then that it runs, and
// answer when it is asked to stop. A process that does not is given up half
// a minute on. The manager then lists the service as stopped while the
// process goes on running, `sc stop` and the Services window reach nothing,
// and an installer that waits for the service to report that it runs waits
// in vain, as `tailpaw agent install --mode service` does.
//
// It says that it runs only once the agent serves. Said earlier, a service
// whose agent dies on its first port would be listed as running for the
// instant the installer looks, and the installer would call the install a
// success.
//
// The agent was such a process. Service mode had only ever been tried
// against a stand-in for the manager, which has no way to notice: nothing
// in the tests asked whether the agent would talk to the real one. Run is
// what makes it.
//
// The rest is the agent's as it is for a person at a keyboard, or for the
// Run key's start at login: neither has the manager to talk to, and
// InService says so.
package winsvc
