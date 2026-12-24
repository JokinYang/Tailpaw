#!/usr/bin/env bash
# Runs a Tailpaw binary end to end on this machine, both roles at once: an
# agent on the loopback interface, paired with and used from the same
# command line. It is for checking a release build on a machine that has
# nothing else on it, so it needs nothing but the binary: no Go, no ssh
# client, no network beyond the loopback interface.
#
#   scripts/smoke.sh <tailpaw binary> [--mcp]
#
# With --mcp, and python3 on the machine, the MCP server is driven over its
# stdio as well (scripts/mcp-smoke.py): every tool, on the same device.
#
# Linux and macOS. Every check prints PASS or FAIL; the exit status says
# whether any failed. Nothing is left behind: the agent is stopped and the
# scratch directory removed, whatever happens.
set -u

[ $# -ge 1 ] && [ -x "$1" ] || { echo "usage: $0 <tailpaw binary> [--mcp]" >&2; exit 2; }
bin="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
shift
mcp=no
[ "${1:-}" = "--mcp" ] && mcp=yes
here="$(cd "$(dirname "$0")" && pwd)"

home="$(mktemp -d "${TMPDIR:-/tmp}/tailpaw-smoke.XXXXXX")"
export TAILPAW_HOME="$home"
A="$home/agent"
T="$bin"
agent_pid=""
passed=0
failed=0

cleanup() {
	[ -n "$agent_pid" ] && kill "$agent_pid" 2>/dev/null
	[ -n "$agent_pid" ] && wait "$agent_pid" 2>/dev/null
	rm -rf "$home"
}
trap cleanup EXIT

check() { # check <name> <ok: yes|no> <detail>
	if [ "$2" = yes ]; then
		passed=$((passed + 1))
		echo "PASS  $1${3:+  ($3)}"
	else
		failed=$((failed + 1))
		echo "FAIL  $1${3:+  -> $3}"
	fi
}
echo "binary: $T ($("$T" version 2>&1))"

# macOS has no setsid; its perl does the same.
own_session=setsid
command -v setsid >/dev/null || own_session="perl -MPOSIX -e POSIX::setsid();exec(@ARGV)"

# The agent, on the loopback interface only, with no public relay: nothing
# here leaves the machine. Discovery answers on its usual port, the one a
# client started as its own process looks at; the other two are free ports
# the client learns from the discovery answer.
$own_session "$T" agent run --data-dir "$A" --name smoke-bench --bind 127.0.0.1 \
	--ssh-port 0 --relay-port 0 --no-wan >"$home/agent.log" 2>&1 &
agent_pid=$!
for _ in $(seq 1 100); do
	[ -f "$A/control.json" ] && break
	kill -0 "$agent_pid" 2>/dev/null || break # it gave up: say why now, not ten seconds on
	sleep 0.1
done
if [ ! -f "$A/control.json" ]; then
	echo "the agent did not come up:" >&2
	cat "$home/agent.log" >&2
	# Discovery answers on its usual port, which only one program on a
	# machine can have: another agent here, a real one, has it.
	if grep -qiE 'address already in use|Only one usage of each socket address|只允许使用一次|EADDRINUSE' "$home/agent.log"; then
		cat >&2 <<'EOT'
Another program has one of this agent's ports, most likely the UDP port 47474
that discovery answers on. Is a tailpaw agent running on this machine? Stop it
for the smoke (`tailpaw agent stop`), or run the smoke on a machine of its own.
EOT
	fi
	exit 1
fi

code="$("$T" agent pair --yes --json --data-dir "$A" | sed -n 's/.*"code": *"\([0-9]*\)".*/\1/p')"
"$T" add --lan --offline --device smoke-bench --code "$code" --name smoke-client >"$home/add.log" 2>&1
check "discovered and paired over the LAN" "$(grep -q 'answers over lan-direct' "$home/add.log" && echo yes || echo no)" "$(tail -1 "$home/add.log")"

check "ping" "$("$T" ping --offline >/dev/null 2>&1 && echo yes || echo no)" "$("$T" ping --offline 2>&1)"
check "device_info" "$("$T" info --offline 2>/dev/null | grep -q 'smoke-bench: ' && echo yes || echo no)" "$("$T" info --offline 2>&1 | head -1)"

out="$("$T" --json --offline exec smoke-bench -- 'echo smoke-$(id -un); exit 3' 2>&1)"
check "exec: output and exit status" "$(echo "$out" | grep -q 'smoke-' && echo "$out" | grep -q '"exit_code": 3' && echo yes || echo no)"

out="$("$T" --json --offline exec --wait 1 smoke-bench -- 'echo start; sleep 4; echo done-after-4s' 2>&1)"
id="$(echo "$out" | sed -n 's/.*"task_id": *"\([^"]*\)".*/\1/p' | head -1)"
check "exec --wait 1 hands the command off" "$(echo "$out" | grep -q '"handoff": true' && [ -n "$id" ] && echo yes || echo no)"
check "handed off once, not started twice" "$([ "$("$T" --offline tasks 2>/dev/null | grep -c 'sleep 4')" = 1 ] && echo yes || echo no)"
check "output --follow reaches the end" "$("$T" --offline output smoke-bench "$id" --follow 2>/dev/null | grep -q done-after-4s && echo yes || echo no)"

id="$("$T" --json --offline start --stdin smoke-bench -- 'cat' </dev/null | sed -n 's/.*"id": *"\([^"]*\)".*/\1/p' | head -1)"
printf 'one\n中文行\n' | "$T" --offline write smoke-bench "$id" >/dev/null
"$T" --offline write --close smoke-bench "$id" </dev/null >/dev/null
check "task stdin: write, close, read to the end" "$("$T" --offline output smoke-bench "$id" --follow 2>/dev/null | grep -q '中文行' && echo yes || echo no)"

id="$("$T" --json --offline start smoke-bench -- 'sleep 300 & echo grandchild $!; sleep 300' </dev/null | sed -n 's/.*"id": *"\([^"]*\)".*/\1/p' | head -1)"
sleep 0.5
grand="$("$T" --offline output smoke-bench "$id" 2>/dev/null | sed -n 's/^grandchild //p' | tr -d '\r')"
check "kill ends what the task left behind" "$("$T" --offline kill smoke-bench "$id" >/dev/null 2>&1; sleep 0.5; [ -n "$grand" ] && ! kill -0 "$grand" 2>/dev/null && echo yes || echo no)" "grandchild ${grand:-?}"

scratch="$home/scratch"
mkdir -p "$scratch"
head -c 3000000 /dev/urandom >"$scratch/big.bin"
"$T" --offline put smoke-bench "$scratch/big.bin" "$scratch/back.bin" >/dev/null 2>&1
"$T" --offline get smoke-bench "$scratch/back.bin" "$scratch/again.bin" >/dev/null 2>&1
check "files: put and get 3,000,000 bytes unchanged" "$(cmp -s "$scratch/big.bin" "$scratch/again.bin" && echo yes || echo no)"

# exec inlines 64 KiB of a stream, its head and its tail, and says so; the
# whole of it is read with output. A command that prints a lot and exits at
# once must not lose its tail: what is left in the pipes is the command's.
out="$("$T" --json --offline exec smoke-bench -- 'head -c 300000 /dev/zero | tr "\0" z' 2>&1)"
id="$(echo "$out" | sed -n 's/.*"task_id": *"\([^"]*\)".*/\1/p' | head -1)"
inline="$(echo "$out" | grep -c '"truncated": true')"
n="$("$T" --offline output smoke-bench "$id" 2>/dev/null | tr -d '\r\n' | wc -c | tr -d ' ')"
check "a command's last output is not lost" "$([ "$n" = 300000 ] && [ "$inline" = 1 ] && echo yes || echo no)" "$n of 300000 bytes through output, inlined $inline"

if [ "$mcp" = yes ]; then
	if command -v python3 >/dev/null 2>&1; then
		echo "== the MCP server, over its stdio"
		python3 "$here/mcp-smoke.py" "$T" --device smoke-bench --remote "$scratch/mcp" --work "$home/mcp"
		mcp_failed=$?
		check "every MCP tool on the same device" "$([ "$mcp_failed" = 0 ] && echo yes || echo no)" "exit $mcp_failed"
	else
		echo "-- no python3 here: the MCP server is not driven"
	fi
fi

"$T" agent stop --data-dir "$A" >/dev/null 2>&1
wait "$agent_pid" 2>/dev/null
agent_pid=""
check "agent stop" "$([ ! -f "$A/control.json" ] && echo yes || echo no)"

echo
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
