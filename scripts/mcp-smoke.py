#!/usr/bin/env python3
"""Drives `tailpaw mcp` for real, over its stdio, the way an MCP client does.

    mcp-smoke.py <tailpaw> [--device NAME] [--skip basic,pty,forward]
                          [--remote DIR] [--work DIR]

TAILPAW_HOME selects the paired devices, as for the tool's own commands. What
is run on the device is chosen for the device's platform, which device_info
says. Every check prints PASS, FAIL or SKIP; the exit status says whether any
failed. With TAILPAW_SMOKE_DEBUG=1 every read of output is logged to stderr.

On the device, the smoke keeps its files in a directory of its own,
tailpaw-mcp-smoke, under --remote (by default under the home directory), and
removes only the files it has a name for there. An interpreter or an editor
the device does not have is skipped and said so: this is a smoke of Tailpaw,
not of what else is installed. What is started on a terminal is started so
as to leave the device user's own history alone.
"""
import argparse
import base64
import hashlib
import json
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request

CR = "\r"
ESC = "\x1b"
# SCRATCH is the smoke's own directory on the device, under its parent.
SCRATCH = "tailpaw-mcp-smoke"


class MCP:
    """A client of one `tailpaw mcp` process: JSON-RPC, a message to a line."""

    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.messages = queue.Queue()
        self.next_id = 0
        self.stderr = b""
        threading.Thread(target=self._pump, daemon=True).start()
        threading.Thread(target=self._drain, daemon=True).start()
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "tailpaw-smoke", "version": "0"}})
        self.notify("notifications/initialized")

    def _pump(self):
        for line in self.p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.messages.put(json.loads(line))
            except ValueError:
                self.messages.put({"not-json": line.decode("utf-8", "replace")})

    def _drain(self):
        while True:
            chunk = self.p.stderr.read(4096)
            if not chunk:
                return
            self.stderr += chunk

    def send(self, message):
        self.p.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def notify(self, method, params=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)

    def request(self, method, params, timeout=180):
        self.next_id += 1
        rid = self.next_id
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError("%s got no answer in %ss" % (method, timeout))
            message = self.messages.get(timeout=left)
            if "not-json" in message:
                raise RuntimeError("the server put something on stdout that is not a message: %r" % message["not-json"])
            if message.get("id") == rid and ("result" in message or "error" in message):
                if "error" in message:
                    raise RuntimeError("%s: %s" % (method, message["error"]))
                return message["result"]

    def call(self, tool, **arguments):
        """A tool call: (the envelope, whether MCP calls it an error, the text)."""
        result = self.request("tools/call", {"name": tool, "arguments": arguments})
        text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        try:
            envelope = json.loads(text)
        except ValueError:
            envelope = None
        return envelope, bool(result.get("isError")), text

    def close(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.p.kill()


class Smoke:
    def __init__(self, mcp, windows):
        self.m = mcp
        self.windows = windows
        self.failed = 0
        self.passed = 0
        self.skipped = 0
        # The tool read_until reads with: task_output, or pty_read in a terminal.
        self.reader = "task_output"
        self.debug = bool(os.environ.get("TAILPAW_SMOKE_DEBUG"))

    def check(self, name, ok, detail=""):
        if ok:
            self.passed += 1
            print("PASS  " + name + (("  (" + str(detail)[:120] + ")") if detail else ""))
        else:
            self.failed += 1
            print("FAIL  " + name + (("  -> " + str(detail)[:600]) if detail else ""))
        return ok

    def skip(self, what, why):
        self.skipped += 1
        print("SKIP  " + what + ": " + why)

    def ok(self, tool, **arguments):
        envelope, is_error, text = self.m.call(tool, **arguments)
        if not isinstance(envelope, dict) or not envelope.get("ok") or is_error:
            raise AssertionError("%s %r answered %s" % (tool, arguments, text[:600]))
        return envelope["data"]

    def refused(self, tool, code, about="", **arguments):
        envelope, is_error, text = self.m.call(tool, **arguments)
        return self.check("%s is refused with %s%s" % (tool, code, " (" + about + ")" if about else ""),
                          is_error and isinstance(envelope, dict) and not envelope.get("ok")
                          and envelope.get("error", {}).get("code") == code, text)

    def runs(self, dev, command):
        """Whether command runs on the device and ends well."""
        envelope, _, _ = self.m.call("exec", device=dev, command=command)
        return isinstance(envelope, dict) and bool(envelope.get("ok")) and envelope["data"].get("exit_code") == 0

    def read_piece(self, task, offset, wait_s=2):
        out = self.ok(self.reader, task_id=task, offset=offset, wait_s=wait_s)
        if self.debug:
            print("        %s offset=%d -> next=%s eof=%s reset=%s data=%r" % (
                self.reader, offset, out.get("next"), out.get("eof"), out.get("reset"), out.get("data", "")[-160:]), file=sys.stderr)
        return out

    def read_until(self, task, want, timeout=30, times=1):
        """Reads a task's output from the start until want has appeared in it
        times times, or nothing more will come; returns (text, offset)."""
        text, offset = "", 0
        deadline = time.time() + timeout
        while text.count(want) < times and time.time() < deadline:
            out = self.read_piece(task, offset)
            if out.get("reset"):  # what was read is no longer held: begin where the device still has it
                text, offset = "", out["start"]
            else:
                text += out.get("data", "")
                offset = out["next"]
            if out.get("eof"):
                break
        return text, offset

    def read_quiet(self, task, idle, within=20):
        """Waits until the task has said nothing new for idle seconds: a
        shell that is loading its profile is still saying things."""
        offset = 0
        deadline = time.time() + within
        while time.time() < deadline:
            out = self.read_piece(task, offset, wait_s=idle)
            if out.get("eof"):
                return
            if out.get("data"):
                offset = out["next"]
            else:
                return


def quoted(path, windows):
    """A path as one argument of the device's shell, whatever is in its name."""
    if windows:
        return "'" + path.replace("'", "''") + "'"
    return "'" + path.replace("'", "'\\''") + "'"


def scratch(args, info, sep):
    """The smoke's directory on the device, with a separator at its end: one
    of its own, SCRATCH, under the parent asked for or under the home
    directory. The parent is absolute, is never the root of a file system,
    where a directory of the smoke's would be out of place, and never has a
    quote in its name, which this script could not pass on. (None, why)
    when refused."""
    parent = args.remote
    if not parent:
        return info["home"].rstrip("\\/") + sep + SCRATCH + sep, None
    flat = parent.replace("\\", "/")
    bare = flat.rstrip("/")
    # Absolute the way the device spells it: a drive or a share on Windows,
    # a leading slash elsewhere (where "C:/x" would be a directory of the
    # working one, named "C:").
    windows = sep == "\\"
    absolute = bool(re.match(r"[A-Za-z]:/", flat)) or flat.startswith("//") if windows else flat.startswith("/")
    if not absolute:
        return None, "%r is not an absolute path on a %s device" % (parent, "Windows" if windows else "Linux")
    # A drive's root is "C:" once the slash is off; a share's is "//server/share".
    if bare in ("", "/") or re.fullmatch(r"[A-Za-z]:", bare) or (flat.startswith("//") and bare.count("/") <= 3):
        return None, "%r is the root of a file system; give a directory under it" % parent
    if any(c in parent for c in "'\"\r\n"):
        return None, "%r has a quote in its name, which this script cannot pass on" % parent
    return bare.replace("/", sep) + sep + SCRATCH + sep, None


def basic(s, dev, work):
    m = s.m
    tools = m.request("tools/list", {})["tools"]
    names = sorted(t["name"] for t in tools)
    print("tools (%d): %s" % (len(names), " ".join(names)))
    s.check("23 tools", len(names) == 23, len(names))
    annotations = {t["name"]: t.get("annotations", {}) for t in tools}
    read_only = sorted(n for n, a in annotations.items() if a.get("readOnlyHint"))
    destructive = sorted(n for n, a in annotations.items() if a.get("destructiveHint"))
    s.check("the read-only tools are the ten that only look",
            read_only == sorted(["list_devices", "discover_devices", "device_info", "task_status", "task_output",
                                 "task_list", "list_dir", "read_file", "stat", "pty_read"]), read_only)
    s.check("no tool is both read-only and destructive", not set(read_only) & set(destructive))
    s.check("every tool is marked as reaching outside itself (openWorldHint)",
            all(a.get("openWorldHint") for a in annotations.values()))
    s.check("every tool has a description and an input schema",
            all(t.get("description") and t.get("inputSchema", {}).get("type") == "object" for t in tools))

    devices = s.ok("list_devices")
    s.check("list_devices names the device", any(d["name"] == dev for d in devices), devices)
    printed = json.dumps(devices)
    s.check("no relay address (a credential) in list_devices",
            "tcGF" not in printed and "wan_addr" not in printed and "lan_addr" not in printed)
    info = s.ok("device_info", device=dev)
    print("device_info: %s %s/%s, shell %s, user %s, code page %s" % (
        info["name"], info["os"], info["arch"], info["shells"]["default"], info["user"], info.get("code_page")))
    s.check("device_info says the platform and its shell",
            info["os"] in ("windows", "linux", "darwin") and info["shells"]["default"], info)

    if s.windows:
        echo = 'Write-Output "mcp-smoke from $env:COMPUTERNAME as $env:USERNAME"'
        sleeper = "Start-Sleep -Seconds 5; Write-Output done-after-5s"
        reader = '$input | ForEach-Object { "got: $_" }'
        failure = "Write-Error 'to stderr'; exit 3"
        chinese = 'Write-Output "中文输出：设备端代码页"'
        forever = "Start-Sleep -Seconds 600"
    else:
        echo = 'echo "mcp-smoke from $(whoami) on $(uname -s)"'
        sleeper = "sleep 5; echo done-after-5s"
        reader = "cat"
        failure = "echo to stderr >&2; exit 3"
        chinese = 'echo "中文输出：UTF-8"'
        forever = "sleep 600"

    # Commands.
    out = s.ok("exec", device=dev, command=echo)
    s.check("exec, a short command",
            out["outcome"] == "success" and out["exit_code"] == 0 and "mcp-smoke from" in out["stdout"]["text"], out)
    print("       " + out["stdout"]["text"].strip())
    out = s.ok("exec", device=dev, command=failure)
    s.check("exec keeps stdout, stderr and the exit status apart",
            out["outcome"] == "error" and out["exit_code"] == 3 and "to stderr" not in out["stdout"]["text"]
            and "to stderr" in out["stderr"]["text"], out)
    out = s.ok("exec", device=dev, command=chinese)
    s.check("exec decodes the device's own encoding", "中文输出" in out["stdout"]["text"], out["stdout"])
    print("       %s (%s)" % (out["stdout"]["text"].strip(), out["stdout"].get("encoding")))

    # The handoff: a command that does not finish is neither killed nor
    # started twice, and goes on as a task.
    out = s.ok("exec", device=dev, command=sleeper, wait_s=0)
    s.check("exec with wait_s 0 hands the command off",
            out["handoff"] and out["task_id"] and out["task"]["status"] == "running" and out.get("next"), out)
    task = out["task_id"]
    tasks = s.ok("task_list", device=dev)
    if isinstance(tasks, dict):  # shaped as {"tasks": [...]} by an older build
        tasks = tasks["tasks"]
    running = [t["id"] for t in tasks if t["command"] == sleeper and t["status"] == "running"]
    s.check("the handed-off command was started once", running == [task], running)
    text, _ = s.read_until(task, "done-after-5s")
    s.check("task_output follows it to the end", "done-after-5s" in text, text)
    state = s.ok("task_status", device=dev, task_id=task, wait_s=15)
    s.check("it finished as success", state["status"] == "finished" and state["outcome"] == "success", state)

    # A task with a stdin: fed, and released by the end of its input.
    task = s.ok("task_start", device=dev, command=reader, stdin=True)["task"]["id"]
    wrote = s.ok("task_write", device=dev, task_id=task, data="one\ntwo\n")
    s.check("task_write", wrote["written"] == 8 and not wrote.get("closed"), wrote)
    wrote = s.ok("task_write", device=dev, task_id=task, data="three\n", close=True)
    s.check("task_write with close gives the end of the input", wrote["written"] == 6 and wrote.get("closed"), wrote)
    state = s.ok("task_status", device=dev, task_id=task, wait_s=15)
    s.check("the reader ended on its own, with success",
            state["status"] == "finished" and state["outcome"] == "success", state)
    text, _ = s.read_until(task, "three")
    s.check("it read all three lines", "one" in text and "two" in text and "three" in text, text)

    # One that would run for long is ended, with everything it started.
    task = s.ok("task_start", device=dev, command=forever)["task"]["id"]
    final = s.ok("task_kill", device=dev, task_id=task)
    s.check("task_kill", final["status"] == "finished" and final["outcome"] == "killed", final)
    again = s.ok("task_kill", device=dev, task_id=task)
    s.check("task_kill on a finished task is harmless", again["outcome"] == "killed", again)

    # Files. The smoke's own files go first, each by name and nothing
    # else: what an earlier run left is not to pass for what this one
    # wrote, and the directory is the only place this script removes from.
    # (PowerShell takes the paths as one list. Given one after another it
    # took the first and left the rest: the second run on a device found
    # its own upload in the way.) That they are gone is checked, not assumed.
    stale = [work["remote_file"], work["remote_upload"], work["vim_file"], work["remote_dir"] + "here.txt"]
    s.ok("exec", device=dev, command=("Remove-Item -Force -ErrorAction SilentlyContinue -Path " + ", ".join(quoted(p, True) for p in stale))
         if s.windows else ("rm -f " + " ".join(quoted(p, False) for p in stale)))
    s.refused("read_file", "file_error", "of what an earlier run left", device=dev, path=work["remote_file"])
    text = "héllo tailpaw\nsecond line 中文\n"
    data = text.encode("utf-8")
    path = work["remote_file"]
    wrote = s.ok("write_file", device=dev, path=path, data=text)
    s.check("write_file", wrote["bytes"] == len(data) and wrote["sha256"] == hashlib.sha256(data).hexdigest(), wrote)
    read = s.ok("read_file", device=dev, path=path)
    s.check("read_file", read["data"] == text and not read["binary"] and not read["truncated"], read)
    listing = s.ok("list_dir", device=dev, path=work["remote_dir"])
    s.check("list_dir lists it",
            any(e["name"] == work["remote_name"] and not e["is_dir"] for e in listing["entries"]), listing)
    st = s.ok("stat", device=dev, path=path)
    s.check("stat", st["size"] == len(data) and not st["is_dir"], st)
    blob = os.urandom(300000)
    with open(work["local_upload"], "wb") as f:
        f.write(blob)
    up = s.ok("upload", device=dev, local=work["local_upload"], remote=work["remote_upload"])
    s.check("upload", up.get("bytes", len(blob)) == len(blob), up)
    s.refused("upload", "file_error", "over an existing file",
              device=dev, local=work["local_upload"], remote=work["remote_upload"])
    down = s.ok("download", device=dev, remote=work["remote_upload"], local=work["local_download"])
    with open(work["local_download"], "rb") as f:
        back = f.read()
    s.check("upload and download carry 300000 bytes unchanged", back == blob, down)
    raw = s.ok("read_file", device=dev, path=work["remote_upload"], raw=True, max_bytes=4096)
    s.check("read_file raw gives the bytes and says the file goes on",
            base64.b64decode(raw["data_base64"]) == blob[:4096] and raw["truncated"], raw.get("truncated"))
    s.refused("read_file", "file_error", "of what is not there", device=dev, path=work["missing"])

    # The error contract.
    s.refused("device_info", "device_not_found", "of an unknown device", device="no-such-device")
    s.refused("exec", "invalid_request", "of an empty command", device=dev, command="")
    s.refused("task_output", "remote_error", "of a task that is not there", device=dev, task_id="zzzzzzzzzzzz")
    s.refused("exec", "invalid_request", "with a negative wait", device=dev, command=echo, wait_s=-1)


def first_that_runs(s, dev, commands):
    """The first of commands that runs on the device, or None."""
    for command in commands:
        if s.runs(dev, command + " --version"):
            return command
    return None


def editor_of(s, dev):
    """A vi on the device, as the command that starts it with no
    configuration, no session state and no swap file: the editor then
    writes nothing of its own into the device user's home directory."""
    for name in ("nvim", "vim"):
        if s.runs(dev, name + " --version"):
            return name + " -u NONE -N -i NONE -n"
    return None


def pty(s, dev, work):
    """The terminal tools, with what the device has: an interpreter, an
    editor, and its own shell."""
    s.reader = "pty_read"
    remote_dir = work["remote_dir"]
    python, editor = work["python"], work["editor"]

    # Python, waiting for what is typed, on a terminal whose size changes.
    # Its interpreter keeps a history of what was typed, in the home
    # directory of whoever runs it: it is given a home of its own here, so
    # that the smoke leaves the device user's history as it was.
    if not python:
        s.skip("the interpreter on a terminal", "no python runs on the device")
    else:
        home = remote_dir + "home" + work["sep"]
        s.ok("write_file", device=dev, path=home + ".keep", data="")
        command = ("$env:USERPROFILE = %s; %s -i -q" % (quoted(home, True), python)) if s.windows \
            else ("HOME=%s %s -i -q" % (quoted(home, False), python))
        opened = s.ok("pty_open", device=dev, command=command, cols=100, rows=30)
        task = opened["task"]["id"]
        s.refused("task_output", "remote_error", "on a terminal, which has one stream, tty", device=dev, task_id=task)
        text, _ = s.read_until(task, ">>>")
        s.check("the interpreter shows its prompt", ">>>" in text, text[-200:])
        # A terminal echoes what is typed, so the echo of a line is no sign
        # that it was answered: wait for what comes out of it.
        s.ok("pty_write", device=dev, task_id=task, data="1+1" + CR)
        text, _ = s.read_until(task, "2" + CR + "\n>>>")
        s.check("what is typed is answered", "1+1" in text, text[-200:])
        size = s.ok("pty_resize", device=dev, task_id=task, cols=137, rows=41)
        s.check("pty_resize", size["cols"] == 137 and size["rows"] == 41, size)
        s.ok("pty_write", device=dev, task_id=task, data="import shutil; shutil.get_terminal_size()" + CR)
        text, _ = s.read_until(task, "lines=41)")
        s.check("the program sees the new size", "columns=137" in text, text[-200:])
        s.ok("pty_write", device=dev, task_id=task, data="exit()" + CR)
        state = s.ok("task_status", device=dev, task_id=task, wait_s=15)
        s.check("the interpreter left cleanly", state["status"] == "finished" and state["outcome"] == "success", state)

    # The editor: started, typed into, saved and quit. It is given a moment
    # after its first frame, before anything is typed into it.
    if not editor:
        s.skip("the editor on a terminal", "neither nvim nor vim runs on the device")
    else:
        opened = s.ok("pty_open", device=dev, command=editor + " " + quoted(work["vim_file"], s.windows), cols=100, rows=30)
        task = opened["task"]["id"]
        text, _ = s.read_until(task, "~")
        s.check("the editor drew its empty buffer", "~" in text, text[-200:])
        time.sleep(0.5)
        for keys in ["ihello from vim", ESC, ":wq" + CR]:
            s.ok("pty_write", device=dev, task_id=task, data=keys)
            time.sleep(0.2)
        state = s.ok("task_status", device=dev, task_id=task, wait_s=20)
        s.check("the editor saved and quit cleanly", state["status"] == "finished" and state["outcome"] == "success",
                state if state["status"] == "finished" else s.read_until(task, "nothing-of-this", timeout=3)[0][-300:])
        read = s.ok("read_file", device=dev, path=work["vim_file"])
        # A Windows editor ends lines with CRLF: the device's own convention.
        s.check("what the editor saved is on the device",
                read["data"].replace(CR + "\n", "\n") == "hello from vim\n", read)

    # The device's shell itself, on a terminal: given time to start, then
    # driven and closed. Commands typed into it are not written into the
    # device user's own shell history: that is Tailpaw's doing, and is what
    # makes this safe to run on a device someone works on.
    opened = s.ok("pty_open", device=dev, cols=120, rows=40)
    task = opened["task"]["id"]
    s.read_quiet(task, 1.0, within=25)
    marker = "tailpaw-pty-marker"
    s.ok("pty_write", device=dev, task_id=task,
         data=("Write-Output " if s.windows else "echo ") + marker + CR)
    text, _ = s.read_until(task, marker, times=2)  # the echo, and what it printed
    s.check("the shell runs what is typed", text.count(marker) >= 2, text[-300:])
    closed = s.ok("pty_close", device=dev, task_id=task)
    s.check("pty_close", closed["status"] == "finished", closed)


def forward(s, dev, work, port):
    """A server on the device's loopback, reached through a forward. The
    server is Python's own, so a device with no Python has nothing to
    forward to here."""
    python = work["python"]
    if not python:
        s.skip("a forwarded port", "no python runs on the device to serve one")
        return
    remote_dir = work["remote_dir"]
    command = ("%s -m http.server %d --bind 127.0.0.1 --directory %s" % (python, port, quoted(remote_dir, True)) if s.windows
               else "cd %s && %s -m http.server %d --bind 127.0.0.1" % (quoted(remote_dir, False), python, port))
    task = s.ok("exec", device=dev, command=command, wait_s=0)["task_id"]
    try:
        made = s.ok("forward", device=dev, forwards=[str(port)])
        local = made["forwards"][0]["local_port"]
        s.check("forward listens on this computer's loopback",
                made["forwards"][0]["local_addr"].startswith("127.0.0.1:"), made)
        deadline = time.time() + 20
        page, last_error = None, None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen("http://127.0.0.1:%d/%s" % (local, work["remote_name"]), timeout=5) as r:
                    page = r.read()
                break
            except Exception as e:  # the server may still be starting
                last_error = e
                time.sleep(0.5)
        s.check("the device's loopback server answers through the forward",
                page == work["remote_bytes"], last_error if page is None else page[:40])
        closed = s.ok("unforward", device=dev)
        s.check("unforward", len(closed["closed"]) == 1, closed)
        try:
            socket.create_connection(("127.0.0.1", local), timeout=3).close()
            still = True
        except OSError:
            still = False
        s.check("the local port is closed afterwards", not still, still)
    finally:
        s.ok("task_kill", device=dev, task_id=task)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tailpaw")
    ap.add_argument("--device")
    ap.add_argument("--skip", default="", help="comma-separated: basic, pty, forward")
    ap.add_argument("--work", default=None, help="a directory on this computer for scratch files")
    ap.add_argument("--remote", default=None,
                    help="a directory on the device to keep scratch files under, in a tailpaw-mcp-smoke of their own (default: the home directory)")
    ap.add_argument("--python", default=None,
                    help="the interpreter on the device (default: the first of py, python or python3 that runs there)")
    ap.add_argument("--editor", default=None,
                    help="a vi on the device, started with no configuration (default: the first of nvim, vim that runs there)")
    args = ap.parse_args()

    # Absolute, in the separators of this system: Windows does not start a
    # program given as "bin/tailpaw.exe" from nowhere.
    tailpaw = os.path.abspath(args.tailpaw)
    local_work = args.work or os.path.join(os.environ.get("TEMP") or "/tmp", SCRATCH)
    os.makedirs(local_work, exist_ok=True)
    m = MCP([tailpaw, "mcp"])
    try:
        devices = s = None
        env, _, _ = m.call("list_devices")
        devices = env["data"]
        dev = args.device or (devices[0]["name"] if len(devices) == 1 else None)
        if dev is None:
            print("FAIL  no device named, and not exactly one paired: %s" % [d["name"] for d in devices])
            return 2
        env, _, _ = m.call("device_info", device=dev)
        if not (isinstance(env, dict) and env.get("ok")):
            print("FAIL  device_info: %s" % str(env)[:400])
            return 2
        info = env["data"]
        windows = info["os"] == "windows"
        s = Smoke(m, windows)
        sep = "\\" if windows else "/"
        remote_dir, why = scratch(args, info, sep)
        if remote_dir is None:
            print("FAIL  --remote: %s" % why)
            return 2
        print("scratch on the device: %s" % remote_dir)
        work = {
            "sep": sep,
            "remote_dir": remote_dir,
            "remote_name": "smoke.txt",
            "remote_file": remote_dir + "smoke.txt",
            "remote_upload": remote_dir + "smoke.bin",
            "remote_bytes": ("héllo tailpaw\nsecond line 中文\n").encode("utf-8"),
            "local_upload": os.path.join(local_work, "upload.bin"),
            "local_download": os.path.join(local_work, "download.bin"),
            "missing": remote_dir + "not-there.txt",
            "vim_file": remote_dir + "vim.txt",
            # What the device has, looked for now: a section that needs
            # what is not there is skipped and says so.
            "python": args.python or first_that_runs(s, dev, ("py", "python") if s.windows else ("python3", "python")),
            "editor": (args.editor + " -u NONE -N -i NONE -n") if args.editor else editor_of(s, dev),
        }
        skip = set(filter(None, args.skip.split(",")))
        started = time.time()
        if "basic" not in skip:
            print("== basic")
            basic(s, dev, work)
        if "pty" not in skip:
            print("== terminals")
            pty(s, dev, work)
        if "forward" not in skip:
            print("== a forwarded port")
            forward(s, dev, work, 28082)
        if m.stderr:
            print("-- the server's stderr (%d bytes): %s" % (len(m.stderr), m.stderr[:300]))
        print("\n%d passed, %d failed, %d skipped in %.1fs" % (s.passed, s.failed, s.skipped, time.time() - started))
        return 1 if s.failed else 0
    except Exception as e:
        print("FAIL  the smoke stopped: %r" % (e,))
        import traceback
        traceback.print_exc()
        return 2
    finally:
        m.close()


if __name__ == "__main__":
    sys.exit(main())
