"""Exercise the packaged qv on a real controlling terminal using only the shared public test key."""
import fcntl
import json
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time

SECRET = b"0123456789abcdef" * 4


def make_session():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def supervise(command):
    before = termios.tcgetattr(0)
    child = subprocess.Popen(command)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    with open("/dev/tty", "w") as tty:
        print("child", child.pid, file=tty, flush=True)
    code = child.wait()
    assert termios.tcgetattr(0) == before, "terminal settings changed"
    return code


def exercise(command, outcome):
    master, slave = pty.openpty()
    child = subprocess.Popen([sys.executable, __file__, "--supervise", *command],
                             stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             preexec_fn=make_session)
    transcript = b""
    try:
        deadline = time.monotonic() + 15
        while b"input hidden" not in transcript:
            if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                raise TimeoutError("no hidden terminal prompt")
            transcript += os.read(master, 4096)
        assert not termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ECHONL)
        if outcome == "success":
            os.write(master, SECRET + b"\r")
        elif outcome == "invalid":
            os.write(master, b"bad\r")
        elif outcome == "interrupt":
            os.write(master, b"\x03")
        else:
            os.kill(int(transcript.split(b"child ")[1].split()[0]), signal.SIGTERM)
        stdout, stderr = child.communicate(timeout=15)
        if select.select([master], [], [], 0)[0]:
            try:
                transcript += os.read(master, 4096)
            except OSError:
                pass  # Darwin revokes the slave on session exit.
        assert b"Traceback" not in stderr, stderr
        assert SECRET not in transcript + stdout + stderr
        result = json.loads(stdout)
        if outcome == "success":
            assert child.returncode == 0 and result["recoverable"]
        else:
            expected = "secret-input-invalid" if outcome == "invalid" else "cancelled"
            assert child.returncode == 1 and result["error"] == expected
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        os.close(master)
        os.close(slave)


if sys.argv[1] == "--supervise":
    sys.exit(supervise(sys.argv[2:]))
for outcome in ("success", "invalid", "interrupt", "terminate"):
    exercise(sys.argv[1:], outcome)
