"""Check secrecy, origin correspondence and reachable honest recovery in ProVerif."""
import re
from pathlib import Path
import subprocess
import sys
import tempfile

source = Path(__file__).with_name("Recovery.pv").read_text()
cases = [
    ("specified", None, None, ["true", "true", "false"]),
    ("second share exposed", "out(net,(x,ct,r,c))", "out(net,(x,y,ct,r,c))", ["false", "true", "false"]),
    ("pin ignored", "if observed = trusted then", "if observed = observed then", ["true", "false", "false"]),
]
for name, old, new, expected in cases:
    if old and source.count(old) != 1:
        raise SystemExit("ambiguous control mutation")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp, "test.pv")
        path.write_text(source.replace(old, new) if old else source)
        run = subprocess.run([sys.argv[1], str(path)], capture_output=True, text=True, check=True)
        actual = []
        for line in run.stdout.splitlines():
            if line.startswith("RESULT "):
                match = re.search(r" is (true|false)\.$", line)
                if not match:
                    raise SystemExit(f"unknown ProVerif result: {line}")
                actual.append(match.group(1))
        print(name, *[line for line in run.stdout.splitlines() if line.startswith("RESULT")], sep="\n")
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected}, received {actual}")
