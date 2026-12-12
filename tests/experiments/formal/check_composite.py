"""Explore symbolic compromise of either family and an omitted-input mutant."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

source = Path(__file__).with_name("Composite.pv").read_text()
for name, released, mutant, secrecy in [
    ("neither", "suite2", False, "true"), ("ML", "sa", False, "true"),
    ("HQC", "sb", False, "true"), ("both", "(sa,sb)", False, "false"),
    ("ML-only mutant", "sa", True, "false")]:
    spec = source.replace("out(net,suite2);", f"out(net,{released});")
    if mutant:
        spec = spec.replace("mix(a,b,pa,pb,ca,cb,suite2)", "a")
        spec = spec.replace("mix(ar,br,pa,pb,ca,cb,suite2)", "ar")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp, "case.pv")
        path.write_text(spec)
        output = subprocess.check_output([sys.argv[1], str(path)], text=True)
        results = []
        for line in output.splitlines():
            if line.startswith("RESULT "):
                match = re.search(r" is (true|false)\.$", line)
                if not match:
                    raise SystemExit(f"unknown ProVerif result: {line}")
                results.append(match.group(1))
        print(name, *results)
        if results != [secrecy, "false"]:
            raise SystemExit("unexpected secrecy or reachability result")
