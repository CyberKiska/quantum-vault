"""Run all offline model checks against a pre-provisioned toolchain."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

# Executable pins for the reference arm64 macOS toolchain. Changes of build
# require separate review, including the JVM and system libraries it uses.
pins = {
    "QV_Z3": "f14c495a26147f522d49e0ee82f875163b36599d39ebbaa8e6559f669f0e56b0",
    "QV_PROVERIF": "2bc19f46709af250b675f210c691f90ad4cc6a7f354959b92eb78b1f316f303e",
    "QV_TLC_JAR": "28db9aefb82351b746c3d87cfab58a9c82ae704ebcc9ee7544b79e68462d6f1b",
    "QV_JAVA": "00e1f85b58fbb7b9e28c78740288028fc3d5146fc2810b78fe4f1a3ed7765d98",
}
root = Path(__file__).resolve().parent
failed = []
for script, *variables in [
    ("context_table.py", "QV_RUST_ROOT"),
    ("check_admission.py", "QV_Z3"),
    ("check_recovery.py", "QV_PROVERIF"),
    ("check_composite.py", "QV_PROVERIF"),
    ("check_models.py", "QV_JAVA", "QV_TLC_JAR"),
]:
    try:
        args = []
        for name in variables:
            path = Path(os.environ.get(name, ""))
            if not path.is_absolute() or not path.exists():
                raise ValueError(f"missing absolute input {name}")
            if name in pins and hashlib.sha256(path.read_bytes()).hexdigest() != pins[name]:
                raise ValueError(f"digest mismatch for {name}")
            args.append(str(path))
        print(f"Running {script}", flush=True)
        subprocess.run([sys.executable, str(root / script), *args], check=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"{script}: {error}", file=sys.stderr)
        failed.append(script)
if failed:
    raise SystemExit(f"Incomplete or failed: {', '.join(failed)}")
print("Passed all five experiment groups")
