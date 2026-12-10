"""Run the fixed admission queries; a missing assertion or control fails the run."""
from pathlib import Path
import subprocess
import sys

model = Path(__file__).with_name("Admission.smt2")
expected = "sat unsat unsat unsat sat sat sat unsat sat sat unsat sat".split()
result = subprocess.check_output([sys.argv[1], str(model)], text=True).split()
if result != expected:
    raise SystemExit(f"expected {expected}, received {result}")
print(f"{model.name}: {len(result)} queries: {' '.join(result)}")
