"""Check two publication jobs, completion reachability and seven safety mutants."""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
java, jar = [str(Path(s).resolve()) for s in sys.argv[1:]]
safety = ("AuthenticatedStage LinkPreserved CheckOrder FlushedBeforeLink "
          "SyncedBeforeReadback CompleteSet DeliveryBeforePins SecondPinOrder ExclusiveCleanup")

for pins, mutant, expected in [
    (False, 0, None), (True, 0, None),
    (False, 0, "NeverComplete"), (True, 0, "NeverComplete"),
    (False, 1, "AuthenticatedStage"), (True, 2, "CompleteSet"),
    (True, 3, "LinkPreserved"), (True, 4, "DeliveryBeforePins"),
    (False, 5, "FlushedBeforeLink"), (True, 6, "SyncedBeforeReadback"),
    (True, 7, "ExclusiveCleanup"),
]:
    with tempfile.TemporaryDirectory() as work:
        spec = Path(work, "Publication.tla")
        shutil.copyfile(root / "Publication.tla", spec)
        cfg = Path(work, "run.cfg")
        checks = safety + (" NeverComplete" if expected == "NeverComplete" else "")
        cfg.write_text(f"SPECIFICATION Spec\nINVARIANT {checks}\n"
                       f"CONSTANTS Pins = {str(pins).upper()} Mutant = {mutant}\nCHECK_DEADLOCK FALSE\n")
        run = subprocess.run([java, "-XX:+UseParallelGC", "-jar", jar, "-workers", "1",
                              "-metadir", str(Path(work, "states")), "-config", str(cfg), str(spec)],
                             cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        violations = re.findall(r"Invariant (\w+) is violated", run.stdout)
        print(f"Pins={pins} Mutant={mutant} exit={run.returncode} violations={violations}")
        print(run.stdout)
        if expected:
            if run.returncode != 12 or violations != [expected]:
                raise SystemExit(f"expected invariant violation: {expected}")
        elif run.returncode or violations or "No error has been found" not in run.stdout:
            raise SystemExit("incomplete or failed TLC run")
