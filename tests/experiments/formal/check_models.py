"""Run TLC models and the three deliberately broken controls in fresh directories."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
java, jar = map(lambda s: str(Path(s).resolve()), sys.argv[1:])
for pins, mutant in [(False, 0), (True, 0), (False, 1), (True, 2), (True, 3)]:
    with tempfile.TemporaryDirectory() as work:
        spec = Path(work, 'Publication.tla')
        shutil.copyfile(root / 'Publication.tla', spec)
        cfg = Path(work, 'run.cfg')
        cfg.write_text(f'SPECIFICATION Spec\nINVARIANT Safe\nCONSTANTS Pins = {str(pins).upper()} Mutant = {mutant}\nCHECK_DEADLOCK FALSE\n')
        run = subprocess.run([java, '-XX:+UseParallelGC', '-jar', jar, '-workers', '1', '-metadir', str(Path(work, 'states')), '-config', str(cfg), str(spec)], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(f'Pins={pins} Mutant={mutant} exit={run.returncode}')
        print(run.stdout)
        if mutant:
            assert run.returncode != 0 and 'Invariant Safe is violated' in run.stdout
        else:
            assert run.returncode == 0 and 'No error has been found' in run.stdout
