"""Check named Z3 results and require a counterexample for each broken guard."""
from pathlib import Path
import subprocess
import sys

model = Path(__file__).with_name("Admission.smt2").read_text()
expected = {
    "transparent": "sat", "sealed-release": "sat", "downgrade": "unsat",
    "missing-join": "unsat", "disabled-recognized": "sat", "forbidden-key-work": "unsat",
    "early-open": "sat", "missing-key": "unsat", "unusable-key": "unsat", "unopened": "unsat",
    "unauthenticated": "unsat", "ineligible": "unsat", "below-quorum": "sat",
    "early-release": "unsat", "one-family": "unsat", "both-families": "sat",
    "or-mutant": "sat", "suite-substitution": "unsat", "pin-mutant": "sat",
}

def solve(source):
    result = subprocess.run([sys.argv[1], "-in"], input=source, text=True, check=True,
                            stdout=subprocess.PIPE).stdout.splitlines()
    if "unknown" in result:
        raise SystemExit("Z3 returned unknown")
    return result

def matches(result, answers):
    return result == [token for pair in answers.items() for token in pair]

def mutate(old, new):
    if model.count(old) != 1:
        raise SystemExit(f"ambiguous mutation: {old}")
    return model.replace(old, new)

if not matches(solve(model), expected):
    raise SystemExit("wrong admission query names, order or answers")
print(f"Admission.smt2: {len(expected)} named queries")
for old, new, changed in [
    ("(and openedSuccessfully innerCheckPassed)", "(and permitted innerCheckPassed)",
     ["missing-key", "unusable-key", "unopened"]),
    ("pinAgreement floorPass profileAllowsCarrier", "pinAgreement profileAllowsCarrier", ["downgrade"]),
    ("operationAllowed (distinct suite TWO)", "operationAllowed", ["forbidden-key-work"]),
]:
    answers = expected | dict.fromkeys(changed, "sat")
    if not matches(solve(mutate(old, new)), answers):
        raise SystemExit(f"wrong counterexamples: {changed}")
    print("mutant sat:", *changed)

start = model.index('(echo "missing-key")')
end = model.index('(echo "unusable-key")')
if matches(solve(model[:start] + model[end:]), expected):
    raise SystemExit("missing query went undetected")
print("missing-query control rejected")
