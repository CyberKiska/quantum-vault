"""Audit the two implementations' KMAC domain labels and public QVHF identity KATs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[3]
HEX = hashlib.sha3_512
TYPES = {"OCTETS": 1, "ASCII_ID": 2, "UINT64": 3, "BOOLEAN": 4, "NULL": 5, "CANONICAL_JCS": 6}

def decode(frame):
    offset = 0
    def read(size):
        nonlocal offset
        if size > len(frame) - offset:
            raise ValueError("truncated frame")
        value = frame[offset:offset + size]
        offset += size
        return value
    def u16():
        return int.from_bytes(read(2), "big")
    if read(6) != b"QVHF\x00\x01":
        raise ValueError("wrong prefix")
    generation, profile, purpose = (read(u16()).decode("ascii") for _ in range(3))
    if (generation, profile) != ("qv-v3", "qv-hash-frame-v1"):
        raise ValueError("wrong domain")
    fields = []
    for expected_index in range(1, u16() + 1):
        index, typ, flags, size = struct.unpack(">HBBQ", read(12))
        if index != expected_index or flags or typ not in TYPES.values():
            raise ValueError("invalid field header")
        fields.append((index, typ, read(size).hex()))
    if offset != len(frame):
        raise ValueError("trailing bytes")
    return purpose, fields

def domains():
    def load(name):
        return json.loads((ROOT / "docs/schema/v3" / name).read_text())
    suite = load("crypto-suite/composition.json")
    payload, slots, tags = (suite[k] for k in ["payloadCrypto", "slots", "slotSetAuthentication"])
    rows = {}
    def add(label, purpose):
        if label in rows:
            raise ValueError(f"duplicate customization: {label}")
        rows[label] = purpose
    for rule, purpose in [(payload["encryptionKey"], payload["payloadContextPurpose"]),
                          (payload["ivKey"], payload["payloadContextPurpose"]),
                          (payload["noncePrefix"], "raw payloadDomain (suite-bound IV key)"),
                          (slots["kekDerivation"], slots["slotContextPurpose"] + " (9 or 11 fields)"),
                          (tags["tagKey"], tags["tagKeyContextPurpose"]), (tags["tag"], tags["tagInputPurpose"])]:
        label = re.fullmatch(r"KMAC256\([^,]+,[^,]+,\d+,(QV-v3 [^,)]+)\)", rule).group(1)
        add(label, purpose)
    sealed = load("m2/sealed-carrier-registry.json")
    contexts = {r["id"]:r["purposeId"] for r in sealed["contexts"]}
    for rule in sealed["providerDispatch"]:
        if "customizationAscii" in rule:
            add(rule["customizationAscii"], contexts[rule["inputContextId"]])
    return rows

def literals(paths):
    result = set()
    for path in paths:
        result.update(re.findall(r'''["'](QV-v3 (?:slot|payload|sealed carrier)[^"'\n]*)["']''', path.read_text()))
    return result

def run(rust):
    js = ROOT / "src/core/crypto"
    rs = rust / "crates/qvault-core/src"
    rows = domains()
    for files in [[js/"qenc/slots.js",js/"qenc/payload.js",js/"qvcs.js"],
                  [js/"recovery-provider-preflight.js"], [rs/"qenc/crypto.rs",rs/"carrier/qvcs.rs"]]:
        observed = literals(files)
        if set(rows) != observed:
            raise ValueError(f"customization set differs: {set(rows) ^ observed}")
    if len(rows) != 11:
        raise ValueError("unexpected domain count")
    frames = sorted((ROOT/"docs/schema/corpus/v3/preimages").glob("*.kat.json"))
    registry = json.loads((ROOT/"docs/schema/v3/registry/preimages.json").read_text())
    if {p.name.split(".")[0] for p in frames} != {r["id"] for r in registry["entries"] if r["eligibility"] != "reserved-disabled"}:
        raise ValueError("incomplete KAT set")
    stamp = HEX()
    for path in frames:
        kat = json.loads(path.read_text())
        frame = bytes.fromhex(kat["expectedFrameHex"])
        fields = [(f["id"], TYPES[f["type"]], f["encodedValueHex"]) for f in kat["fields"]]
        if decode(frame) != (kat["purpose"], fields) or HEX(frame).hexdigest() != kat["expectedDigestValue"]:
            raise ValueError(f"invalid vector: {path.name}")
        for mutation in [frame[:-1], frame + b"\0", b"!" + frame[1:]]:
            try:
                decode(mutation)
            except ValueError:
                continue
            raise ValueError("structural control was accepted")
        stamp.update(HEX(frame).digest())
    print("| KMAC customization | Input |\n| --- | --- |")
    for label, purpose in sorted(rows.items()):
        print(f"| {label} | {purpose} |")
    stamp.update(json.dumps(rows, sort_keys=True).encode())
    print(f"\nChecked {len(frames)} identity frames and {len(frames)*3} malformed controls. Semantic stamp SHA3-512 {stamp.hexdigest()}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("rust", type=Path)
    run(parser.parse_args().rust.resolve())
