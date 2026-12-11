"""Reproduce both synthetic state identities using Python's independent SHA3."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


def text_field(value):
    return len(value).to_bytes(2, 'big') + value


def state_frame(state):
    # The closed fixture has ASCII strings, null and integer values only.
    canonical = json.dumps(state, sort_keys=True, separators=(',', ':')).encode('ascii')
    return (b'QVHF' + b'\x00\x01' + text_field(b'qv-v3')
            + text_field(b'qv-hash-frame-v1') + text_field(b'archive-state-id/v1')
            + bytes.fromhex('000100010600') + len(canonical).to_bytes(8, 'big') + canonical)


vector = json.loads((HERE / 'archive-state-floor.kat.json').read_text())
historical = json.loads((ROOT / 'docs/schema/corpus/v3/preimages/stateId.kat.json').read_text())
old_frame = state_frame(vector['source'])
assert old_frame.hex() == historical['expectedFrameHex']
assert hashlib.sha3_512(old_frame).hexdigest() == vector['historicalStateDigest']
new_frame = state_frame({**vector['source'], 'sealedCarrierSuiteFloorId': vector['floorId']})
assert hashlib.sha3_512(new_frame).hexdigest() == vector['successorStateDigest']
print('Historical and candidate state identities verified')
