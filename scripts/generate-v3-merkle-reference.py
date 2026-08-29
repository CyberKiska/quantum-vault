#!/usr/bin/env python3
"""Generate the independent, proposed-disabled V3 cohort-Merkle corpus.

This reference intentionally uses only Python's standard-library SHA3-512 and
does not import the Quantum Vault JavaScript implementation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any


COUNTS = (1, 2, 3, 4, 5, 7, 8, 9, 255)
DIGEST_ALGORITHM_ID = "QV-DIGEST-SHA3-512-v1"
TREE_PROFILE_ID = "QV-STATIC-BINARY-MERKLE-SHA3-512-v1"
GENERATION = "qv-v3"
FRAME_PROFILE = "qv-hash-frame-v1"
FRAME_MAGIC = b"QVHF"
FRAME_VERSION = 1
TYPE_OCTETS = 0x01
TYPE_ASCII_ID = 0x02
TYPE_UINT64 = 0x03
TYPE_CANONICAL_JCS = 0x06
KNOWN_LEAF_ZERO_HASH = (
    "4f38bb8d2431c985b7e33878e299ead5f33a39a573e82f5167bbf65073d7b22d"
    "addf7b254ba32adc547cfce34dedc43d334529d95b515e809d7f1e623c538392"
)


def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def lp16(value: bytes) -> bytes:
    return u16(len(value)) + value


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def hash_frame(purpose: str, fields: list[tuple[int, int, bytes]]) -> bytes:
    header = b"".join(
        (
            FRAME_MAGIC,
            u16(FRAME_VERSION),
            lp16(GENERATION.encode("ascii")),
            lp16(FRAME_PROFILE.encode("ascii")),
            lp16(purpose.encode("ascii")),
            u16(len(fields)),
        )
    )
    encoded_fields = []
    for field_id, field_type, value in fields:
        encoded_fields.append(
            u16(field_id) + bytes((field_type, 0)) + u64(len(value)) + value
        )
    return header + b"".join(encoded_fields)


def qv_hash(purpose: str, fields: list[tuple[int, int, bytes]]) -> bytes:
    return hashlib.sha3_512(hash_frame(purpose, fields)).digest()


def typed_reference(object_type: str, digest_byte: int) -> dict[str, Any]:
    return {
        "digestAlgorithm": DIGEST_ALGORITHM_ID,
        "digestValue": bytes((digest_byte,)).hex() * 64,
        "objectType": object_type,
    }


def leaf_entry(index: int) -> dict[str, Any]:
    return {
        "capsuleIndex": index,
        "distributionNonce": "55" * 32,
        "fragmentDigest": typed_reference("payload-fragment", (0x10 + index) & 0xFF),
        "fragmentIndex": index,
        "fragmentLength": 4132,
        "holderKind": "personal",
        "leafProfileId": TREE_PROFILE_ID,
        "participantAuthenticationKeyRef": None,
        "participantId": None,
        "participantSetRef": None,
        "shareCoordinate": index + 1,
        "shareDigest": typed_reference("recovery-share", (0x20 + index) & 0xFF),
        "shareLength": 41,
        "stateRef": typed_reference("archive-state", 0x30),
    }


def leaf_hash(index: int) -> bytes:
    return qv_hash(
        "cohort-merkle-leaf/v1",
        [
            (1, TYPE_OCTETS, b"\x00"),
            (2, TYPE_CANONICAL_JCS, canonical_json(leaf_entry(index))),
        ],
    )


def node_hash(left: bytes, right: bytes) -> bytes:
    return qv_hash(
        "cohort-merkle-node/v1",
        [
            (1, TYPE_OCTETS, b"\x01"),
            (2, TYPE_OCTETS, left),
            (3, TYPE_OCTETS, right),
        ],
    )


def wrap_root(leaf_count: int, tree_hash: bytes) -> bytes:
    return qv_hash(
        "cohort-merkle-root/v1",
        [
            (1, TYPE_ASCII_ID, TREE_PROFILE_ID.encode("ascii")),
            (2, TYPE_ASCII_ID, DIGEST_ALGORITHM_ID.encode("ascii")),
            (3, TYPE_UINT64, u64(leaf_count)),
            (4, TYPE_OCTETS, tree_hash),
        ],
    )


def largest_power_of_two_less_than(value: int) -> int:
    return 1 << ((value - 1).bit_length() - 1)


def tree_case(leaf_count: int) -> dict[str, Any]:
    leaves = tuple(leaf_hash(index) for index in range(leaf_count))

    @lru_cache(maxsize=None)
    def tree_hash(start: int, end: int) -> bytes:
        count = end - start
        if count == 1:
            return leaves[start]
        split = largest_power_of_two_less_than(count)
        return node_hash(
            tree_hash(start, start + split),
            tree_hash(start + split, end),
        )

    def path(index: int, start: int, end: int) -> list[bytes]:
        count = end - start
        if count == 1:
            return []
        split = largest_power_of_two_less_than(count)
        midpoint = start + split
        if index < midpoint:
            return path(index, start, midpoint) + [tree_hash(midpoint, end)]
        return path(index, midpoint, end) + [tree_hash(start, midpoint)]

    recursive_root = tree_hash(0, leaf_count)
    proofs = []
    for index in range(leaf_count):
        siblings = path(index, 0, leaf_count)
        proof = bytes((len(siblings),)) + b"".join(siblings)
        proofs.append({"capsuleIndex": index, "proofHex": proof.hex()})
    return {
        "leafCount": leaf_count,
        "proofs": proofs,
        "recursiveRootHex": recursive_root.hex(),
        "rootHex": wrap_root(leaf_count, recursive_root).hex(),
    }


def build_corpus(generator_path: Path) -> dict[str, Any]:
    if hashlib.sha3_512(b"").hexdigest() != (
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
        "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
    ):
        raise RuntimeError("standard-library SHA3-512 failed the FIPS 202 empty-message KAT")
    if leaf_hash(0).hex() != KNOWN_LEAF_ZERO_HASH:
        raise RuntimeError("independent leaf frame differs from the pinned M1-01 KAT")

    return {
        "claimLimits": [
            "the corpus is deterministic proposed-disabled public test data, not a conforming v3 artifact",
            "Merkle membership authenticates only the dealer-asserted indexed leaf set",
            "membership does not establish VSS, delivery, possession, availability, authority, or time",
        ],
        "format": "quantum-vault-v3-cohort-merkle-corpus/v1",
        "frameProfile": {
            "digestAlgorithmId": DIGEST_ALGORITHM_ID,
            "formatGeneration": GENERATION,
            "hashFrameProfileId": FRAME_PROFILE,
            "leafMarkerHex": "00",
            "nodeMarkerHex": "01",
            "proofEncoding": "u8-sibling-count-followed-by-bottom-up-64-byte-siblings",
            "treeProfileId": TREE_PROFILE_ID,
            "treeShape": "RFC9162-section-2.1-largest-power-of-two-split",
        },
        "knownAnswerBindings": {
            "fips202EmptySha3_512": hashlib.sha3_512(b"").hexdigest(),
            "leafZeroHash": KNOWN_LEAF_ZERO_HASH,
            "leafZeroPreimageKatPath": "docs/schema/corpus/v3/preimages/merkleLeafHash.kat.json",
        },
        "leafRecipe": {
            "distributionNonceHex": "55" * 32,
            "fragmentDigestByteBase": 0x10,
            "fragmentLengthBase": 4132,
            "fragmentLengthStride": 0,
            "holderKind": "personal",
            "participantFields": "all-null",
            "shareDigestByteBase": 0x20,
            "shareLength": 41,
            "stateDigestByte": 0x30,
            "typedDigestByteRule": "(base+capsuleIndex)-mod-256-repeated-64-bytes",
        },
        "negativeCases": [
            {"expected": "merkle-index-conflict", "id": "conflicting-duplicate-index"},
            {"expected": "merkle-root-mismatch", "id": "cross-distribution-substitution"},
            {"expected": "merkle-root-mismatch", "id": "cross-state-substitution"},
            {"expected": "merkle-root-mismatch", "id": "duplicate-last-alternate-shape"},
            {"expected": "merkle-leaf-invalid", "id": "half-null-participant-tuple"},
            {"expected": "count-once", "id": "identical-proof-reuse"},
            {"expected": "merkle-leaf-invalid", "id": "noncanonical-leaf-json"},
            {"expected": "merkle-proof-invalid", "id": "proof-extra-sibling"},
            {"expected": "merkle-proof-invalid", "id": "proof-missing-sibling"},
            {"expected": "merkle-root-mismatch", "id": "proof-sibling-reorder"},
            {"expected": "merkle-leaf-invalid", "id": "reordered-leaf-index"},
            {"expected": "merkle-leaf-invalid", "id": "share-fragment-type-swap"},
            {"expected": "merkle-root-invalid", "id": "tree-profile-case-alias"},
            {"expected": "merkle-resource-limit", "id": "tree-size-256"},
            {"expected": "merkle-root-invalid", "id": "tree-size-zero"},
        ],
        "referenceGenerator": {
            "implementation": "Python-standard-library-hashlib.sha3_512",
            "path": "scripts/generate-v3-merkle-reference.py",
            "sha3_512": hashlib.sha3_512(generator_path.read_bytes()).hexdigest(),
        },
        "status": "proposed-disabled-public-test-data",
        "trees": [tree_case(count) for count in COUNTS],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    generator_path = Path(__file__).resolve()
    corpus = build_corpus(generator_path)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(canonical_json(corpus) + b"\n")


if __name__ == "__main__":
    main()
