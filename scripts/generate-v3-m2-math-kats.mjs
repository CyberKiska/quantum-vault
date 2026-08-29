import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes } from '../src/core/crypto/manifest/jcs.js';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(scriptDir, '..');
const outputPath = resolve(rootDir, 'docs/schema/corpus/v3/m2/mathematics.kat.json');
const SYMBOL_BYTES = 4_096;

function gfMultiply(left, right, reduction) {
  let a = left;
  let b = right;
  let result = 0;
  for (let bit = 0; bit < 8; bit += 1) {
    if ((b & 1) !== 0) result ^= a;
    const high = a & 0x80;
    a = (a << 1) & 0xff;
    if (high !== 0) a ^= reduction;
    b >>>= 1;
  }
  return result;
}

function gfPower(value, exponent, reduction) {
  let base = value;
  let power = exponent;
  let result = 1;
  while (power > 0) {
    if ((power & 1) !== 0) result = gfMultiply(result, base, reduction);
    base = gfMultiply(base, base, reduction);
    power = Math.floor(power / 2);
  }
  return result;
}

function gfInverse(value, reduction) {
  if (value === 0) throw new RangeError('zero has no GF(256) inverse');
  return gfPower(value, 254, reduction);
}

function invertMatrix(input, reduction) {
  const size = input.length;
  const rows = input.map((row, index) => [
    ...row,
    ...Array.from({ length: size }, (_, column) => Number(column === index)),
  ]);
  for (let column = 0; column < size; column += 1) {
    const pivot = rows.findIndex((row, index) => index >= column && row[column] !== 0);
    if (pivot < 0) throw new RangeError('singular GF(256) matrix');
    [rows[column], rows[pivot]] = [rows[pivot], rows[column]];
    const inverse = gfInverse(rows[column][column], reduction);
    rows[column] = rows[column].map((value) => gfMultiply(value, inverse, reduction));
    for (let row = 0; row < size; row += 1) {
      if (row === column || rows[row][column] === 0) continue;
      const factor = rows[row][column];
      rows[row] = rows[row].map(
        (value, index) => value ^ gfMultiply(factor, rows[column][index], reduction),
      );
    }
  }
  return rows.map((row) => row.slice(size));
}

function multiplyMatrices(left, right, reduction) {
  return left.map((row) => Array.from({ length: right[0].length }, (_, column) => (
    row.reduce(
      (value, element, index) => value ^ gfMultiply(element, right[index][column], reduction),
      0,
    )
  )));
}

function rfc5510Generator(recoveryCount, fragmentCount) {
  const vandermonde = Array.from({ length: recoveryCount }, (_, row) => (
    Array.from({ length: fragmentCount }, (_, column) => gfPower(2, (row * column) % 255, 0x1d))
  ));
  const square = vandermonde.map((row) => row.slice(0, recoveryCount));
  return multiplyMatrices(invertMatrix(square, 0x1d), vandermonde, 0x1d);
}

function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function sha3_512(bytes) {
  return createHash('sha3-512').update(bytes).digest('hex');
}

function u16(value) {
  const bytes = new Uint8Array(2);
  new DataView(bytes.buffer).setUint16(0, value, false);
  return bytes;
}

function u32(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}

function u64(value) {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value), false);
  return bytes;
}

function concatenate(parts) {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

function equalBytes(left, right) {
  return left.byteLength === right.byteLength
    && left.every((value, index) => value === right[index]);
}

function combinations(values, size, start = 0, prefix = [], output = []) {
  if (prefix.length === size) {
    output.push(prefix);
    return output;
  }
  for (let index = start; index <= values.length - (size - prefix.length); index += 1) {
    combinations(values, size, index + 1, [...prefix, values[index]], output);
  }
  return output;
}

function evaluatePolynomial(secret, coefficientRows, coordinate) {
  const evaluations = new Uint8Array(secret.byteLength);
  for (let byteIndex = 0; byteIndex < secret.byteLength; byteIndex += 1) {
    let value = secret[byteIndex];
    let power = coordinate;
    for (const coefficients of coefficientRows) {
      value ^= gfMultiply(coefficients[byteIndex], power, 0x1b);
      power = gfMultiply(power, coordinate, 0x1b);
    }
    evaluations[byteIndex] = value;
  }
  return evaluations;
}

function interpolateSharesAt(shares, coordinate) {
  const output = new Uint8Array(32);
  for (let byteIndex = 0; byteIndex < output.byteLength; byteIndex += 1) {
    for (let shareIndex = 0; shareIndex < shares.length; shareIndex += 1) {
      const current = shares[shareIndex];
      let basis = 1;
      for (let otherIndex = 0; otherIndex < shares.length; otherIndex += 1) {
        if (shareIndex === otherIndex) continue;
        const other = shares[otherIndex];
        const denominator = current.coordinate ^ other.coordinate;
        basis = gfMultiply(
          basis,
          gfMultiply(coordinate ^ other.coordinate, gfInverse(denominator, 0x1b), 0x1b),
          0x1b,
        );
      }
      output[byteIndex] ^= gfMultiply(current.evaluations[byteIndex], basis, 0x1b);
    }
  }
  return output;
}

function qvshVector({ caseId, coefficientRows, secret, shareCount, threshold }) {
  const workingShares = Array.from({ length: shareCount }, (_, index) => index + 1).map((coordinate) => {
    const evaluations = evaluatePolynomial(secret, coefficientRows, coordinate);
    const wire = concatenate([
      Buffer.from('QVSH', 'ascii'),
      u16(1),
      u16(0),
      Uint8Array.of(coordinate),
      evaluations,
    ]);
    return {
      coordinate,
      evaluations,
      evaluationsHex: toHex(evaluations),
      wireHex: toHex(wire),
    };
  });
  const recoverySubsets = combinations(workingShares, threshold).map((subset) => {
    const recovered = interpolateSharesAt(subset, 0);
    if (!equalBytes(recovered, secret)) throw new Error(`${caseId} Shamir recovery failed`);
    return {
      coordinates: subset.map(({ coordinate }) => coordinate),
      recoveredSecretHex: toHex(recovered),
    };
  });
  const basis = workingShares.slice(0, threshold);
  for (const extra of workingShares.slice(threshold)) {
    if (!equalBytes(interpolateSharesAt(basis, extra.coordinate), extra.evaluations)) {
      throw new Error(`${caseId} Shamir extra-share consistency failed`);
    }
  }
  const duplicate = workingShares.at(-1);
  const shares = workingShares.map(({ coordinate, evaluationsHex, wireHex }) => ({
    coordinate,
    evaluationsHex,
    wireHex,
  }));
  return {
    caseId,
    coefficientRowsHex: coefficientRows.map(toHex),
    duplicateIdenticalExtra: {
      disposition: 'accept-count-once-after-byte-identical-check',
      duplicateCoordinate: duplicate.coordinate,
      duplicateWireHex: duplicate.wireHex,
      inputCoordinates: [...shares.map(({ coordinate }) => coordinate), duplicate.coordinate],
      recoveredSecretHex: toHex(interpolateSharesAt(basis, 0)),
      uniqueCoordinates: shares.map(({ coordinate }) => coordinate),
    },
    profileId: 'QV-SHAMIR-GF256-AES-POLY-11B-SHARE-32-v1',
    recoverySubsets,
    secretHex: toHex(secret),
    shares,
    shareCount,
    threshold,
  };
}

function qvfrHeader({ blockCount, fragmentCount, fragmentIndex, originalLength, recoveryCount }) {
  return concatenate([
    Buffer.from('QVFR', 'ascii'),
    u16(1),
    u16(0),
    u16(1),
    Uint8Array.of(fragmentIndex, recoveryCount, fragmentCount, 8),
    u16(0),
    u32(SYMBOL_BYTES),
    u64(originalLength),
    u64(blockCount),
  ]);
}

function deterministicSource(length, recoveryCount, fragmentCount) {
  return Uint8Array.from({ length }, (_, index) => (
    ((197 * index) + (29 * Math.floor(index / 256)) + (17 * recoveryCount) + fragmentCount) & 0xff
  ));
}

function encodeFragmentBodies(padded, recoveryCount, fragmentCount, generator) {
  const blockCount = padded.byteLength / (recoveryCount * SYMBOL_BYTES);
  const bodies = Array.from({ length: fragmentCount }, () => new Uint8Array(blockCount * SYMBOL_BYTES));
  for (let block = 0; block < blockCount; block += 1) {
    for (let offset = 0; offset < SYMBOL_BYTES; offset += 1) {
      const sourceRow = Array.from({ length: recoveryCount }, (_, column) => (
        padded[((block * recoveryCount) + column) * SYMBOL_BYTES + offset]
      ));
      for (let fragment = 0; fragment < fragmentCount; fragment += 1) {
        bodies[fragment][block * SYMBOL_BYTES + offset] = sourceRow.reduce(
          (value, element, column) => value ^ gfMultiply(element, generator[column][fragment], 0x1d),
          0,
        );
      }
    }
  }
  return bodies;
}

function decodeFragmentSubset({ bodies, fragmentIndices, generator, recoveryCount }) {
  const selected = generator.map((row) => fragmentIndices.map((index) => row[index]));
  const decodingMatrix = invertMatrix(selected, 0x1d);
  const blockCount = bodies[0].byteLength / SYMBOL_BYTES;
  const padded = new Uint8Array(blockCount * recoveryCount * SYMBOL_BYTES);
  for (let block = 0; block < blockCount; block += 1) {
    for (let offset = 0; offset < SYMBOL_BYTES; offset += 1) {
      const received = fragmentIndices.map((index) => bodies[index][block * SYMBOL_BYTES + offset]);
      for (let sourceIndex = 0; sourceIndex < recoveryCount; sourceIndex += 1) {
        padded[((block * recoveryCount) + sourceIndex) * SYMBOL_BYTES + offset] = received.reduce(
          (value, element, index) => value ^ gfMultiply(
            element,
            decodingMatrix[index][sourceIndex],
            0x1d,
          ),
          0,
        );
      }
    }
  }
  return { decodingMatrix, padded };
}

function qvfrVector({ caseId, fragmentCount, originalLength, recoveryCount, residueClass }) {
  const generator = rfc5510Generator(recoveryCount, fragmentCount);
  const source = deterministicSource(originalLength, recoveryCount, fragmentCount);
  const blockCount = Math.ceil(source.byteLength / (recoveryCount * SYMBOL_BYTES));
  const padded = new Uint8Array(blockCount * recoveryCount * SYMBOL_BYTES);
  padded.set(source);
  const bodies = encodeFragmentBodies(padded, recoveryCount, fragmentCount, generator);
  const fragments = bodies.map((body, fragmentIndex) => {
    const frame = concatenate([
      qvfrHeader({
        blockCount,
        fragmentCount,
        fragmentIndex,
        originalLength: source.byteLength,
        recoveryCount,
      }),
      body,
    ]);
    return {
      bodySha3_512: sha3_512(body),
      fragmentIndex,
      frameHex: toHex(frame),
      frameSha3_512: sha3_512(frame),
    };
  });
  const recoverySubsets = combinations(
    Array.from({ length: fragmentCount }, (_, index) => index),
    recoveryCount,
  ).map((fragmentIndices) => {
    const { decodingMatrix, padded: recovered } = decodeFragmentSubset({
      bodies,
      fragmentIndices,
      generator,
      recoveryCount,
    });
    if (!equalBytes(recovered, padded)) throw new Error(`${caseId} erasure recovery failed`);
    const virtualTail = recovered.subarray(originalLength);
    if (virtualTail.some((value) => value !== 0)) throw new Error(`${caseId} virtual tail is nonzero`);
    return {
      decodingMatrixHexRows: decodingMatrix.map((row) => toHex(row)),
      fragmentIndices,
      recoveredOriginalSha3_512: sha3_512(recovered.subarray(0, originalLength)),
      recoveredPaddedSha3_512: sha3_512(recovered),
      virtualTailAllZero: true,
      virtualTailBytes: virtualTail.byteLength,
    };
  });
  const sourceBlockBytes = recoveryCount * SYMBOL_BYTES;
  return {
    blockCount,
    caseId,
    fragmentCount,
    fragments,
    generatorMatrixHexRows: generator.map((row) => toHex(row)),
    originalHex: toHex(source),
    originalLength: source.byteLength,
    originalLengthModSourceBlockBytes: source.byteLength % sourceBlockBytes,
    profileId: 'QV-RS-GF256-RFC5510-E4096-FRAGMENT-v1',
    recoverySubsets,
    recoveryCount,
    residueClass,
    sourceBlockBytes,
    sourcePattern: 'byte[i]=(197*i+29*floor(i/256)+17*recoveryCount+fragmentCount) mod 256',
    sourceSha3_512: sha3_512(source),
    sourceSymbolBytes: SYMBOL_BYTES,
    paddedSourceSha3_512: sha3_512(padded),
    virtualPaddingBytes: padded.byteLength - source.byteLength,
  };
}

function qvfrResidueVectors(recoveryCount, fragmentCount) {
  const sourceBlockBytes = recoveryCount * SYMBOL_BYTES;
  return [
    ['mod-zero', sourceBlockBytes],
    ['mod-one', sourceBlockBytes + 1],
    ['mod-last-byte', (2 * sourceBlockBytes) - 1],
  ].map(([residueClass, originalLength]) => qvfrVector({
    caseId: `k${recoveryCount}-n${fragmentCount}-${residueClass}`,
    fragmentCount,
    originalLength,
    recoveryCount,
    residueClass,
  }));
}

function inverseCases(values, reduction) {
  return [
    { outcome: 'error-zero-has-no-inverse', value: 0 },
    ...values.map((value) => {
      const inverse = gfInverse(value, reduction);
      return {
        inverse,
        outcome: 'value',
        product: gfMultiply(value, inverse, reduction),
        value,
      };
    }),
  ];
}

export function buildV3M2MathKats() {
  const shamirMultiplicationInputs = [
    [0x00, 0xff],
    [0x01, 0xff],
    [0x02, 0x80],
    [0x03, 0x57],
    [0x53, 0xca],
    [0xff, 0xff],
  ];
  const rfcMultiplicationInputs = [
    [0x00, 0xff],
    [0x01, 0xff],
    [0x02, 0x80],
    [0x03, 0x57],
    [0x53, 0xca],
    [0xff, 0xff],
  ];
  return {
    format: 'quantum-vault-v3-m2-mathematics-kat/v1',
    status: 'proposed-disabled-reference-vectors-not-independent-evidence',
    erasure: {
      alphaPowers0Through11Hex: toHex(Uint8Array.from({ length: 12 }, (_, exponent) => (
        gfPower(2, exponent, 0x1d)
      ))),
      fieldMultiplications: rfcMultiplicationInputs.map(([left, right]) => ({
        left,
        result: gfMultiply(left, right, 0x1d),
        right,
      })),
      fieldInverseCases: inverseCases([1, 2, 3, 0x53, 0x80, 0xfe, 0xff], 0x1d),
      generatorK2N3HexRows: rfc5510Generator(2, 3).map((row) => toHex(row)),
      generatorK3N5HexRows: rfc5510Generator(3, 5).map((row) => toHex(row)),
      qvfrCases: [
        ...qvfrResidueVectors(2, 3),
        ...qvfrResidueVectors(3, 5),
      ],
      vandermondeHighIndexBoundary: {
        column: 254,
        reducedExponent: (253 * 254) % 255,
        row: 253,
        unreducedExponent: 253 * 254,
        value: gfPower(2, 253 * 254, 0x1d),
      },
    },
    shamir: {
      fieldInverseCases: inverseCases([1, 2, 3, 0x53, 0x80, 0xfe, 0xff], 0x1b),
      fieldMultiplications: shamirMultiplicationInputs.map(([left, right]) => ({
        left,
        result: gfMultiply(left, right, 0x1b),
        right,
      })),
      qvshCases: [
        qvshVector({
          caseId: 'threshold-2-share-count-3',
          coefficientRows: [Uint8Array.from({ length: 32 }, (_, index) => 0x20 + index)],
          secret: Uint8Array.from({ length: 32 }, (_, index) => index),
          shareCount: 3,
          threshold: 2,
        }),
        qvshVector({
          caseId: 'threshold-3-share-count-5',
          coefficientRows: [
            Uint8Array.from({ length: 32 }, (_, index) => (index % 7 === 0 ? 0 : 0x80 + index)),
            Uint8Array.from({ length: 32 }, (_, index) => (index % 5 === 0 ? 0 : 0xff - index)),
          ],
          secret: Uint8Array.from({ length: 32 }, (_, index) => 0xff - index),
          shareCount: 5,
          threshold: 3,
        }),
      ],
    },
  };
}

async function main() {
  const expected = `${JSON.stringify(buildV3M2MathKats(), null, 2)}\n`;
  if (process.argv.includes('--verify')) {
    const actual = await readFile(outputPath, 'utf8');
    if (actual !== expected) throw new Error('V3 M2 mathematics KAT corpus is stale');
    const parsed = JSON.parse(actual);
    const digest = sha3_512(canonicalizeJsonToBytes(parsed));
    console.log(`V3 M2 mathematics KATs: VERIFIED PROPOSED-DISABLED (${digest})`);
    return;
  }
  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, expected, { encoding: 'utf8', flag: 'w' });
  console.log(`V3 M2 mathematics KATs: GENERATED ${outputPath}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(`V3 M2 mathematics KATs: FAIL: ${error.message}`);
    process.exit(1);
  });
}
