import assert from 'node:assert/strict';
import test from 'node:test';
import {
  OPENSSL_PUBLIC_VECTORS,
  OPENSSL_PUBLIC_VECTOR_PROVENANCE,
  parseArguments,
  runOpenSslPublicProbes,
} from '../../scripts/probe-v3-provider-candidates.mjs';

function successfulRunner({ corruptSize = null, forceShortPrefix = false, observedOptions = [] } = {}) {
  return (_command, args, options) => {
    observedOptions.push(options);
    if (args[0] === 'version') {
      return { status: 0, stdout: 'OpenSSL 3.6.3 9 Jun 2026\n', stderr: '' };
    }
    if (args[0] === 'dgst') {
      return { status: 0, stdout: Buffer.from(OPENSSL_PUBLIC_VECTORS.sha3Empty, 'hex'), stderr: Buffer.alloc(0) };
    }
    const sizeOptionIndex = args.indexOf('-macopt', args.indexOf('-macopt') + 1);
    const macOptions = args.filter((value, index) => args[index - 1] === '-macopt');
    const size = Number(macOptions.find((value) => value.startsWith('size:'))?.slice(5));
    const expected = size === 8 && forceShortPrefix
      ? OPENSSL_PUBLIC_VECTORS.kmacL256.slice(0, 16)
      : size === 8
      ? OPENSSL_PUBLIC_VECTORS.kmacL64
      : size === 32
        ? OPENSSL_PUBLIC_VECTORS.kmacL256
        : OPENSSL_PUBLIC_VECTORS.kmacNistL512;
    const output = Buffer.from(expected, 'hex');
    if (corruptSize === size) output[0] ^= 0xff;
    assert.notEqual(sizeOptionIndex, -1);
    return { status: 0, stdout: output, stderr: Buffer.alloc(0) };
  };
}

test('OpenSSL public probes cover SHA3 and exact fixed-output KMAC without qualification', () => {
  const observedOptions = [];
  const report = runOpenSslPublicProbes(successfulRunner({ observedOptions }));
  assert.equal(report.runtime.kind, 'openssl');
  assert.equal(report.runtime.version, '3.6.3');
  assert.equal(report.publicProbes.length, 5);
  assert(report.publicProbes.every((probe) => probe.result === 'pass'));
  assert.equal(report.qualification.result, 'unsupported-for-release');
  assert(report.qualification.reasons.includes('openssl-runtime-candidate-is-unpinned-and-unselected'));
  assert(report.qualification.reasons.includes('complete-openssl-operation-and-cross-provider-corpus-absent'));
  assert.equal(report.publicVectorProvenance, OPENSSL_PUBLIC_VECTOR_PROVENANCE);
  assert(observedOptions.every((options) => options.timeout === 10_000 && options.killSignal === 'SIGKILL'));
});

test('OpenSSL probe checks short KMAC outputs against one another, not only the long sample', () => {
  const report = runOpenSslPublicProbes(successfulRunner({ forceShortPrefix: true }));
  assert.equal(
    report.publicProbes.find((probe) => probe.id === 'openssl-kmac256-public-non-prefix').result,
    'fail',
  );
});

test('OpenSSL probe reports a fixed-output mismatch without promoting partial evidence', () => {
  const report = runOpenSslPublicProbes(successfulRunner({ corruptSize: 32 }));
  assert.equal(
    report.publicProbes.find((probe) => probe.id === 'openssl-kmac256-l256-public-fixed-output').result,
    'fail',
  );
  assert.equal(report.qualification.result, 'unsupported-for-release');
  assert(report.qualification.reasons.includes('one-or-more-public-probes-failed'));
});

test('provider probe CLI accepts OpenSSL only as an explicit runtime', () => {
  assert.equal(parseArguments(['--runtime=openssl']).runtime, 'openssl');
  assert.throws(() => parseArguments(['--runtime=unknown']), /unsupported runtime unknown/);
});
