import assert from 'node:assert/strict';
import test from 'node:test';
import { V3_QUALIFIED_PLATFORM_TUPLES, classifyExploratoryV3Platform,
  exploratoryV3AdapterEnvironment } from '../../src/core/cli/lib/v3-platform-tuples.js';

test('a platform tuple is qualified, unqualified or unsupported, and only the listed build is qualified', () => {
  assert.deepEqual(V3_QUALIFIED_PLATFORM_TUPLES.map(({ platform, arch, osBuild }) => [platform, arch, osBuild]),
    [['darwin', 'arm64', '26B131']]);
  const darwin = { platform: 'darwin', arch: 'arm64' };
  assert.equal(classifyExploratoryV3Platform({ ...darwin, osBuild: '26B131' }), 'qualified');
  for (const osBuild of ['26B130', '26B132', '26b131', '24G830', '25A354', 'A', '0']) {
    assert.equal(classifyExploratoryV3Platform({ ...darwin, osBuild }), 'unqualified', osBuild);
  }
  for (const tuple of [{ platform: 'darwin', arch: 'x64', osBuild: '26B131' }, { platform: 'linux', arch: 'arm64', osBuild: '26B131' },
    { platform: 'win32', arch: 'x64', osBuild: '26B131' }, { ...darwin }, { ...darwin, osBuild: '' }, { ...darwin, osBuild: 7 },
    { ...darwin, osBuild: '26B131\n' }, { ...darwin, osBuild: '26 B131' }, { ...darwin, osBuild: 'x'.repeat(17) }]) {
    assert.equal(classifyExploratoryV3Platform(tuple), 'unsupported', JSON.stringify(tuple));
  }
});

test('the adapter environment is decided from the observed build and never from the process environment', () => {
  const onDarwinArm64 = process.platform === 'darwin' && process.arch === 'arm64';
  if (!onDarwinArm64) {
    assert.throws(() => exploratoryV3AdapterEnvironment({ osBuild: '26B131' }), /unsupported file adapter tuple/);
    return;
  }
  assert.equal(exploratoryV3AdapterEnvironment({ osBuild: '26B131' }), 'qualified');
  assert.equal(exploratoryV3AdapterEnvironment({ osBuild: '99Z999' }), 'unqualified');
  for (const adapter of [{}, { osBuild: undefined }, undefined, null]) {
    assert.throws(() => exploratoryV3AdapterEnvironment(adapter), /unsupported file adapter tuple/);
  }
  const saved = process.env.QV_ACKNOWLEDGE_UNQUALIFIED_ENVIRONMENT;
  process.env.QV_ACKNOWLEDGE_UNQUALIFIED_ENVIRONMENT = '1';
  try { assert.equal(exploratoryV3AdapterEnvironment({ osBuild: '99Z999' }), 'unqualified'); }
  finally { if (saved === undefined) delete process.env.QV_ACKNOWLEDGE_UNQUALIFIED_ENVIRONMENT; else process.env.QV_ACKNOWLEDGE_UNQUALIFIED_ENVIRONMENT = saved; }
});
