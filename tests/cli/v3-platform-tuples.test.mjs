import assert from 'node:assert/strict';
import test from 'node:test';
import { classifyExploratoryV3Platform, exploratoryV3AdapterEnvironment } from '../../src/core/cli/lib/v3-platform-tuples.js';

test('macOS arm64 is supported on every OS build and everything else is unsupported', () => {
  const darwin = { platform: 'darwin', arch: 'arm64' };
  for (const osBuild of ['26B131', '26B130', '26b131', '24G830', '25A354', 'A', '0', '99Z999']) {
    assert.equal(classifyExploratoryV3Platform({ ...darwin, osBuild }), 'qualified', osBuild);
  }
  for (const tuple of [{ platform: 'darwin', arch: 'x64', osBuild: '26B131' }, { platform: 'linux', arch: 'arm64', osBuild: '26B131' },
    { platform: 'win32', arch: 'x64', osBuild: '26B131' }, { ...darwin }, { ...darwin, osBuild: '' }, { ...darwin, osBuild: 7 },
    { ...darwin, osBuild: '26B131\n' }, { ...darwin, osBuild: '26 B131' }, { ...darwin, osBuild: 'x'.repeat(17) }]) {
    assert.equal(classifyExploratoryV3Platform(tuple), 'unsupported', JSON.stringify(tuple));
  }
});

test('the adapter environment is decided from the observed build', () => {
  if (process.platform !== 'darwin' || process.arch !== 'arm64') {
    assert.throws(() => exploratoryV3AdapterEnvironment({ osBuild: '26B131' }), /unsupported file adapter tuple/);
    return;
  }
  assert.equal(exploratoryV3AdapterEnvironment({ osBuild: '99Z999' }), 'qualified');
  for (const adapter of [{}, { osBuild: undefined }, { osBuild: '' }, undefined, null]) {
    assert.throws(() => exploratoryV3AdapterEnvironment(adapter), /unsupported file adapter tuple/);
  }
});
