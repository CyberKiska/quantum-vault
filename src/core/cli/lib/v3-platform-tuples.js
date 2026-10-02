// The one place that names the qualified platform tuple. A tuple is qualified
// (listed here), unqualified (same OS family and architecture, another build) or
// unsupported (no implementation). Qualification makes creation and publication
// claims true; recovery may also run unqualified, by explicit acknowledgement.
export const V3_QUALIFIED_PLATFORM_TUPLES = Object.freeze([
  Object.freeze({ platform: 'darwin', arch: 'arm64', osBuild: '24G830', filesystem: 'local-apfs' }),
]);

export function classifyExploratoryV3Platform({ platform, arch, osBuild }) {
  if (platform !== 'darwin' || arch !== 'arm64' || typeof osBuild !== 'string'
    || !/^[0-9A-Za-z]{1,16}$/.test(osBuild)) return 'unsupported';
  return V3_QUALIFIED_PLATFORM_TUPLES.some((tuple) => tuple.platform === platform
    && tuple.arch === arch && tuple.osBuild === osBuild) ? 'qualified' : 'unqualified';
}

// `adapter.osBuild` is the build the native adapter observed; the decision is
// made here, never inferred from the environment or retried in another mode.
export function exploratoryV3AdapterEnvironment(adapter) {
  const environment = classifyExploratoryV3Platform({ platform: process.platform, arch: process.arch,
    osBuild: adapter?.osBuild });
  if (environment === 'unsupported') throw new Error('unsupported file adapter tuple');
  return environment;
}
