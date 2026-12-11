// The one place that names the supported platform: macOS on arm64, any OS build.
// The native adapter separately refuses anything but local APFS. Every other
// platform or architecture is unsupported (no implementation).
export function classifyExploratoryV3Platform({ platform, arch, osBuild }) {
  return platform === 'darwin' && arch === 'arm64' && typeof osBuild === 'string'
    && /^[0-9A-Za-z]{1,16}$/.test(osBuild) ? 'qualified' : 'unsupported';
}

// `adapter.osBuild` is the build the native adapter observed; the decision is
// made here, never inferred from the environment or retried in another mode.
export function exploratoryV3AdapterEnvironment(adapter) {
  const environment = classifyExploratoryV3Platform({ platform: process.platform, arch: process.arch,
    osBuild: adapter?.osBuild });
  if (environment === 'unsupported') throw new Error('unsupported file adapter tuple');
  return environment;
}
