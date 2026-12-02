if (process.version !== 'v26.13.0' || process.versions.openssl !== '3.5.9') {
  throw new Error('the lattice-disabled drill requires Node 26.13.0 / OpenSSL 3.5.9');
}

const crypto = require('node:crypto');
for (const name of ['encapsulate', 'decapsulate', 'createPrivateKey', 'createPublicKey', 'sign', 'verify']) {
  crypto[name] = () => { throw new Error(`asymmetric operation disabled: ${name}`); };
}
require('node:module').syncBuiltinESMExports();
