# Release and offline build verification

Quantum Vault builds are deterministic when the source tree, lockfile,
toolchain, base path, and `BUILD_TIMESTAMP` are fixed. The release gate proves
this by building twice in separate temporary directories and comparing every
emitted byte:

```bash
npm ci
npm run release:repro
```

The deployed directory contains `BUILD.manifest.json` and the standalone
`verify-build.mjs` verifier. On an offline machine with Node.js installed:

```bash
cd /path/to/copied-quantum-vault-build
node verify-build.mjs .
```

The verifier rejects symbolic links, unsafe or duplicate manifest paths,
missing or additional files, size mismatches, and SHA-256 or SHA3-512 digest
mismatches. It prints the SHA-256 digest of `BUILD.manifest.json`; compare that
digest with the value recorded by the trusted build workflow or another
independent channel.

This proves artifact-set integrity relative to the manifest. Until release
signing is introduced, a manifest obtained through the same compromised channel
does not independently prove publisher authenticity.

Deployments should also send this response header because `frame-ancestors`
cannot be enforced from an HTML CSP meta element:

```text
Content-Security-Policy: default-src 'self'; connect-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

The browser additionally refuses to initialize when embedded, covering static
hosts that cannot configure response headers. The response header remains the
preferred control.
