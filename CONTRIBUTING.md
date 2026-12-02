# Contributing

Create a focused branch and open a pull request for review. External contributors can work from a fork. Use the Node version in `.nvmrc` and npm version declared in `package.json`.

```sh
npm ci
npm run test:core
npm run test:cli
npm run corpus:verify
npm run v3:format-spec
```

For changes to the self-contained launcher, build a fresh directory and test its actual `qv` entry point. Platform-specific drills and the observed qualification limits are documented in the [offline kit guide](docs/v3-offline-kit.md).

For wire-format changes, keep the registries, specification, vectors and companion reader consistent. Use synthetic inputs in tests and published examples.
