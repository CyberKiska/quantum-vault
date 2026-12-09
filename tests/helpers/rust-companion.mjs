// Locates the independent Rust companion for cross-reader tests.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repository = fileURLToPath(new URL('../../', import.meta.url));
const siblings = ['../qv-rs', '../qv-cli'].map((name) => path.resolve(repository, name));

export const rustCompanionRoot = process.env.QV_M2_RUST_ROOT
  ?? siblings.find((candidate) => fs.existsSync(path.join(candidate, 'Cargo.toml')))
  ?? siblings[0];

export const sharedKitCases = path.join(rustCompanionRoot, 'crates/qvault-cli/tests/data/v3-kit-cases');

export const rustCompanionBinary = process.env.QV_M3_RUST_BIN
  ?? path.join(rustCompanionRoot, 'target/debug/qvault-cli');

// A skip reason when the prebuilt binary is absent; QV_REQUIRE_RUST=1 makes its absence fatal.
export function rustBinarySkip() {
  if (fs.existsSync(rustCompanionBinary)) return false;
  const reason = `Rust companion binary not found at ${rustCompanionBinary}; `
    + 'run `cargo build --locked --offline -p qvault-cli` in the companion or set QV_M3_RUST_BIN';
  if (process.env.QV_REQUIRE_RUST === '1') throw new Error(reason);
  return reason;
}
