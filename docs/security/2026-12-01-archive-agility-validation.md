# Offline archive agility validation

**2026-12-01, synthetic data.** The [ADR and roadmap](../adr/2026-12-01-offline-archive-agility.md) describe the proposed production decisions. The experiment checks whether both readers can require two ordinary QSIG responses for the same independently pinned decision, reject the loss of either component, and report the mathematical result separately from authorization.

## Historical source and toolchain (1 December 2026)

| Repository | Upstream V3 tip | Included handoff | P0 baseline |
| --- | --- | --- | --- |
| CyberKiska/quantum-vault | `ee680cf51869a1c6965970fe336946281ad6480c` | [#36](https://github.com/CyberKiska/quantum-vault/pull/36), `56589981407e8e7e1f26a8e1caf0d56accf93058` | [#37](https://github.com/CyberKiska/quantum-vault/pull/37), `76322eee4779465714e2ffe62a2b239550a4ffe2` |
| CyberKiska/qv-rs | `38e633f280aca36d5b8c5dcad01b3867f75fa2ce` | [#29](https://github.com/CyberKiska/qv-rs/pull/29), `a4bf5d278524a89c75a0219f4533b94e37348422` | [#30](https://github.com/CyberKiska/qv-rs/pull/30), `6ea678c3734aaabe00abd92d865d543083d7ca0a` |

All four prerequisites were open. Git ancestry confirmed each handoff was present in its P0 head. Both new branches use the respective P0 fork branch as their review base. Executable changes under test are JS `989c7912997e8153ce0288d5fb3475575b3e292f` and Rust `97a31597e1d105117803abb39b007055938af682`. The new work is confined to documentation, synthetic fixtures and tests.

Host was macOS 27.2.1, build `26B131`, arm64, Apple clang 21.0.0. Node v26.13.0, OpenSSL 3.5.9, npm 11.20.0, Noble 0.7.0. Rust 1.99.0 (`b940084d7`), cargo 1.99.0 (`5f94df478`), fips203 0.4.3 and fips204 0.4.6. The Rust static libcrypto SHA-256 was `0ef61ae3c87761cd299272673d720619a9f84ae89e27ab2f4286bb7b3022d61f`, built from OpenSSL source archive SHA-256 `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a`. The creator's gated macOS arm64/APFS tuple requires `24G830`.

## Shared experiment

The independent local expectation contains a policy pin, an archive-state reference and a governance root. The synthetic policy commits its domain, version, generation, epoch, purpose, ALL rule and ordered suite/key-reference pairs. Both signatures bind the same decision through that policy digest and sign their own exact canonical QSIG input. Embedded public keys must derive the references in the expected requests. The experiment uses Pure ML-DSA-87 and Pure SLH-DSA-SHA2-256s with empty native contexts. The private signing material derives from intentionally public synthetic seeds. The fixture contains only the policy and public carriers. [Generator](../../tests/fixtures/archive-agility/generate.mjs) · [JS test](../../tests/core/v3-archive-agility-evidence.test.mjs) · [Rust test](https://github.com/CyberKiska/qv-rs/blob/97a31597e1d105117803abb39b007055938af682/crates/qvault-core/tests/v3_archive_agility_evidence.rs)

The JS generator reproduces the 53,542-byte fixture. Both copies have SHA-256 `65a9ca33febe05e936fd6ae2b9385d890e7ae1f94ea93c18ded2852aeb582a1d`. The test policy reference uses a separate experimental domain and SHA3-512 over a fixed ASCII prefix followed by canonical JSON. Rust independently reconstructs the restricted ASCII/integer fixture using sorted JSON members. A production policy needs an assigned preimage, schema, parser and resource profile. The experiment assigns no wire code or authority.

| Observation | Result |
| --- | --- |
| Both signatures over one independently selected decision | JS and Rust verified the pair and left authorization unevaluated. JS uses Node/OpenSSL for both verifiers. Rust uses fips204 and OpenSSL respectively. |
| Downgrade and replay | Missing, extra, swapped and duplicate responses failed. Independently valid single-suite responses from the older corpus failed the paired request. Changed target, roster and epoch failed, including replay under a separately updated policy pin. |
| Invalid math and unsupported policy | Corrupting either signature failed. The readers refused unknown policy versions and ANY even with a newly supplied matching pin. JS also checked changed governance, suite label and embedded keys. |
| Provider absence | Each JS adapter was faulted separately at its verify call. Rust simulated the failure at verifier dispatch. Both aborted. Native cryptographic verification handled positive and bad-signature cases. These injections do not test physical leakage, real module unload or a malicious provider returning success. |

The original P0 public corpus also had one pre-existing parity failure. The Rust mirror contained the SLH vector but omitted its entry in `v3/index.json`. We compared every file, independently hashed the named fixture and the JS P0 index, then synchronized the six-line entry and its Rust test pin. The exact-byte oracle and closed-handler-inventory test both passed. The experimental pair remains outside this registry. [Repair](https://github.com/CyberKiska/qv-rs/commit/89c9796148b4660470b58f584302ad58d123bd85)

## Reproduction and scope

Use adjacent checkouts with the above toolchains, preinstalled locked dependencies, the pinned static OpenSSL build and the project-required local test inputs. From the JS checkout, in a shell with pipefail support:

```sh
set -o pipefail
export QV_M2_RUST_ROOT="$(cd ../qv-rs && pwd)"
node tests/fixtures/archive-agility/generate.mjs | cmp - tests/fixtures/archive-agility/and-policy-v1.json
cmp tests/fixtures/archive-agility/and-policy-v1.json ../qv-rs/crates/qvault-core/tests/data/archive-agility/and-policy-v1.json
shasum -a 256 tests/fixtures/archive-agility/and-policy-v1.json
node --test tests/core/v3-archive-agility-evidence.test.mjs tests/core/qsig-v3.test.mjs tests/core/qsig-slh-dsa-v3.test.mjs
npm_config_offline=true npm run check
CARGO_NET_OFFLINE=true npm_config_offline=true npm run v3:m2-complete
npm run v3:g0-readiness
```

The focused JS run passed 20/20, including seven new cases. The full JS check passed, with 928 core, 80 local prerequisite and 59 CLI tests passing. Two core and seven CLI tests skipped their guarded paths. The phase remained exploratory with zero enabled provider operations. G0 reported blocked as expected. M2 passed all 18 commands including the 8,388,608-byte maximum recovery with RSS sampling. The sandbox denied the host's process-memory sampler. The same offline test ran with its child-process RSS measurement available. G0 and provider eligibility remained unchanged.

On this unqualified OS build, a fresh packaged reader also ran the repository's shared recovery cases using the invocation-local acknowledgement:

```sh
agility_scratch=$(mktemp -d /private/tmp/qv-agility-reader.XXXXXX)
node scripts/build-v3-offline-reader.mjs "$agility_scratch/reader"
QV_M3_READER="$agility_scratch/reader" QV_M3_ACK_UNQUALIFIED_RECOVERY=1 node --test tests/cli/v3-m3-kit-cases.test.mjs
```

Nine passed, including all owner, custodian and transparent threshold pairs, independent pin refusal and restored bytes. One opt-in terminal test skipped. The regular CLI suite also exercised its packaged QVCT recovery test with asymmetric APIs disabled. A fresh full-kit creation drill on the qualified OS build, a physically disconnected second machine, separate custody sites and real media/power-loss testing remain outstanding.

From the Rust checkout:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test -p qvault-core --features deterministic-test-vectors --locked --offline --test v3_archive_agility_evidence
cargo test -p qvault-core --no-default-features --locked --offline --test v3_archive_agility_evidence
cargo test --workspace --locked --offline
cargo test --workspace --all-features --locked --offline
QV_ORACLE_ROOT="$(cd ../quantum-vault && pwd)" cargo test -p qvault-core --locked --offline --test corpus_oracle_parity corpus_bytes_match_oracle_when_qv_oracle_root_set -- --ignored --exact
cargo tree -p qvault-cli --no-default-features --edges normal,features --locked --offline
```

Formatting, Clippy and oracle parity passed. The feature-gated experiment passed 5/5 and ran zero cases without that feature. Default workspace tests passed 224 with three ignored. All features passed 236 with four ignored. The default CLI dependency tree excluded the deterministic-vector feature. All four distinct ignored cases were exercised separately, including oracle parity and three 8 MiB core and CLI recoveries using the public JS corpus builder. The 8 MiB measurement is a reader limit. P0's personal writer accepts one entry up to 2,000,000 bytes. cargo-deny 0.20.2 passed `cargo-deny --locked --offline check` after `cargo-deny fetch db` at RustSec revision `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`, with duplicate-dependency and unused-license-allowance warnings. Source-side provider validation, signer qualification, independent decision authority and release remain separate gates.

## Primitive timings

Observed medians in milliseconds on this one arm64 development host. Each iteration generated a fresh in-memory key. One warm-up iteration preceded eleven samples. The message was 1,024 bytes. These figures compare native operations and exclude vault framing, custody I/O, high-percentile latency and hostile inputs.

| Node/OpenSSL operation | Key generation | Encapsulation or signing | Decapsulation or verification |
| --- | ---: | ---: | ---: |
| ML-KEM-1024 | 0.041 | 0.023 | 0.028 |
| ML-DSA-87 | 0.133 | 0.351 | 0.140 |
| SLH-DSA-SHA2-256s | 22.230 | 307.319 | 0.454 |

Reproduce with the pinned `node` and the following CommonJS program:

```js
const c = require('node:crypto');
const assert = require('node:assert/strict');
const { performance } = require('node:perf_hooks');
const message = Buffer.alloc(1024, 0x51);
for (const type of ['ml-kem-1024', 'ml-dsa-87', 'slh-dsa-sha2-256s']) {
  const timings = [[], [], []];
  for (let i = 0; i < 12; i++) {
    const a = performance.now();
    const pair = c.generateKeyPairSync(type);
    const b = performance.now();
    const kem = type === 'ml-kem-1024';
    const result = kem ? c.encapsulate(pair.publicKey) : c.sign(null, message, pair.privateKey);
    const d = performance.now();
    const ok = kem ? c.decapsulate(pair.privateKey, result.ciphertext).equals(result.sharedKey)
                   : c.verify(null, message, pair.publicKey, result);
    const e = performance.now();
    assert(ok);
    if (i > 0) [b - a, d - b, e - d].forEach((v, j) => timings[j].push(v));
  }
  console.log(type, timings.map(t => t.sort((x, y) => x - y)[5].toFixed(3)).join(' '));
}
```
