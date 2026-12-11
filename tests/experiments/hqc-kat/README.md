# Offline HQC v5.1 known-answer experiment

Use the pinned project Node/OpenSSL tuple and the public TypeScript implementation from [webpqc-hqc-0.1.0](https://github.com/dajiaji/webpqc/tree/e303bd06ec16c519c133366fd1726a32248876b2/packages/hqc). Fetch the source separately with `gh api repos/dajiaji/webpqc/tarball/e303bd06ec16c519c133366fd1726a32248876b2 > webpqc.tar.gz`. Its SHA-256 is `5f85ce15bb0a9394e47b32d75f7cbac0f2054a686f2ead5e2cf43014297e3da1`. The upstream repository mirrors the 100 official response vectors per parameter set from [the HQC v5.1.0 reference](https://gitlab.com/pqc-hqc/hqc/-/tree/06567ccbad10580d78dd7863b15d23f41076d57f/kats/ref). Both the pinned archive and the three fixture digests can be checked offline.

Starting with the cached archive in an empty directory, prepare its local SHA-3 sources as specified in upstream's `scripts/sync_sha3.ts`. The following POSIX commands copy the same three source files.

```sh
set -eu
test "$(shasum -a 256 webpqc.tar.gz | cut -d ' ' -f 1)" = 5f85ce15bb0a9394e47b32d75f7cbac0f2054a686f2ead5e2cf43014297e3da1
tar -xzf webpqc.tar.gz
WEBPQC="$PWD/dajiaji-webpqc-e303bd0"
mkdir -p "$WEBPQC/packages/hqc/src/sha3"
for file in keccak.ts sha3.ts utils.ts; do
  cp "$WEBPQC/packages/sha3/src/$file" "$WEBPQC/packages/hqc/src/sha3/$file"
done
```

From the JS product checkout run `node tests/experiments/hqc-kat/run.mjs "$WEBPQC" HQC-5`. HQC-1 and HQC-3 are also available by exact name. The driver checks the public/secret key pair, ciphertext and shared secret for every deterministic vector, and verifies that changing the ciphertext produces a stable distinct rejection secret. All inputs are public synthetic fixtures. This lab has no npm dependency and no product entry point. It supplies functional evidence for this parameter revision. Timing safety, provider qualification and composite-suite acceptance require separate evidence.
