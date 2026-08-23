# Quantum Vault v3 browser execution groundwork

Status: candidate qualification contract only; no browser/runtime/version tuple is qualified

`qualification-plan.json` closes the required distribution modes, clean-profile state, execution order, persistence surfaces, and negative cases for R3-GW-10. `browser-persistence-surface-inventory.schema.json` is the proposed result shape for one exact tuple. `sentinels.json` contains deterministic, public, test-only byte patterns for full-profile leakage scans; they are never production secrets or key material.

Run `npm run v3:browser-contract` to verify that all modes remain disabled, every required writable surface is classified, networking is denied before local provisioning, only an explicit final encrypted-artifact transaction may persist, and no tuple is represented as qualified.

The ledger does not establish that Chromium, Firefox, WebKit, Safari, a packaged application, loopback launch, or local PWA is safe. Qualification still requires exact locally preserved build bytes and identity, a newly empty browser profile, per-surface write spies, secure-context and cryptographic probes, restart/cold create and restore, and a complete crash/restart profile scan for the exact runtime tuple.
