import { lstatSync, realpathSync } from 'node:fs';
import { join } from 'node:path';

export const V3_PRIVATE_HANDOFF_ABSENT = 'private handoff absent';

const decisions = join(import.meta.dirname, '..', '..', 'docs/internal/rework-v3/decisions');

// The ignored private handoff is absent from a clean clone and from CI.
export function hasV3PrivateHandoff() {
  try {
    return lstatSync(decisions).isDirectory() && realpathSync(decisions) === decisions;
  } catch {
    return false;
  }
}

// Options for a test that reads private sources: skipped, with a reason, when absent.
export const privateHandoff = Object.freeze(
  hasV3PrivateHandoff() ? {} : { skip: V3_PRIVATE_HANDOFF_ABSENT },
);
