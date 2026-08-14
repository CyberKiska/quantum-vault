import {
    MAX_BROWSER_EXPORT_AGGREGATE_BYTES,
    MAX_BROWSER_EXPORT_ARTIFACT_BYTES,
    MAX_BROWSER_EXPORT_ARTIFACTS,
    assertBrowserExportFilename,
} from '../core/export/browser-export-session.js';
import { registerSessionWipeHandler } from './session-wipe.js';

export const DEFAULT_BROWSER_OBJECT_URL_REVOKE_DELAY_MS = 1000;

const outstandingObjectUrls = new Map();
const objectUrlTimers = new Map();
let accountingCompromised = false;

function snapshotAggregateBytes() {
    let aggregateBytes = 0;
    for (const byteLength of outstandingObjectUrls.values()) {
        if (
            !Number.isSafeInteger(byteLength) ||
            byteLength < 0 ||
            aggregateBytes > MAX_BROWSER_EXPORT_AGGREGATE_BYTES - byteLength
        ) {
            return MAX_BROWSER_EXPORT_AGGREGATE_BYTES + 1;
        }
        aggregateBytes += byteLength;
    }
    return aggregateBytes;
}

function assertActive(signal, assertActive) {
    if (signal?.aborted) throw new Error('Browser download request cancelled.');
    if (assertActive) assertActive();
}

function asBoundedBlob(source) {
    if (!(source instanceof Blob) && !(source instanceof Uint8Array)) {
        throw new Error('Browser download source is invalid.');
    }
    const blob = source instanceof Blob
        ? source
        : new Blob([source], { type: 'application/octet-stream' });
    if (
        !Number.isSafeInteger(blob.size) ||
        blob.size < 0 ||
        blob.size > MAX_BROWSER_EXPORT_ARTIFACT_BYTES ||
        outstandingObjectUrls.size >= MAX_BROWSER_EXPORT_ARTIFACTS ||
        snapshotAggregateBytes() > MAX_BROWSER_EXPORT_AGGREGATE_BYTES - blob.size
    ) {
        throw new Error('Browser download exceeded the fixed publication profile.');
    }
    return blob;
}

export function getBrowserObjectUrlState() {
    return Object.freeze({
        count: outstandingObjectUrls.size,
        aggregateBytes: snapshotAggregateBytes(),
        accountingCompromised,
    });
}

export function markBrowserObjectUrlAccountingCompromised() {
    accountingCompromised = true;
}

export function revokeBrowserObjectUrl(objectUrl) {
    if (!outstandingObjectUrls.has(objectUrl)) return true;
    const timer = objectUrlTimers.get(objectUrl);
    if (timer !== undefined) {
        clearTimeout(timer);
        objectUrlTimers.delete(objectUrl);
    }
    try {
        URL.revokeObjectURL(objectUrl);
        outstandingObjectUrls.delete(objectUrl);
        return true;
    } catch {
        // The browser may still hold the capability and the page can no longer
        // prove cleanup. Keep it tracked and block every later publication.
        accountingCompromised = true;
        return false;
    }
}

export function revokeAllBrowserObjectUrls() {
    for (const objectUrl of [...outstandingObjectUrls.keys()]) {
        revokeBrowserObjectUrl(objectUrl);
    }
}

export function scheduleBrowserObjectUrlRevocation(
    objectUrl,
    delayMs = DEFAULT_BROWSER_OBJECT_URL_REVOKE_DELAY_MS,
    onSettled = null,
) {
    if (!outstandingObjectUrls.has(objectUrl) || !Number.isSafeInteger(delayMs) || delayMs < 0) {
        throw new Error('Browser object-URL revocation request is invalid.');
    }
    const existingTimer = objectUrlTimers.get(objectUrl);
    if (existingTimer !== undefined) clearTimeout(existingTimer);
    const timer = setTimeout(() => {
        objectUrlTimers.delete(objectUrl);
        const revoked = revokeBrowserObjectUrl(objectUrl);
        if (typeof onSettled === 'function') {
            try { onSettled(revoked); } catch { /* Cleanup must still settle. */ }
        }
    }, delayMs);
    objectUrlTimers.set(objectUrl, timer);
    return timer;
}

/**
 * Request one browser-managed download while retaining a bounded, revocable
 * object-URL capability. The returned URL remains tracked until explicitly or
 * automatically revoked.
 */
export function requestBrowserDownload(source, exactName, { signal, assertActive: assertCurrent } = {}) {
    let objectUrl = null;
    let anchor = null;
    let tracked = false;
    try {
        if (accountingCompromised) {
            throw new Error('Browser object-URL accounting is unavailable.');
        }
        assertBrowserExportFilename(exactName);
        assertActive(signal, assertCurrent);
        const blob = asBoundedBlob(source);
        objectUrl = URL.createObjectURL(blob);
        outstandingObjectUrls.set(objectUrl, blob.size);
        tracked = true;

        assertActive(signal, assertCurrent);
        anchor = document.createElement('a');
        assertActive(signal, assertCurrent);
        anchor.href = objectUrl;
        assertActive(signal, assertCurrent);
        anchor.download = exactName;
        anchor.addEventListener('click', (event) => {
            try {
                assertActive(signal, assertCurrent);
            } catch {
                event.preventDefault();
            }
        }, { capture: true });
        assertActive(signal, assertCurrent);
        // Keep filenames and Blob capabilities out of the connected DOM.
        anchor.click();
        return objectUrl;
    } catch (error) {
        if (objectUrl !== null) {
            if (!tracked) tracked = outstandingObjectUrls.has(objectUrl);
            if (tracked) {
                revokeBrowserObjectUrl(objectUrl);
            } else {
                try {
                    URL.revokeObjectURL(objectUrl);
                } catch {
                    accountingCompromised = true;
                }
            }
        }
        throw error;
    } finally {
        if (anchor) {
            try { anchor.removeAttribute('href'); } catch { /* Continue scrub. */ }
            try { anchor.removeAttribute('download'); } catch { /* Continue scrub. */ }
            try { anchor.remove(); } catch { /* Detached cleanup is best effort. */ }
        }
    }
}

registerSessionWipeHandler(revokeAllBrowserObjectUrls);
