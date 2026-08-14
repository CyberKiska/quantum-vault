// Ephemeral ownership state for a Lite browser-export session. UI decisions and
// key-custody policy remain with the Lite workflow facade.

function exportSourceByteLength(source) {
    if (source instanceof Uint8Array) return source.byteLength;
    if (source instanceof Blob) return source.size;
    throw new Error('Browser export plan rejected.');
}

function privateArtifactMap(plan) {
    const byExactName = new Map();
    plan.forEach((artifact, index) => {
        byExactName.set(artifact.name, {
            index,
            byteLength: exportSourceByteLength(artifact.source),
        });
    });
    return byExactName;
}

export function createLiteExportController({ kind, session, plan, ...custody }) {
    if (kind !== 'archive' && kind !== 'key-backup') {
        throw new Error('Lite export kind rejected.');
    }
    if (!session || !Array.isArray(plan)) {
        throw new Error('Lite export controller input rejected.');
    }

    return {
        ...custody,
        kind,
        session,
        exactArtifacts: privateArtifactMap(plan),
        objectUrls: new Map(),
        objectUrlTimers: new Map(),
        requesting: new Set(),
        privateKeyRequestAttempted: false,
        artifactRequestAttempted: false,
    };
}

export function clearLiteExportController(controller, { cancelSession = false } = {}) {
    if (!controller) return;
    if (cancelSession) {
        try { controller.session.cancel(); } catch { /* Continue fail-closed cleanup. */ }
    }
    try {
        for (const timer of controller.objectUrlTimers.values()) clearTimeout(timer);
    } catch { /* Continue cleanup. */ }
    try { controller.objectUrlTimers.clear(); } catch { /* Continue cleanup. */ }
    try { controller.objectUrls.clear(); } catch { /* Continue cleanup. */ }
    try { controller.requesting.clear(); } catch { /* Continue cleanup. */ }
    try { controller.exactArtifacts.clear(); } catch { /* Continue cleanup. */ }
}
