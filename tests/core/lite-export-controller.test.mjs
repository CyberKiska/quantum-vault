import assert from 'node:assert/strict';
import test from 'node:test';

import {
    clearLiteExportController,
    createLiteExportController,
} from '../../src/core/features/lite-export-controller.js';

test('Lite export controller owns exact artifact metadata and clears ephemeral state', () => {
    let cancelled = false;
    const controller = createLiteExportController({
        kind: 'archive',
        session: { cancel() { cancelled = true; } },
        plan: [
            { name: 'opaque.qcont', source: new Uint8Array([1, 2, 3]) },
            { name: 'state.json', source: new Blob(['state']) },
        ],
        keyOperation: { id: 1 },
    });

    assert.deepEqual(controller.exactArtifacts.get('opaque.qcont'), {
        index: 0,
        byteLength: 3,
    });
    assert.equal(controller.keyOperation.id, 1);
    controller.objectUrls.set(0, 'blob:test');
    controller.requesting.add(0);

    clearLiteExportController(controller, { cancelSession: true });

    assert.equal(cancelled, true);
    assert.equal(controller.exactArtifacts.size, 0);
    assert.equal(controller.objectUrls.size, 0);
    assert.equal(controller.requesting.size, 0);
});

test('Lite export controller rejects unknown session kinds', () => {
    assert.throws(
        () => createLiteExportController({ kind: 'other', session: {}, plan: [] }),
        /kind rejected/,
    );
});
