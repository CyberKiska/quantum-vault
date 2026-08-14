export class LiteRestoreOperationCancelledError extends Error {
  constructor() {
    super('Lite restore operation cancelled.');
    this.name = 'LiteRestoreOperationCancelledError';
  }
}

export function createLiteRestoreController() {
  let activeOperation = null;

  function begin() {
    if (activeOperation) throw new Error('A Lite restore operation is already active.');
    activeOperation = { cancelled: false };
    return activeOperation;
  }

  function assertActive(operation) {
    if (activeOperation !== operation || operation?.cancelled === true) {
      throw new LiteRestoreOperationCancelledError();
    }
  }

  function cancel() {
    if (!activeOperation) return false;
    activeOperation.cancelled = true;
    return true;
  }

  function settle(operation) {
    if (activeOperation === operation) activeOperation = null;
  }

  return Object.freeze({
    begin,
    assertActive,
    cancel,
    settle,
    isActive: () => activeOperation !== null,
    isCurrent: (operation) => activeOperation === operation && operation?.cancelled !== true,
    status: () => activeOperation
      ? (activeOperation.cancelled ? 'restore-settling' : 'restore')
      : null,
  });
}
