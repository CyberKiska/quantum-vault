import { BROWSER_EXPORT_STATES } from '../export/browser-export-session.js';

function exportRoleLabel(role) {
  switch (role) {
    case 'shard': return 'Shard artifact';
    case 'archive-state': return 'Archive-state artifact';
    case 'lifecycle-bundle': return 'Lifecycle-bundle artifact';
    case 'private-key': return 'Private-key artifact';
    case 'public-key': return 'Public-key artifact';
    default: return 'Artifact';
  }
}

function exportStateLabel(state) {
  switch (state) {
    case BROWSER_EXPORT_STATES.READY: return 'Ready for individual download';
    case BROWSER_EXPORT_STATES.REQUESTED_UNVERIFIED: return 'Download requested; re-import not verified';
    case BROWSER_EXPORT_STATES.VERIFIED: return 'Exact name, size, and SHA3-512 digest verified';
    case BROWSER_EXPORT_STATES.FAILED: return 'Verification failed; retry required';
    case BROWSER_EXPORT_STATES.CANCELLED: return 'Cancelled; best-effort cleanup attempted';
    default: return 'Unavailable';
  }
}

export function renderLiteExportSnapshotView({
  kind,
  snapshot,
  controls,
  active = true,
  verificationActive = false,
  onRequest,
}) {
  const {
    panel,
    title,
    status,
    rowsRoot,
    reimportInput,
    reimportButton,
    cancelButton,
  } = controls;
  const document = panel.ownerDocument;
  const rows = snapshot?.rows || [];
  const verifiedCount = rows.filter((row) => row.state === BROWSER_EXPORT_STATES.VERIFIED).length;

  panel.hidden = false;
  title.textContent = kind === 'key-backup'
    ? 'Verify optional 1-of-1 key artifacts'
    : 'Verify required archive artifacts';
  if (snapshot?.complete) {
    status.textContent = `${verifiedCount} of ${rows.length} artifacts passed exact name, size, and SHA3-512 digest re-import verification. Download requests are not durable-storage proof.`;
  } else if (kind === 'key-backup') {
    status.textContent = `${verifiedCount} of ${rows.length} optional key artifacts re-import verified. The threshold archive is already complete; cancel this optional export if a 1-of-1 copy is not required.`;
  } else {
    status.textContent = `${verifiedCount} of ${rows.length} required archive artifacts re-import verified. Creation remains incomplete until every row is verified.`;
  }

  const totalsByRole = new Map();
  rows.forEach((row) => totalsByRole.set(row.role, (totalsByRole.get(row.role) || 0) + 1));
  const ordinalsByRole = new Map();
  rowsRoot.replaceChildren();
  rows.forEach((row) => {
    const ordinal = (ordinalsByRole.get(row.role) || 0) + 1;
    ordinalsByRole.set(row.role, ordinal);

    const item = document.createElement('li');
    item.className = 'lite-export-session-row';
    item.setAttribute('data-testid', `lite-export-row-${row.index}`);

    const identity = document.createElement('span');
    identity.className = 'lite-export-session-role';
    identity.textContent = `${exportRoleLabel(row.role)} ${ordinal} of ${totalsByRole.get(row.role)}`;

    const state = document.createElement('span');
    state.className = 'lite-export-session-state';
    state.textContent = exportStateLabel(row.state);

    const action = document.createElement('button');
    action.type = 'button';
    action.className = 'button secondary small';
    action.setAttribute('data-testid', `lite-export-row-action-${row.index}`);
    if (row.state === BROWSER_EXPORT_STATES.READY) {
      action.textContent = 'Download';
    } else if (
      row.state === BROWSER_EXPORT_STATES.REQUESTED_UNVERIFIED ||
      row.state === BROWSER_EXPORT_STATES.FAILED
    ) {
      action.textContent = 'Retry';
    } else {
      action.textContent = row.state === BROWSER_EXPORT_STATES.VERIFIED ? 'Verified' : 'Unavailable';
      action.disabled = true;
    }
    if (!active) action.disabled = true;
    if (active) {
      action.addEventListener('click', (event) => {
        if (!event.isTrusted || !action.isConnected || !rowsRoot.contains(action)) return;
        onRequest(row.index);
      });
    }
    item.append(identity, state, action);
    rowsRoot.appendChild(item);
  });

  const reimportEnabled = active && !verificationActive;
  reimportInput.disabled = !reimportEnabled;
  reimportButton.disabled = !reimportEnabled;
  reimportButton.classList.toggle('initially-hidden', !active);
  cancelButton.disabled = !active;
  cancelButton.textContent = kind === 'key-backup'
    ? 'Cancel & discard pending 1-of-1 key'
    : 'Cancel incomplete archive export';
  cancelButton.classList.toggle('initially-hidden', !active);
  panel.classList.remove('initially-hidden');
}
