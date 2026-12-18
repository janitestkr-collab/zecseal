import { createSyntheticStructuralUfvk, inspectZip316 } from '../core/zip316.js';

const inputEl = document.getElementById('ufvk-input') as HTMLTextAreaElement;
const inspectBtn = document.getElementById('ufvk-inspect') as HTMLButtonElement;
const vectorBtn = document.getElementById('ufvk-vector') as HTMLButtonElement;
const clearBtn = document.getElementById('ufvk-clear') as HTMLButtonElement;
const statusEl = document.getElementById('ufvk-status') as HTMLParagraphElement;
const listEl = document.getElementById('ufvk-list') as HTMLUListElement;

function clearAll(): void {
  inputEl.value = '';
  statusEl.textContent = '';
  statusEl.dataset.tone = '';
  listEl.replaceChildren();
}

function renderInspection(raw: string): void {
  listEl.replaceChildren();
  if (raw.length === 0) {
    statusEl.textContent = '';
    statusEl.dataset.tone = '';
    return;
  }

  // Pass raw string directly without trimming so leading/trailing whitespace is strictly rejected
  const res = inspectZip316(raw);
  if (!res.ok) {
    statusEl.textContent = 'Unsupported address or network.';
    statusEl.dataset.tone = 'fail';
    return;
  }
  if (res.container !== 'ufvk') {
    statusEl.textContent = 'Unsupported address or network.';
    statusEl.dataset.tone = 'fail';
    return;
  }

  statusEl.textContent = res.hasTransparent
    ? 'Transparent viewing data present'
    : `Shielded viewing key (${res.network})`;
  statusEl.dataset.tone = res.hasTransparent ? 'fail' : 'ok';

  // Display ONLY typecodes, labels, and byte lengths — NEVER raw viewing key bytes
  for (const item of res.items) {
    const li = document.createElement('li');
    const label =
      item.typecode === 0x00
        ? 'Transparent (0x00)'
        : item.typecode === 0x02
          ? 'Sapling (0x02)'
          : item.typecode === 0x03
            ? 'Orchard (0x03)'
            : `Unrecognized (0x${item.typecode.toString(16).padStart(2, '0')})`;
    li.textContent = `${label} — ${item.length} bytes`;
    listEl.appendChild(li);
  }
}

inspectBtn.addEventListener('click', () => {
  renderInspection(inputEl.value);
});

vectorBtn.addEventListener('click', () => {
  const synthetic = createSyntheticStructuralUfvk();
  inputEl.value = synthetic;
  renderInspection(synthetic);
});

clearBtn.addEventListener('click', () => {
  clearAll();
  inputEl.focus();
});

window.addEventListener('pagehide', clearAll);
window.addEventListener('beforeunload', clearAll);
window.addEventListener('pageshow', (e) => {
  if (e.persisted) clearAll();
});
