// Small DOM helpers. Text always goes in through textContent, never innerHTML,
// because file names and findings are attacker-influenced.

/**
 * Create an element. children may be strings (added as text) or nodes.
 * attrs: plain attributes; `className` and `text` are handled specially.
 */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  Object.entries(attrs).forEach(([key, value]) => {
    if (value === undefined || value === null || value === false) return;
    if (key === 'className') node.className = value;
    else if (key === 'text') node.textContent = String(value);
    else node.setAttribute(key, value === true ? '' : String(value));
  });
  children.forEach((child) => {
    if (child === null || child === undefined) return;
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  });
  return node;
}

export function byId(id) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element #${id}`);
  return node;
}

/** Show a message in a live region. kind: 'info' | 'error' | 'ok' | 'warn'. Empty text hides it. */
export function showMessage(node, text, kind = 'info') {
  node.textContent = text || '';
  node.hidden = !text;
  node.dataset.kind = kind;
}

/** Status pill with a word, never colour alone. */
export function statusPill(status) {
  const blocked = status === 'BLOCKED';
  const bypassed = status === 'BYPASSED';
  const label = blocked ? 'Blocked' : bypassed ? 'Allowed' : status;
  const kind = blocked ? 'ok' : bypassed ? 'warn' : 'neutral';
  return el('span', { className: `pill pill-${kind}`, text: `${blocked ? '✓ ' : bypassed ? '! ' : ''}${label}` });
}

export function severityPill(severity) {
  const known = ['High', 'Medium', 'Low', 'Entropy'];
  const kind = known.includes(severity) ? severity.toLowerCase() : 'neutral';
  return el('span', { className: `pill sev-${kind}`, text: severity || 'Unknown' });
}

/** Trigger a download of a JSON object without a data: URL in markup. */
export function downloadJson(fileName, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = el('a', { href: url, download: fileName });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
