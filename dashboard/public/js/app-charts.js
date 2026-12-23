// Plain SVG bar charts (no chart library, CSP-friendly: geometry goes into
// SVG attributes, colours come from CSS classes). The scale/layout helpers
// are pure; only renderBarChart touches the DOM.

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Round a maximum up to a "nice" axis value (1, 2, 5 × 10^n). Never below 1. */
export function niceMax(value) {
  const v = Number(value);
  if (!Number.isFinite(v) || v <= 1) return 1;
  const exp = Math.floor(Math.log10(v));
  const base = 10 ** exp;
  const step = [1, 2, 5, 10].find((m) => m * base >= v);
  return step * base;
}

/** Evenly spaced integer ticks from 0 to max (at most `count` + 1 ticks). */
export function axisTicks(max, count = 4) {
  const top = niceMax(max);
  const step = Math.max(1, Math.ceil(top / count));
  const ticks = [];
  for (let t = 0; t <= top; t += step) ticks.push(t);
  if (ticks[ticks.length - 1] !== top) ticks.push(top);
  return ticks;
}

/**
 * Lay out vertical bars in a width × height plot area.
 * Returns new objects: { label, value, x, y, width, height }.
 */
export function layoutBars(data, { width, height, gap = 0.25 }) {
  const items = Array.isArray(data) ? data : [];
  if (!items.length) return [];
  const max = niceMax(Math.max(...items.map((d) => d.value)));
  const slot = width / items.length;
  const barWidth = Math.max(1, slot * (1 - gap));
  return items.map((d, i) => {
    const h = (Math.max(0, d.value) / max) * height;
    return {
      label: d.label,
      value: d.value,
      x: i * slot + (slot - barWidth) / 2,
      y: height - h,
      width: barWidth,
      height: h,
    };
  });
}

/** Shorten long labels for the axis; the full text stays in the bar's <title>. */
export function truncateLabel(label, max = 14) {
  const text = String(label);
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function svgEl(name, attrs = {}) {
  const node = document.createElementNS(SVG_NS, name);
  Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
  return node;
}

const VIEW = { width: 560, height: 260, left: 40, right: 12, top: 12, bottom: 56 };

/**
 * Render a bar chart into `container` (replaces its children).
 * options: { title, emptyText, rotateLabels, barClass }
 */
export function renderBarChart(container, data, options = {}) {
  container.replaceChildren();
  const items = (Array.isArray(data) ? data : []).filter((d) => Number.isFinite(d.value));
  if (!items.length || items.every((d) => d.value === 0)) {
    const empty = document.createElement('p');
    empty.className = 'chart-empty';
    empty.textContent = options.emptyText || 'No data yet.';
    container.append(empty);
    return;
  }
  const plotW = VIEW.width - VIEW.left - VIEW.right;
  const plotH = VIEW.height - VIEW.top - VIEW.bottom;
  const svg = svgEl('svg', {
    viewBox: `0 0 ${VIEW.width} ${VIEW.height}`, role: 'img', class: 'chart-svg',
    'aria-label': `${options.title || 'Chart'}: ${items.map((d) => `${d.label} ${d.value}`).join(', ')}`,
  });
  const plot = svgEl('g', { transform: `translate(${VIEW.left} ${VIEW.top})` });
  const max = niceMax(Math.max(...items.map((d) => d.value)));

  axisTicks(max).forEach((tick) => {
    const y = plotH - (tick / max) * plotH;
    plot.append(svgEl('line', { x1: 0, x2: plotW, y1: y, y2: y, class: 'chart-grid' }));
    const text = svgEl('text', { x: -8, y: y + 4, class: 'chart-tick', 'text-anchor': 'end' });
    text.textContent = String(tick);
    plot.append(text);
  });

  layoutBars(items, { width: plotW, height: plotH }).forEach((bar) => {
    const rect = svgEl('rect', {
      x: bar.x, y: bar.y, width: bar.width, height: Math.max(bar.height, bar.value > 0 ? 2 : 0),
      rx: 3, class: options.barClass || 'chart-bar',
    });
    const tip = svgEl('title');
    tip.textContent = `${bar.label}: ${bar.value}`;
    rect.append(tip);
    plot.append(rect);
    const cx = bar.x + bar.width / 2;
    const label = svgEl('text', options.rotateLabels
      ? { x: cx, y: plotH + 12, class: 'chart-label', 'text-anchor': 'end', transform: `rotate(-35 ${cx} ${plotH + 12})` }
      : { x: cx, y: plotH + 18, class: 'chart-label', 'text-anchor': 'middle' });
    label.textContent = truncateLabel(bar.label);
    plot.append(label);
  });
  plot.append(svgEl('line', { x1: 0, x2: plotW, y1: plotH, y2: plotH, class: 'chart-axis' }));
  svg.append(plot);
  container.append(svg);
}
