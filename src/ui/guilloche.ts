export type SealVisualState = 'idle' | 'partial' | 'match' | 'fail';

const SVG_NS = 'http://www.w3.org/2000/svg';
const VIEW_SIZE = 600;
const CX = 300;
const CY = 300;

/**
 * Generates a smooth closed SVG path for an engraved banknote guilloché wave ribbon.
 * Uses deterministic harmonic lobes (9..13) derived from M's first public byte.
 */
function buildOuterWavePath(
  lobes: number,
  baseRadius: number,
  amplitude: number,
  phaseRad: number,
  harmonic2 = 0.14,
  samples = 420
): string {
  const parts: string[] = [];
  for (let i = 0; i <= samples; i++) {
    const t = (i / samples) * Math.PI * 2;
    const r =
      baseRadius +
      amplitude * Math.cos(lobes * t + phaseRad) +
      amplitude * harmonic2 * Math.cos(2 * lobes * t - phaseRad * 0.5);
    const x = CX + r * Math.cos(t);
    const y = CY + r * Math.sin(t);
    parts.push(`${i === 0 ? 'M' : 'L'}${x.toFixed(2)} ${y.toFixed(2)}`);
  }
  parts.push('Z');
  return parts.join(' ');
}

/**
 * Computes lobe count in [9, 13] deterministically from M's public digest byte 0.
 * Defaults to 12 when idle (no receipt loaded).
 */
export function lobesFromDigestByte(mFirstByte: number | null): number {
  if (mFirstByte === null || !Number.isInteger(mFirstByte)) return 12;
  return 9 + ((mFirstByte & 0xff) % 5);
}

/**
 * Builds the unified deterministic two-plate SVG guilloché rosette matching Stage 2.5
 * Shot A (desktop calm) & Shot B v2 (mobile grayscale-legible failure).
 *
 * - Empty center, two concentric banknote bands:
 *   1) Braided counter-phase harmonic outer ribbons (2 paths per plate)
 *   2) Gently overlapping woven inner ellipses (18 per plate, 36 total)
 * - vector-effect="non-scaling-stroke", 1.1px strokes, zero moiré
 * - On failure: secondary <g> shifts 7px (translate(6px, 3.6px)) at opacity 0.55,
 *   masked by a ~24deg radial wedge at ~4:00 with uniform #6B443D terminal caps.
 */
export function renderGuillocheMarkup(lobes: number, state: SealVisualState): string {
  // Primary plate: braided outer wave pair (opposite phase) + 18 interleaved inner ellipses
  const pOuter1 = buildOuterWavePath(lobes, 236, 30, 0, 0.12);
  const pOuter2 = buildOuterWavePath(lobes, 236, 28, Math.PI, 0.12);

  // Secondary plate: complementary quarter-phase braided outer pair + 18 interleaved inner ellipses
  const sOuter1 = buildOuterWavePath(lobes, 236, 29, Math.PI / 2, 0.12);
  const sOuter2 = buildOuterWavePath(lobes, 236, 27, (3 * Math.PI) / 2, 0.12);

  const innerCount = 36;
  const primaryEllipses: string[] = [];
  const secondaryEllipses: string[] = [];
  for (let i = 0; i < innerCount; i++) {
    const angleDeg = (i * 360) / innerCount;
    const rad = (angleDeg * Math.PI) / 180;
    const ex = (CX + 148 * Math.cos(rad)).toFixed(2);
    const ey = (CY + 148 * Math.sin(rad)).toFixed(2);
    // Gently overlapping banknote rosette loops leaving the center calm and empty
    const el = `<ellipse cx="${ex}" cy="${ey}" rx="34" ry="17" transform="rotate(${(angleDeg + 18).toFixed(1)} ${ex} ${ey})" vector-effect="non-scaling-stroke" />`;
    if (i % 2 === 0) {
      primaryEllipses.push(el);
    } else {
      secondaryEllipses.push(el);
    }
  }

  // Radial failure wedge at ~4:00 (22 deg to 46 deg clockwise from 3:00 = 24 deg arc)
  const a1 = (22 * Math.PI) / 180;
  const a2 = (46 * Math.PI) / 180;
  const rEdge = 310;
  const wx1 = (CX + rEdge * Math.cos(a1)).toFixed(2);
  const wy1 = (CY + rEdge * Math.sin(a1)).toFixed(2);
  const wx2 = (CX + rEdge * Math.cos(a2)).toFixed(2);
  const wy2 = (CY + rEdge * Math.sin(a2)).toFixed(2);

  // Uniform #6B443D terminal caps along the inner and outer band wedge boundaries
  const capLine = (angle: number, rStart: number, rEnd: number): string => {
    const x1 = (CX + rStart * Math.cos(angle)).toFixed(2);
    const y1 = (CY + rStart * Math.sin(angle)).toFixed(2);
    const x2 = (CX + rEnd * Math.cos(angle)).toFixed(2);
    const y2 = (CY + rEnd * Math.sin(angle)).toFixed(2);
    return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" vector-effect="non-scaling-stroke" />`;
  };

  const terminalCaps = [
    capLine(a1, 114, 182),
    capLine(a2, 114, 182),
    capLine(a1, 206, 268),
    capLine(a2, 206, 268),
  ].join('');

  const maskAttr = state === 'fail' ? ' mask="url(#zecseal-fail-wedge)"' : '';

  return `<svg class="seal-svg" data-state="${state}" data-lobes="${lobes}" viewBox="0 0 ${VIEW_SIZE} ${VIEW_SIZE}" role="presentation" aria-hidden="true" focusable="false">
  <defs>
    <mask id="zecseal-fail-wedge" maskUnits="userSpaceOnUse">
      <rect x="0" y="0" width="${VIEW_SIZE}" height="${VIEW_SIZE}" fill="white" />
      <path d="M ${CX} ${CY} L ${wx1} ${wy1} A ${rEdge} ${rEdge} 0 0 1 ${wx2} ${wy2} Z" fill="black" />
    </mask>
  </defs>
  <g class="seal-canvas"${maskAttr}>
    <g class="seal-plate seal-plate-primary">
      <path d="${pOuter1}" vector-effect="non-scaling-stroke" />
      <path d="${pOuter2}" vector-effect="non-scaling-stroke" />
      ${primaryEllipses.join('')}
    </g>
    <g class="seal-plate seal-plate-secondary">
      <path d="${sOuter1}" vector-effect="non-scaling-stroke" />
      <path d="${sOuter2}" vector-effect="non-scaling-stroke" />
      ${secondaryEllipses.join('')}
    </g>
  </g>
  <g class="seal-fail-caps">
    ${terminalCaps}
  </g>
</svg>`;
}

export function mountGuilloche(
  container: HTMLElement,
  lobes: number,
  state: SealVisualState
): void {
  const existing = container.querySelector<SVGSVGElement>('svg.seal-svg');
  if (existing && Number(existing.dataset.lobes) === lobes) {
    existing.dataset.state = state;
    const canvas = existing.querySelector('.seal-canvas');
    if (canvas) {
      if (state === 'fail') {
        canvas.setAttribute('mask', 'url(#zecseal-fail-wedge)');
      } else {
        canvas.removeAttribute('mask');
      }
    }
    return;
  }

  // Only rebuild SVG geometry when lobe count changes (never per frame)
  const doc = new DOMParser().parseFromString(
    `<svg xmlns="${SVG_NS}">${renderGuillocheMarkup(lobes, state)}</svg>`,
    'image/svg+xml'
  );
  const svg = doc.documentElement.firstElementChild;
  if (svg) {
    container.replaceChildren(document.importNode(svg, true));
  }
}
