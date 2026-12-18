// Local SVG icon registry; keeping icons in source avoids remote asset requests.
import type { ReactNode } from 'react';

type IconShape =
  | { type: 'path'; d: string }
  | { type: 'circle'; cx: number; cy: number; r: number }
  | { type: 'rect'; x: number; y: number; width: number; height: number; rx?: number }
  | { type: 'line'; x1: number; y1: number; x2: number; y2: number; w?: number }
  // Solid path: even-odd by default so sub-paths cut holes. Imported glyphs can opt into non-zero fill and a transform that fits them to the 24px grid.
  | { type: 'fill'; d: string; transform?: string | undefined; evenodd?: boolean };

const p = (d: string): IconShape => ({ type: 'path', d });
const c = (cx: number, cy: number, r: number): IconShape => ({ type: 'circle', cx, cy, r });
const r = (x: number, y: number, width: number, height: number, rx = 0): IconShape => ({ type: 'rect', x, y, width, height, rx });
const l = (x1: number, y1: number, x2: number, y2: number): IconShape => ({ type: 'line', x1, y1, x2, y2 });
const f = (d: string, transform?: string, evenodd = true): IconShape => ({ type: 'fill', d, transform, evenodd });

// A hand-tuned outline set keeps the interface crisp at small sizes without loading a remote icon font.
export const ICONS = {
  Ask: [p('M21 15a4 4 0 0 1-4 4H7l-4 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z'), l(8, 9, 16, 9), l(8, 13, 14, 13)],
  Chat: [p('M22 17a2 2 0 0 1-2 2H6.828a2 2 0 0 0-1.414.586l-2.202 2.202A.71.71 0 0 1 2 21.286V5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2z')],
  Assistant: [p('M12 8V4H8'), r(4, 8, 16, 12, 2), p('M2 14h2'), p('M20 14h2'), p('M15 13v2'), p('M9 13v2')],
  Download: [p('M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'), p('m7 10 5 5 5-5'), l(12, 15, 12, 3)],
  Trash: [p('M3 6h18'), p('M8 6V4h8v2'), p('m19 6-1 14H6L5 6'), l(10, 11, 10, 17), l(14, 11, 14, 17)],
  Documents: [p('M15 2h-4a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V8'), p('M16.706 2.706A2.4 2.4 0 0 0 15 2v5a1 1 0 0 0 1 1h5a2.4 2.4 0 0 0-.706-1.706z'), p('M5 7a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h8a2 2 0 0 0 1.732-1')],
  Folder: [p('M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z')],
  FileText: [p('M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z'), p('M14 2v4a2 2 0 0 0 2 2h4'), l(8, 13, 16, 13), l(8, 17, 16, 17), l(8, 9, 10, 9)],
  Settings: [p('M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915'), c(12, 12, 3)],
  Admin: [p('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z')],
  User: [p('M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2'), c(12, 7, 4)],
  Shield: [p('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z'), p('m9 12 2 2 4-4')],
  Search: [p('m21 21-4.34-4.34'), c(11, 11, 8)],
  Send: [p('m22 2-7 20-4-9-9-4 20-7Z'), p('M22 2 11 13')],
  Paperclip: [p('m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48')],
  Spark: [p('m12 3 1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3Z'), p('m19 14 1.2 2.8L23 18l-2.8 1.2L19 22l-1.2-2.8L15 18l2.8-1.2L19 14Z')],
  Chevron: [p('m9 18 6-6-6-6')],
  More: [f('M5 10.4a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2Zm7 0a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2Zm7 0a1.6 1.6 0 1 0 0 3.2 1.6 1.6 0 0 0 0-3.2Z')],
  Close: [p('m18 6-12 12'), p('m6 6 12 12')],
  Out: [p('M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4'), p('m16 17 5-5-5-5'), l(21, 12, 9, 12)],
  Cpu: [r(5, 5, 14, 14, 2), r(9, 9, 6, 6), l(9, 1, 9, 5), l(15, 1, 15, 5), l(9, 19, 9, 23), l(15, 19, 15, 23), l(19, 9, 23, 9), l(19, 15, 23, 15), l(1, 9, 5, 9), l(1, 15, 5, 15)],
  Layers: [p('m12 2 9 5-9 5-9-5 9-5Z'), p('m3 12 9 5 9-5'), p('m3 17 9 5 9-5')],
  History: [p('M3 3v5h5'), p('M3.1 13a9 9 0 1 0 2.2-5.8L3 8'), p('M12 7v5l4 2')],
  Upload: [p('M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'), p('m17 8-5-5-5 5'), l(12, 3, 12, 15)],
  Copy: [r(8, 8, 13, 13, 2), p('M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3')],
  Check: [p('m20 6-11 11-5-5')],
  Plus: [l(12, 5, 12, 19), l(5, 12, 19, 12)],
  Key: [c(7.5, 15.5, 5.5), p('m21 2-9.6 9.6'), p('m15.5 7.5 3 3L22 7l-3-3')],
  Menu: [l(4, 6, 20, 6), l(4, 12, 20, 12), l(4, 18, 20, 18)],
  Lock: [r(4, 11, 16, 11, 2), p('M8 11V7a4 4 0 1 1 8 0v4'), l(12, 15, 12, 18)],
  Refresh: [p('M20 7v5h-5'), p('M4 17v-5h5'), p('M5.6 9A7 7 0 0 1 18 5.3L20 7'), p('m4 17 1.8 1.7A7 7 0 0 0 18.4 15')],
  Filter: [p('M4 7h16'), p('M7 12h10'), p('M10 17h4'), c(8, 7, 1.3), c(16, 12, 1.3)],
  Globe: [c(12, 12, 10), p('M2 12h20'), p('M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10Z')],
  Flame: [p('M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z')],
  Moon: [p('M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5 8.5 8.5 0 1 0 20.5 14.5Z')],
  Sun: [c(12, 12, 4), l(12, 2, 12, 4), l(12, 20, 12, 22), l(2, 12, 4, 12), l(20, 12, 22, 12), l(4.9, 4.9, 6.3, 6.3), l(17.7, 17.7, 19.1, 19.1), l(17.7, 6.3, 19.1, 4.9), l(4.9, 19.1, 6.3, 17.7)],
} as const satisfies Record<string, IconShape[]>;

export type IconName = keyof typeof ICONS;

// Solid glyphs for the primary navigation. Each is the filled counterpart of the outline above, so selecting a tab
// changes the icon's weight, not its silhouette.
const SOLID_ICONS: Partial<Record<IconName, readonly IconShape[]>> = {
  // Speech bubble with two message lines cut out.
  Ask: [
    f(
      'M21 15a4 4 0 0 1-4 4H7l-4 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z' +
      'M8 8.1h8v1.8H8Zm0 4h6v1.8H8Z',
    ),
  ],
  // Front sheet over a back sheet, separated by an L-shaped gap.
  Documents: [
    f(
      'M5 7h11.5v13a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2Z' +
      'M7.4 7h2v9.9h7.1v1.6H7.4Z',
    ),
    f('M11 2h4.5L20 6.5V15a2 2 0 0 1-2 2h-7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Z'),
  ],
  // Speech bubble, filled.
  Chat: [
    f('M22 17a2 2 0 0 1-2 2H6.828a2 2 0 0 0-1.414.586l-2.202 2.202A.71.71 0 0 1 2 21.286V5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2z'),
  ],
  // Robot head with slot eyes, side studs and the same L-shaped antenna.
  Assistant: [
    f(
      'M6 8h12a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Z' +
      'M8.2 12.1h1.6v3.8H8.2Zm6 0h1.6v3.8h-1.6Z',
    ),
    f('M7.1 3.1H12.8V8.9H11.2V4.9H7.1Z'),
    f('M1.4 13.1h2.8v1.8H1.4Zm18.4 0h2.8v1.8h-2.8Z'),
  ],
  // Gear contour filled, centre hole left open.
  Settings: [
    f(
      'M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915' +
      'M15 12a3 3 0 1 0-6 0 3 3 0 1 0 6 0Z',
    ),
  ],
  // Shield plate with the check cut out of it.
  Shield: [
    f(
      'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z' +
      'M9.672 10.928 11 12.256l3.528-3.528 1.344 1.344L11 14.944l-2.672-2.672Z',
    ),
  ],
  // Firewall: the same flame, filled. A filled globe reads as a plus at nav size.
  Flame: [
    f('M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z'),
  ],
  // Administration plate: the plain shield, without the Security check.
  Admin: [
    f('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z'),
  ],
};

export function Icon({ name, size = 18, className, solid = false }: { name: IconName; size?: number; className?: string; solid?: boolean }) {
  const shapes = ((solid && SOLID_ICONS[name]) || ICONS[name]) as readonly IconShape[];
  const children: ReactNode[] = shapes.map((shape, index) => {
    switch (shape.type) {
      case 'path': return <path key={index} d={shape.d} />;
      case 'circle': return <circle key={index} cx={shape.cx} cy={shape.cy} r={shape.r} />;
      case 'rect': return <rect key={index} x={shape.x} y={shape.y} width={shape.width} height={shape.height} rx={shape.rx} />;
      case 'line': return <line key={index} x1={shape.x1} y1={shape.y1} x2={shape.x2} y2={shape.y2} strokeWidth={shape.w} />;
      case 'fill': return <path key={index} d={shape.d} transform={shape.transform} fill="currentColor" fillRule={shape.evenodd === false ? 'nonzero' : 'evenodd'} stroke="none" />;
    }
  });

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
    >
      {children}
    </svg>
  );
}
