type Tone = 'inverse' | 'ink';

/**
 * CyberShadow lock mark. The supplied size set drops detail as it shrinks:
 * 16/24/32 are silhouettes, 64 adds traces, the master adds the seal dot.
 * Defaults to the inverse (paper body) artwork because the mark sits on the
 * graphite rail and the dark login panel in both themes.
 */
export function BrandMark({ size = 32, tone = 'inverse' }: { size?: number; tone?: Tone } = {}) {
  const px = Math.max(16, Math.round(size));
  const detail = px >= 128 ? 'master' : px >= 48 ? '64' : px >= 28 ? '32' : px >= 20 ? '24' : '16';
  const suffix = tone === 'inverse' ? '-inverse' : '';
  const src = detail === 'master'
    ? `/brand/cybershadow-master${suffix}.svg`
    : `/brand/cybershadow-${detail}${suffix}.svg`;

  return (
    <span className="brand-mark" aria-hidden="true" style={{ width: px, height: px }}>
      <img src={src} width={px} height={px} alt="" draggable={false} />
    </span>
  );
}
