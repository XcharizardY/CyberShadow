import { useEffect } from 'react';

const SPOTLIGHT_SELECTOR = '.spotlight, .panel, .admin-section';

/**
 * Tracks the pointer inside feature cards and exposes its position as
 * --spot-x / --spot-y. The CSS layer paints a very quiet radial highlight;
 * it is disabled for touch input and reduced-motion preferences.
 */
export function useSpotlight() {
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

    let frame = 0;
    let last: PointerEvent | null = null;

    const paint = () => {
      frame = 0;
      if (!last || !(last.target instanceof Element)) return;
      const card = last.target.closest<HTMLElement>(SPOTLIGHT_SELECTOR);
      if (!card) return;
      const rect = card.getBoundingClientRect();
      card.style.setProperty('--spot-x', `${last.clientX - rect.left}px`);
      card.style.setProperty('--spot-y', `${last.clientY - rect.top}px`);
    };

    const onMove = (event: PointerEvent) => {
      if (event.pointerType === 'touch') return;
      last = event;
      if (!frame) frame = window.requestAnimationFrame(paint);
    };

    window.addEventListener('pointermove', onMove, { passive: true });
    return () => {
      window.removeEventListener('pointermove', onMove);
      if (frame) window.cancelAnimationFrame(frame);
    };
  }, []);
}
