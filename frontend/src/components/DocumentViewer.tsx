// Document reader that keeps citations and revision context visible.
import { useEffect, useRef, useState } from 'react';
import { call, fileExt, type ViewerTarget } from '../api';
import { Icon } from '../icons';
import { DocumentBody } from '../markdown';

type Props = { target: ViewerTarget; onClose: () => void; restricted?: boolean; username?: string };

export function DocumentViewer({ target, onClose, restricted = false, username = '' }: Props) {
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [doc, setDoc] = useState<any>(null);
  const drawerRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    let alive = true;
    setState('loading');
    setDoc(null);
    call('/api/v1/documents/' + target.id)
      .then((d) => {
        if (!alive) return;
        setDoc(d);
        setState('ready');
      })
      .catch((e) => {
        if (!alive) return;
        setDoc({ detail: e.message });
        setState('error');
      });
    return () => {
      alive = false;
    };
  }, [target.id]);

  useEffect(() => {
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    const closeButton = drawerRef.current?.querySelector<HTMLElement>('[data-dialog-close]');
    closeButton?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        closeRef.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const focusable = drawerRef.current?.querySelectorAll<HTMLElement>(
        'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
      );
      const items = focusable ? Array.from(focusable).filter((item) => item.offsetWidth || item.offsetHeight || item.getClientRects().length) : [];
      if (!items.length) { e.preventDefault(); return; }
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey && (document.activeElement === first || !drawerRef.current?.contains(document.activeElement))) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && (document.activeElement === last || !drawerRef.current?.contains(document.activeElement))) {
        e.preventDefault(); first.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = previousOverflow;
      previousFocus?.focus();
    };
  }, []);

  return (
    <>
      <div className="backdrop" onClick={onClose} aria-hidden="true" />
      <div ref={drawerRef} className="drawer" role="dialog" aria-modal="true" aria-label={'Document: ' + target.filename}>
        <header className="drawer-head">
          <span className="doc-type">{fileExt(target.filename)}</span>
          <div className="drawer-title">
            <b title={target.filename}>{target.filename}</b>
            {target.excerpt && <small className="muted">Cited passage highlighted</small>}
          </div>
          <button className="icon-btn" data-dialog-close onClick={onClose} title="Close (Esc)" aria-label="Close document viewer">
            <Icon name="Close" size={16} />
          </button>
        </header>
        <div
          className={'drawer-body' + (restricted ? ' temporary-read-only' : '')}
          onCopy={restricted ? (event) => event.preventDefault() : undefined}
          onCut={restricted ? (event) => event.preventDefault() : undefined}
          onContextMenu={restricted ? (event) => event.preventDefault() : undefined}
          onDragStart={restricted ? (event) => event.preventDefault() : undefined}
        >
          {restricted && <p className="temporary-file-notice">Temporary {username ? `access for ${username}` : 'access'}: viewing only. App copy and download controls are disabled. The account watermark helps identify screenshots or shared captures.</p>}
          {state === 'loading' && (
            <p className="empty">
              <span className="spinner" aria-hidden="true" /> Loading document…
            </p>
          )}
          {state === 'error' && (
            <p className="alert alert-error" role="alert">
              {doc?.detail || 'Could not load this document.'}
            </p>
          )}
          {state === 'ready' && doc && <DocumentBody text={String(doc.text ?? '')} excerpt={target.excerpt} />}
        </div>
      </div>
    </>
  );
}
