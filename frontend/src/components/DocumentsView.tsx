// Shared file library with upload, group scope, and document filtering.
import { useEffect, useRef, useState } from 'react';
import { call, documentPage, fileExt, firstLines, fmtDate, loadAllDocuments, type CompanyFolder, type Doc, type User, type ViewerTarget } from '../api';
import { Icon } from '../icons';

type Props = {
  user: User | null;
  docs: Doc[];
  setDocs: (d: Doc[]) => void;
  reload: () => Promise<void>;
  openUpload?: boolean;
  onUploadOpened?: () => void;
  onOpenDoc: (t: ViewerTarget) => void;
};

type Arm = { id: number; kind: 'sup' | 'cur' | 'del' } | null;

type HistoryRevision = {
  id: number;
  filename: string;
  source: string;
  folder_id?: number | null;
  folder_path?: string | null;
  lifecycle: string;
  effective_at?: string;
  created_at?: string;
  supersedes_id?: number | null;
};

type DocumentChange = {
  id: number;
  filename: string;
  document_id: number | null;
  folder_id: number;
  status: 'pending' | 'processing' | 'approved' | 'rejected' | string;
  requested_by: string;
  created_at?: string | null;
  reviewed_at?: string | null;
  can_review: boolean;
};

type DocumentChangeDetail = DocumentChange & {
  proposed_text: string;
  current_text?: string | null;
  preview_error?: string | null;
};

export function DocumentsView({ user, docs, setDocs, reload, openUpload, onUploadOpened, onOpenDoc }: Props) {
  const [access, setAccess] = useState('employee,manager,admin');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [filter, setFilter] = useState('');
  const [previews, setPreviews] = useState<Record<number, string>>({});
  const [folders, setFolders] = useState<CompanyFolder[]>([]);
  const [folderId, setFolderId] = useState('');
  const [armDoc, setArmDoc] = useState<Arm>(null);
  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [supersedes, setSupersedes] = useState('');
  const [historyFor, setHistoryFor] = useState<number | null>(null);
  const [history, setHistory] = useState<Record<number, HistoryRevision[]>>({});
  const [historyLoading, setHistoryLoading] = useState<number | null>(null);
  const [historyError, setHistoryError] = useState('');
  const [changeRequests, setChangeRequests] = useState<DocumentChange[]>([]);
  const [selectedChange, setSelectedChange] = useState<DocumentChangeDetail | null>(null);
  const [changeBusy, setChangeBusy] = useState(false);
  const previewTried = useRef<Set<number>>(new Set());
  const uploadInput = useRef<HTMLInputElement>(null);

  const isTemporary = !!user?.temporary_role;
  const canUpload = isTemporary || user?.role === 'admin' || user?.role === 'manager' || folders.some((folder) => folder.access_level === 'contributor' || folder.access_level === 'manager');
  const isAdmin = user?.role === 'admin';
  const writableFolders = folders.filter((folder) => folder.access_level === 'contributor' || folder.access_level === 'manager');
  const destinationFolders = isTemporary ? folders : writableFolders;

  const loadChangeRequests = async () => {
    try { setChangeRequests((await call('/api/v1/document-changes')).changes); }
    catch { setChangeRequests([]); }
  };

  const openChange = async (change: DocumentChange) => {
    setError(''); setChangeBusy(true);
    try { setSelectedChange(await call(`/api/v1/document-changes/${change.id}`)); }
    catch (err: any) { setError(err.message); }
    finally { setChangeBusy(false); }
  };

  const decideChange = async (approve: boolean) => {
    if (!selectedChange || changeBusy) return;
    setChangeBusy(true); setError(''); setNotice('');
    try {
      const result = await call(`/api/v1/document-changes/${selectedChange.id}/${approve ? 'approve' : 'reject'}`, { method: 'POST' });
      setSelectedChange(null);
      await loadChangeRequests();
      if (approve) {
        setNotice('Change approved and queued for indexing.');
        setTimeout(() => void loadChangeRequests(), 1200);
      } else setNotice('Change rejected and its uploaded content was erased.');
      if (approve) await reload();
      return result;
    } catch (err: any) { setError(err.message); }
    finally { setChangeBusy(false); }
  };

  useEffect(() => {
    let alive = true;
    call('/api/v1/folders')
      .then((data: { folders: CompanyFolder[] }) => {
        if (!alive) return;
        setFolders(data.folders);
        const firstWritable = isTemporary ? data.folders[0] : data.folders.find((folder) => folder.access_level === 'contributor' || folder.access_level === 'manager');
        if (firstWritable) setFolderId((current) => current || String(firstWritable.id));
      })
      .catch(() => { if (alive) setFolders([]); });
    return () => { alive = false; };
  }, [isTemporary]);

  useEffect(() => { void loadChangeRequests(); }, [user?.id]);

  useEffect(() => {
    if (!openUpload || !canUpload) return;
    setUploadOpen(true);
    onUploadOpened?.();
  }, [openUpload, canUpload, onUploadOpened]);

  // Card previews: fetch each document's text once (local, permission-checked).
  useEffect(() => {
    if (docs.length === 0) return;
    let alive = true;
    (async () => {
      for (const d of docs) {
        if (previewTried.current.has(d.id)) continue;
        previewTried.current.add(d.id);
        try {
          const full = await call('/api/v1/documents/' + d.id);
          if (!alive) return;
          setPreviews((p) => ({ ...p, [d.id]: String(full.text || '') }));
        } catch {
          // Not readable — the register row simply shows no preview.
        }
      }
    })();
    return () => {
      alive = false;
    };
  }, [docs]);

  const uploadFile = async (file: File) => {
    setError('');
    setUploading(true);
    setNotice((isTemporary ? 'Submitting ' : 'Uploading ') + file.name + '…');
    try {
      if (isTemporary && !folderId) throw new Error('Choose a shared folder before submitting a change.');
      const body = new FormData();
      body.append('file', file);
      if (folderId) body.append('folder_id', folderId);
      else {
        body.append('roles', access);
        body.append('source', 'Uploads');
      }
      if (supersedes) body.append('supersedes_document_id', supersedes);
      const result = await call('/api/v1/documents', { method: 'POST', body });
      if (result.approval_required) {
        setAccess('employee,manager,admin');
        setSupersedes('');
        resetHistory();
        setNotice(`${file.name} was submitted for review. It will not replace the live file unless someone with access approves it.`);
        setUploadOpen(false);
        await loadChangeRequests();
        return;
      }
      setAccess('employee,manager,admin');
      setSupersedes('');
      resetHistory();
      setNotice(file.name + ' queued for indexing…');
      setUploadOpen(false);
      let found = false;
      for (let i = 0; i < 10 && !found; i++) {
        await new Promise((r) => setTimeout(r, 1500));
        // New uploads sort newest-first, so the first bounded page is enough to detect one.
        found = (await documentPage(0, 100)).documents.some((d: Doc) => d.filename === file.name);
      }
      setDocs(await loadAllDocuments());
      setNotice(found ? '' : 'Not listed yet: indexing may still be running, or the embedding service may be unavailable.');
    } catch (err: any) {
      setNotice('');
      setError(err.message);
    } finally {
      setUploading(false);
    }
  };

  const upload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) void uploadFile(file);
  };

  const drop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void uploadFile(file);
  };

  const arm = (id: number, kind: 'sup' | 'cur' | 'del', ms: number) => {
    setArmDoc({ id, kind });
    setTimeout(() => setArmDoc((c) => (c && c.id === id && c.kind === kind ? null : c)), ms);
  };

  const toggleLifecycle = async (d: Doc) => {
    const kind = d.lifecycle === 'superseded' ? 'cur' : 'sup';
    if (armDoc?.id !== d.id || armDoc?.kind !== kind) return arm(d.id, kind, 4000);
    setArmDoc(null);
    try {
      await call('/api/v1/documents/' + d.id + '/lifecycle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ lifecycle: d.lifecycle === 'superseded' ? 'current' : 'superseded' }),
      });
      resetHistory();
      await reload();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const resetHistory = () => {
    setHistory({});
    setHistoryFor(null);
    setHistoryError('');
  };

  const toggleHistory = async (d: Doc) => {
    if (historyFor === d.id) {
      setHistoryFor(null);
      return;
    }
    setHistoryFor(d.id);
    setHistoryError('');
    if (history[d.id]) return;
    setHistoryLoading(d.id);
    try {
      const data = await call('/api/v1/documents/' + d.id + '/history');
      setHistory((current) => ({ ...current, [d.id]: data.revisions }));
    } catch (e: any) {
      setHistoryError(e.message);
    } finally {
      setHistoryLoading(null);
    }
  };

  const remove = async (d: Doc) => {
    if (armDoc?.id !== d.id || armDoc?.kind !== 'del') return arm(d.id, 'del', 5000);
    setArmDoc(null);
    try {
      await call('/api/v1/documents/' + d.id, { method: 'DELETE' });
      resetHistory();
      await reload();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const visible = filter.trim()
    ? docs.filter((d) => d.filename.toLowerCase().includes(filter.trim().toLowerCase()))
    : docs;
  const replacementOptions = docs.filter(
    (d) => d.lifecycle !== 'superseded' && (folderId ? String(d.folder_id) === folderId : !d.folder_id),
  );

  return (
      <div
        className={'page documents-page' + (isTemporary ? ' temp-read-only' : '')}
        onCopy={isTemporary ? (event) => event.preventDefault() : undefined}
        onCut={isTemporary ? (event) => event.preventDefault() : undefined}
        onContextMenu={isTemporary ? (event) => event.preventDefault() : undefined}
      >
      <header className="page-head">
        <div className="page-head-text">
          <h2 className="page-title">Documents</h2>
          <p className="page-lede">
            <span className="page-count">{docs.length}</span> document{docs.length === 1 ? '' : 's'} indexed on this
            deployment. Only records your role can open are listed.
          </p>
        </div>
        <div className="page-actions">
          {docs.length > 0 && (
            <div className="search-field">
              <Icon name="Search" size={15} />
              <input
                type="search"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter by filename"
                aria-label="Filter documents by filename"
              />
            </div>
          )}
          {canUpload && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={uploading}
              aria-expanded={uploadOpen}
              aria-controls="upload-panel"
              onClick={() => setUploadOpen((open) => !open)}
            >
              <Icon name="Upload" size={15} />
              {uploading ? (isTemporary ? 'Submitting…' : 'Uploading…') : uploadOpen ? 'Close upload' : isTemporary ? 'Propose file change' : 'Upload'}
            </button>
          )}
        </div>
      </header>

      {changeRequests.length > 0 && (
        <section className="document-change-list" aria-label="File change requests">
          <div className="document-change-head"><div><h3>File change requests</h3><p>Changes from temporary accounts stay out of the live library until another person with access approves them.</p></div><button type="button" className="btn btn-ghost btn-sm" onClick={() => void loadChangeRequests()}>Refresh</button></div>
          <ul>
            {changeRequests.map((change) => (
              <li key={change.id}>
                <span><b>{change.filename}</b><small>{change.requested_by} · {change.document_id ? 'Replacement' : 'New file'} · {change.created_at ? fmtDate(change.created_at) : 'recent'}</small></span>
                <span className={'tag ' + (change.status === 'pending' ? 'tag-warn' : change.status === 'approved' ? 'tag-ok' : 'tag-muted')}>{change.status}</span>
                <button type="button" className="btn btn-ghost btn-sm" disabled={changeBusy} onClick={() => void openChange(change)}>{change.can_review ? 'Review' : 'View status'}</button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {selectedChange && (
        <section className={'document-change-review' + (isTemporary ? ' temp-read-only' : '')} aria-label={`Review file change ${selectedChange.filename}`}>
          <div className="document-change-head"><div><h3>{selectedChange.can_review ? 'Review proposed change' : 'Your file change'}</h3><p>{selectedChange.filename} · requested by {selectedChange.requested_by} · {selectedChange.status}</p></div><button type="button" className="btn btn-ghost btn-sm" onClick={() => setSelectedChange(null)}>Close</button></div>
          {selectedChange.preview_error && <p className="alert alert-error">The uploaded file could not be previewed: {selectedChange.preview_error}</p>}
          {selectedChange.current_text && <div className="document-change-preview"><h4>Current file</h4><pre tabIndex={0}>{selectedChange.current_text}</pre></div>}
          {selectedChange.proposed_text && <div className="document-change-preview"><h4>Proposed file</h4><pre tabIndex={0}>{selectedChange.proposed_text}</pre></div>}
          {!selectedChange.proposed_text && !selectedChange.preview_error && <p className="muted">The proposed content has been erased or is no longer available.</p>}
          {selectedChange.can_review && selectedChange.status === 'pending' && (
            <div className="filters-actions"><button type="button" className="btn btn-primary" disabled={changeBusy} onClick={() => void decideChange(true)}>{changeBusy ? 'Processing…' : 'Approve and publish'}</button><button type="button" className="btn btn-ghost" disabled={changeBusy} onClick={() => void decideChange(false)}>Reject and erase</button></div>
          )}
        </section>
      )}

      {canUpload && uploadOpen && (
        <section className="upload-panel" id="upload-panel" aria-label={isTemporary ? 'Submit a file change for approval' : 'Upload a document'}>
          <div
            className={'upload-drop' + (dragOver ? ' is-over' : '')}
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragOver(false);
            }}
            onDrop={drop}
          >
            <span className="upload-icon" aria-hidden="true">
              <Icon name="Upload" size={18} />
            </span>
            <div className="upload-copy">
              <b>{isTemporary ? 'Submit a change for review' : 'Drop a document here'}</b>
              <small>.txt, .md, .pdf, .docx or .csv</small>
            </div>
            <button type="button" className="btn btn-ghost" disabled={uploading} onClick={() => uploadInput.current?.click()}>
              {uploading ? 'Uploading…' : 'Choose file'}
            </button>
            <input
              ref={uploadInput}
              className="sr-only"
              type="file"
              accept=".txt,.md,.pdf,.docx,.csv"
              onChange={upload}
              aria-label="Choose a document to upload"
            />
          </div>
          <div className="upload-options">
            {destinationFolders.length > 0 && (
              <div className="field">
                <label htmlFor="upload-folder">Save in</label>
                <select
                  id="upload-folder"
                  value={folderId}
                  onChange={(e) => {
                    setFolderId(e.target.value);
                    setSupersedes('');
                  }}
                >
                  {!isTemporary && <option value="">Role-based upload (legacy)</option>}
                  {destinationFolders.map((folder) => (
                    <option key={folder.id} value={folder.id}>{folder.path}</option>
                  ))}
                </select>
                {isTemporary && <small className="muted">A reviewer who can access the file must approve before the live document changes.</small>}
              </div>
            )}
            {replacementOptions.length > 0 && (
              <div className="field">
                <label htmlFor="upload-replaces">Replaces</label>
                <select id="upload-replaces" value={supersedes} onChange={(e) => setSupersedes(e.target.value)}>
                  <option value="">New document</option>
                  {replacementOptions.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.filename}{d.folder_path ? ` — ${d.folder_path}` : ''}
                    </option>
                  ))}
                </select>
                <small className="muted">
                  Same-name uploads replace automatically. Pick a document here to link a renamed revision.
                </small>
              </div>
            )}
            {!folderId && !isTemporary && (
              <div className="field">
                <label htmlFor="upload-access">Visible to</label>
                <select id="upload-access" value={access} onChange={(e) => setAccess(e.target.value)}>
                  <option value="employee,manager,admin">Everyone</option>
                  <option value="manager,admin">Managers and admins</option>
                  <option value="admin">Admins only</option>
                </select>
              </div>
            )}
          </div>
        </section>
      )}

      {notice && (
        <p className="alert alert-info" role="status">
          {uploading ? <span className="spinner" aria-hidden="true" /> : <Icon name="Check" size={15} />}
          {notice}
        </p>
      )}
      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}

      {docs.length === 0 &&
        (canUpload ? (
          <section className="empty-state">
            <div className="empty-state-top">
              <span className="empty-icon" aria-hidden="true">
                <Icon name="Documents" size={20} />
              </span>
              <div>
                <h2>{uploadOpen ? 'Your library will appear here' : 'No documents yet'}</h2>
                <p className="muted">
                  {uploadOpen
                    ? 'Choose a supported file above and set who can access it before uploading.'
                    : 'Upload a file to start the knowledge base. Only documents your role permits will be searchable.'}
                </p>
              </div>
              {!uploadOpen && (
                <button type="button" className="btn btn-primary" onClick={() => setUploadOpen(true)}>
                  <Icon name="Upload" size={15} />
                  Upload a document
                </button>
              )}
            </div>
            <ol className="steps">
              <li>
                <b>Upload a document</b>
                <p>.txt, .md, .pdf, .docx or .csv. The server indexes files so permitted people can find them.</p>
              </li>
              <li>
                <b>Ask a question</b>
                <p>Answers come only from what you uploaded, filtered by role.</p>
              </li>
              <li>
                <b>Check the source</b>
                <p>Every answer cites the exact passage. Open a source to read it in context.</p>
              </li>
            </ol>
          </section>
        ) : (
          <p className="empty">No documents yet. Ask an admin or manager to upload some.</p>
        ))}

      {docs.length > 0 && visible.length === 0 && (
        <div className="empty no-results">
          <p>No documents match “{filter}”.</p>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setFilter('')}>
            <Icon name="Close" size={13} /> Clear filter
          </button>
        </div>
      )}

      {visible.length > 0 && (
        <div className="register" role="list">
          <div className="register-head" aria-hidden="true">
            <span>Record</span>
            <span>Access</span>
            <span>Status</span>
            <span>Actions</span>
          </div>
          {visible.map((d) => {
            const superseded = d.lifecycle === 'superseded';
            const date = fmtDate(d.effective_at)
              ? `Effective ${fmtDate(d.effective_at)}`
              : fmtDate(d.created_at)
                ? `Added ${fmtDate(d.created_at)}`
                : '';
            const meta = [fileExt(d.filename), d.folder_path || d.source, date].filter(Boolean).join(' · ');
            return (
              <article className={'register-entry' + (superseded ? ' is-old' : '')} key={d.id} role="listitem">
                <div className="register-row">
                  <div className="register-record">
                    <div className="register-title">
                      <b title={d.filename}>{d.filename}</b>
                      {previews[d.id] && <small>{firstLines(previews[d.id])}</small>}
                      <span className="register-meta">{meta}</span>
                    </div>
                  </div>
                  <div className="register-access">
                    <Icon name="Lock" size={12} />
                    <span>{d.allowed_roles.split(',').join(', ')}</span>
                  </div>
                  <div className="register-status">
                    <span className={'tag ' + (superseded ? 'tag-muted' : 'tag-ok')}>
                      {superseded ? 'Superseded' : d.status}
                    </span>
                  </div>
                  <div className="register-actions">
                    <button className="register-open" onClick={() => onOpenDoc({ id: d.id, filename: d.filename })}>
                      Open <Icon name="Chevron" size={12} />
                    </button>
                    <details className="register-more">
                      <summary aria-label={`More actions for ${d.filename}`}>
                        <Icon name="More" size={16} />
                      </summary>
                      <div className="register-more-panel" role="group" aria-label={`Actions for ${d.filename}`}>
                        <button className="text-btn" onClick={() => toggleHistory(d)}>
                          {historyFor === d.id ? 'Hide history' : 'Revision history'}
                        </button>
                        {isAdmin && (
                          <>
                            <button
                              className={'text-btn' + (armDoc?.id === d.id && armDoc.kind !== 'del' ? ' is-armed' : '')}
                              onClick={() => toggleLifecycle(d)}
                            >
                              {superseded
                                ? armDoc?.id === d.id && armDoc.kind === 'cur'
                                  ? 'Confirm: make current'
                                  : 'Mark current'
                                : armDoc?.id === d.id && armDoc.kind === 'sup'
                                  ? 'Confirm: supersede'
                                  : 'Supersede'}
                            </button>
                            <button
                              className={'text-btn is-danger' + (armDoc?.id === d.id && armDoc.kind === 'del' ? ' is-armed' : '')}
                              title="Permanently removes this document and its search index"
                              onClick={() => remove(d)}
                            >
                              {armDoc?.id === d.id && armDoc.kind === 'del' ? 'Confirm delete' : 'Delete'}
                            </button>
                          </>
                        )}
                      </div>
                    </details>
                  </div>
                </div>
                {historyFor === d.id && (
                  <section className="doc-history" aria-label={`Revision history for ${d.filename}`}>
                    <div className="doc-history-head">
                      <b>Revision history</b>
                      {history[d.id] && <small className="muted">{history[d.id].length} revision{history[d.id].length === 1 ? '' : 's'}</small>}
                    </div>
                    {historyLoading === d.id ? (
                      <p className="muted small">Loading revisions…</p>
                    ) : historyError ? (
                      <p className="alert alert-error" role="alert">{historyError}</p>
                    ) : (
                      <>
                        <ol>
                          {[...(history[d.id] || [])].reverse().map((rev) => (
                            <li key={rev.id} className="doc-history-row">
                              <div className="doc-history-title">
                                <b>{rev.filename}</b>
                                <span className={'tag ' + (rev.lifecycle === 'current' ? 'tag-ok' : 'tag-warn')}>
                                  {rev.lifecycle}
                                </span>
                                {rev.id === d.id && <span className="tag">This document</span>}
                              </div>
                              <div className="doc-history-meta">
                                {fmtDate(rev.effective_at) && <span>Effective {fmtDate(rev.effective_at)}</span>}
                                {fmtDate(rev.created_at) && <span>Added {fmtDate(rev.created_at)}</span>}
                                {rev.folder_path && <span>{rev.folder_path}</span>}
                              </div>
                              {rev.id !== d.id && (
                                <button
                                  className="text-btn"
                                  onClick={() => onOpenDoc({ id: rev.id, filename: rev.filename })}
                                >
                                  Open revision <Icon name="Chevron" size={12} />
                                </button>
                              )}
                            </li>
                          ))}
                        </ol>
                        {!history[d.id]?.length && <p className="muted small">No earlier revisions.</p>}
                      </>
                    )}
                  </section>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
