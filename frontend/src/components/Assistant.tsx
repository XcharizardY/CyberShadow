// Tool-using assistant interface for scoped search and approval-gated file proposals.
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { API, callText, type ViewerTarget } from '../api';
import { Icon } from '../icons';
import './assistant.css';

const MAX_HISTORY_TURNS = 10;
const MAX_MESSAGE_CHARS = 4000; // the server's limit per message

interface Step { tool: string; arguments: Record<string, unknown>; ok: boolean; summary: string }
interface Source { document_id: number | null; filename: string; excerpt: string; kind?: 'document' }

// Proposal types
interface CreateFileProposal { token: string; tool: 'create_file'; arguments: { filename: string; content: string }; summary: string }
interface EditPreview { base_sha256: string; result_sha256: string; diff: string }
interface EditFileProposal {
  token: string;
  tool: 'edit_file';
  arguments: { grant_id: number; path: string; edits: Array<{ old_text: string; new_text: string }> };
  preview?: EditPreview;
  summary: string;
}
type Proposal = CreateFileProposal | EditFileProposal;

interface AgentReply { answer: string; steps: Step[]; sources: Source[]; pending: Proposal[]; generation_mode: string }
interface FileInfo { id: number; filename: string; size_bytes: number; created_at: string | null }
interface LocalGrant { id: number; name: string; path: string; active: boolean; created_at: string | null }
interface Turn { role: 'user' | 'assistant'; content: string; reply?: AgentReply }
type Decision = 'approved' | 'declined' | 'failed' | 'conflict';

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : 'Something went wrong';
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = init.body ? { 'Content-Type': 'application/json' } : {};
  let response: Response;
  try {
    response = await fetch(`${API}${path}`, { ...init, headers, credentials: 'include' });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new Error('Cannot reach the server. Is the backend running?');
  }
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body: unknown = await response.json();
      if (typeof body === 'object' && body !== null && 'detail' in body && typeof (body as { detail: unknown }).detail === 'string') detail = (body as { detail: string }).detail;
    } catch { /* keep the generic message */ }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

async function downloadFile(file: FileInfo): Promise<void> {
  const text = await callText(`/api/v1/me/files/${file.id}`);
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = file.filename;
  link.click();
  URL.revokeObjectURL(url);
}

function formatBytes(bytes: number): string {
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}

function diffStats(diff: string): { added: number; removed: number } {
  let added = 0;
  let removed = 0;
  diff.split('\n').forEach((line, index) => {
    if (index < 2 && (line.startsWith('--- ') || line.startsWith('+++ '))) return;
    if (line.startsWith('+')) added += 1;
    else if (line.startsWith('-')) removed += 1;
  });
  return { added, removed };
}

function describeStep(step: Step): string {
  const args = step.arguments;
  if (step.tool === 'search_documents' && typeof args.query === 'string') return `Searched for “${args.query}”`;
  if (step.tool === 'calculate' && typeof args.expression === 'string') return `Calculated ${args.expression}`;
  if (step.tool === 'create_file') return 'Prepared a file';
  if (step.tool === 'edit_file') return step.ok ? `Prepared an edit to ${args.path}` : 'Could not prepare an edit';
  if (step.tool === 'list_folder') return `Listed ${args.path || 'root'}`;
  if (step.tool === 'search_files' && typeof args.query === 'string') return `Searched files for “${args.query}”`;
  if (step.tool === 'read_file') return `Read ${args.path}`;
  return step.tool;
}

function DiffView({ diff, path }: { diff: string; path: string }) {
  const lines = diff.replace(/\n$/, '').split('\n');
  return (
    <div className="assistant-diff-panel">
      <div className="assistant-diff-toolbar">
        <span>Full diff</span>
        <span>{lines.length} line{lines.length === 1 ? '' : 's'}</span>
      </div>
      <pre className="assistant-diff" tabIndex={0} aria-label={`Diff for ${path}`}>
        {lines.map((line, index) => {
          const kind = index < 2 && (line.startsWith('--- ') || line.startsWith('+++ ')) ? 'diff-file'
            : line.startsWith('@@') ? 'diff-hunk'
            : line.startsWith('+') ? 'diff-add'
            : line.startsWith('-') ? 'diff-remove'
            : 'diff-context';
          return (
            <span key={index} className={kind}>
              {line}
              {'\n'}
            </span>
          );
        })}
      </pre>
    </div>
  );
}

function proposalStatus(tool: Proposal['tool'], decision: Decision | undefined): { label: string; tone: 'pending' | 'ok' | 'muted' | 'bad' } {
  if (decision === undefined) return { label: 'Awaiting approval', tone: 'pending' };
  if (decision === 'approved') return { label: tool === 'create_file' ? 'Created' : 'Applied', tone: 'ok' };
  if (decision === 'declined') return { label: 'Declined', tone: 'muted' };
  if (decision === 'conflict') return { label: 'Conflict', tone: 'bad' };
  return { label: 'Failed', tone: 'bad' };
}

function ProposalCard({ proposal, decision, deciding, onDecide }: { proposal: Proposal; decision: Decision | undefined; deciding: boolean; onDecide: (proposal: Proposal, approve: boolean) => void }) {
  const status = proposalStatus(proposal.tool, decision);

  if (proposal.tool === 'create_file') {
    const { filename, content } = proposal.arguments;
    return (
      <div className="assistant-proposal">
        <div className="assistant-proposal-head">
          <div className="assistant-proposal-title">
            <span className="assistant-proposal-kicker">Proposed file</span>
            <strong>{filename}</strong>
          </div>
          <span className={`assistant-proposal-status ${status.tone}`}>{status.label}</span>
        </div>
        <div className="assistant-proposal-meta">
          <span>{formatBytes(new TextEncoder().encode(content).length)}</span>
        </div>
        <pre className="assistant-proposal-content" tabIndex={0} aria-label={`Contents of ${filename}`}>{content}</pre>
        {decision === undefined && (
          <div className="assistant-actions">
            <button type="button" className="assistant-primary" disabled={deciding} onClick={() => onDecide(proposal, true)}>
              {deciding ? 'Creating…' : 'Create file'}
            </button>
            <button type="button" className="ghost" disabled={deciding} onClick={() => onDecide(proposal, false)}>Decline</button>
          </div>
        )}
        {decision === 'approved' && <p className="assistant-decision ok">Created. Find it under My files.</p>}
        {decision === 'declined' && <p className="assistant-decision">Declined. Nothing was created.</p>}
        {decision === 'failed' && <p className="assistant-decision bad">Could not create it. Ask the assistant again.</p>}
        {decision === 'conflict' && <p className="assistant-decision bad">File changed on disk. Ask the assistant again.</p>}
      </div>
    );
  }

  // edit_file proposal
  const { path, edits } = proposal.arguments;
  const preview = proposal.preview;
  const diff = preview?.diff ?? '';
  const { added, removed } = diffStats(diff);

  return (
    <div className="assistant-proposal assistant-proposal-edit">
      <div className="assistant-proposal-head">
        <div className="assistant-proposal-title">
          <span className="assistant-proposal-kicker">Proposed edit</span>
          <strong>{path}</strong>
        </div>
        <span className={`assistant-proposal-status ${status.tone}`}>{status.label}</span>
      </div>
      {diff && (
        <div className="assistant-proposal-meta">
          <span>{edits.length} hunk{edits.length === 1 ? '' : 's'}</span>
          {added > 0 && <span className="diff-stat add">+{added}</span>}
          {removed > 0 && <span className="diff-stat remove">-{removed}</span>}
        </div>
      )}
      {diff ? (
        <DiffView diff={diff} path={path} />
      ) : (
        <p className="assistant-decision bad">The full diff could not be shown, so this edit cannot be approved here. Ask the assistant again.</p>
      )}
      {decision === undefined && (
        <div className="assistant-actions">
          {diff && (
            <button type="button" className="assistant-primary" disabled={deciding} onClick={() => onDecide(proposal, true)}>
              {deciding ? 'Applying…' : 'Apply edit'}
            </button>
          )}
          <button type="button" className="ghost" disabled={deciding} onClick={() => onDecide(proposal, false)}>Decline</button>
        </div>
      )}
      {decision === 'approved' && <p className="assistant-decision ok">Applied. The file has been updated.</p>}
      {decision === 'declined' && <p className="assistant-decision">Declined. Nothing was changed.</p>}
      {decision === 'failed' && <p className="assistant-decision bad">Could not apply the edit. Ask the assistant again.</p>}
      {decision === 'conflict' && <p className="assistant-decision bad">File changed on disk since the proposal was made. Ask the assistant again.</p>}
    </div>
  );
}

function Message({ turn, decisions, decidingTokens, onDecide, onOpenDoc }: {
  turn: Turn;
  decisions: Record<string, Decision>;
  decidingTokens: Record<string, boolean>;
  onDecide: (proposal: Proposal, approve: boolean) => void;
  onOpenDoc?: (target: ViewerTarget) => void;
}) {
  if (turn.role === 'user') return <div className="assistant-msg user"><p>{turn.content}</p></div>;
  const reply = turn.reply;
  return (
    <div className="assistant-msg bot">
      {reply && reply.steps.length > 0 && (
        <ul className="assistant-steps" aria-label="What the assistant did">
          {reply.steps.map((step, index) => (
            <li key={index} className={step.ok ? 'ok' : 'bad'}>
              <strong>{describeStep(step)}</strong>
              <span>{step.summary}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="assistant-answer">{turn.content}</p>
      {reply?.pending.map((proposal) => (
        <ProposalCard
          key={proposal.token}
          proposal={proposal}
          decision={decisions[proposal.token]}
          deciding={decidingTokens[proposal.token] === true}
          onDecide={onDecide}
        />
      ))}
      {reply && reply.sources.length > 0 && (
        <details className="assistant-sources">
          <summary>{reply.sources.length} source{reply.sources.length === 1 ? '' : 's'}</summary>
          <ul>
            {reply.sources.map((source) => {
              const documentId = source.document_id;
              return (
                <li key={`${source.kind ?? 'document'}-${documentId ?? ''}-${source.filename}`}>
                  <strong>{source.filename}</strong>
                  <span>{source.excerpt}</span>
                  {documentId !== null && onOpenDoc && (
                    <button
                      type="button"
                      className="ghost assistant-source-open"
                      onClick={() => onOpenDoc({ id: documentId, filename: source.filename, excerpt: source.excerpt })}
                    >
                      Open document
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        </details>
      )}
      {reply && <small className="assistant-meta">{reply.generation_mode}</small>}
    </div>
  );
}

export function Assistant({ onOpenDoc, restrictDownloads = false }: { onOpenDoc?: (target: ViewerTarget) => void; restrictDownloads?: boolean }) {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [localFolders, setLocalFolders] = useState(false);
  const [files, setFiles] = useState<FileInfo[]>([]);
  const [grants, setGrants] = useState<LocalGrant[]>([]);
  const [decisions, setDecisions] = useState<Record<string, Decision>>({});
  const [decidingTokens, setDecidingTokens] = useState<Record<string, boolean>>({});
  const [armed, setArmed] = useState<number | null>(null);
  const [grantArmed, setGrantArmed] = useState<number | null>(null);
  const [removingFileId, setRemovingFileId] = useState<number | null>(null);
  const [revokingGrantId, setRevokingGrantId] = useState<number | null>(null);
  const abort = useRef<AbortController | null>(null);
  const logEnd = useRef<HTMLDivElement | null>(null);
  const decidingRef = useRef<Set<string>>(new Set());
  const fileArmTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const grantArmTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadFiles = useCallback(async () => {
    try {
      setFiles((await request<{ files: FileInfo[] }>('/api/v1/me/files')).files);
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  const loadGrants = useCallback(async () => {
    try {
      setGrants((await request<{ grants: LocalGrant[] }>('/api/v1/me/local-folder-grants')).grants);
    } catch {
      // The endpoint is absent outside a Personal workspace with the feature enabled.
      setGrants([]);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    request<{ enabled: boolean; local_folders?: boolean }>('/api/v1/agent/tools')
      .then((result) => {
        if (cancelled) return;
        setEnabled(result.enabled);
        setLocalFolders(result.local_folders === true);
      })
      .catch((e: unknown) => { if (!cancelled) { setEnabled(false); setError(errorText(e)); } });
    void loadFiles();
    void loadGrants();
    return () => {
      cancelled = true;
      abort.current?.abort();
      if (fileArmTimer.current !== null) clearTimeout(fileArmTimer.current);
      if (grantArmTimer.current !== null) clearTimeout(grantArmTimer.current);
    };
  }, [loadFiles, loadGrants]);

  useEffect(() => { logEnd.current?.scrollIntoView?.({ block: 'end' }); }, [turns, busy]);

  const send = async (event?: FormEvent) => {
    event?.preventDefault();
    const text = input.trim();
    if (!text || busy || enabled === false) return;
    const history = turns.slice(-MAX_HISTORY_TURNS).map(({ role, content }) => ({ role, content: content.slice(0, MAX_MESSAGE_CHARS) }));
    setTurns((previous) => [...previous, { role: 'user', content: text }]);
    setInput('');
    setError('');
    setNotice('');
    setBusy(true);
    const controller = new AbortController();
    abort.current = controller;
    try {
      const reply = await request<AgentReply>('/api/v1/agent', { method: 'POST', body: JSON.stringify({ message: text, history }), signal: controller.signal });
      setTurns((previous) => [...previous, { role: 'assistant', content: reply.answer, reply }]);
    } catch (e) {
      if (e instanceof DOMException && e.name === 'AbortError') setNotice('Stopped.');
      else setError(errorText(e));
    } finally {
      setBusy(false);
      abort.current = null;
    }
  };

  const usePrompt = (text: string) => {
    setInput(text);
    document.getElementById('assistant-input')?.focus();
  };

  const decide = async (proposal: Proposal, approve: boolean) => {
    if (decidingRef.current.has(proposal.token)) return;
    if (!approve) {
      setDecisions((previous) => ({ ...previous, [proposal.token]: 'declined' }));
      return;
    }
    decidingRef.current.add(proposal.token);
    setDecidingTokens((previous) => ({ ...previous, [proposal.token]: true }));
    setError('');
    try {
      const body = proposal.tool === 'edit_file'
        ? {
            token: proposal.token,
            tool: proposal.tool,
            arguments: proposal.arguments,
            base_sha256: proposal.preview?.base_sha256,
            result_sha256: proposal.preview?.result_sha256,
          }
        : { token: proposal.token, tool: proposal.tool, arguments: proposal.arguments };
      await request('/api/v1/agent/approve', { method: 'POST', body: JSON.stringify(body) });
      setDecisions((previous) => ({ ...previous, [proposal.token]: 'approved' }));
      await loadFiles();
      await loadGrants();
    } catch (e) {
      const msg = errorText(e);
      if (msg.includes('has changed since') || msg.includes('changed on disk') || msg.includes('conflict')) {
        setDecisions((previous) => ({ ...previous, [proposal.token]: 'conflict' }));
      } else {
        setDecisions((previous) => ({ ...previous, [proposal.token]: 'failed' }));
      }
      setError(msg);
    } finally {
      decidingRef.current.delete(proposal.token);
      setDecidingTokens((previous) => {
        if (!(proposal.token in previous)) return previous;
        const next = { ...previous };
        delete next[proposal.token];
        return next;
      });
    }
  };

  const removeFile = async (file: FileInfo) => {
    if (removingFileId === file.id) return;
    if (armed !== file.id) {
      if (fileArmTimer.current !== null) clearTimeout(fileArmTimer.current);
      setArmed(file.id);
      fileArmTimer.current = setTimeout(() => {
        fileArmTimer.current = null;
        setArmed((was) => (was === file.id ? null : was));
      }, 4500);
      return;
    }
    if (fileArmTimer.current !== null) {
      clearTimeout(fileArmTimer.current);
      fileArmTimer.current = null;
    }
    setArmed(null);
    setRemovingFileId(file.id);
    try {
      await request(`/api/v1/me/files/${file.id}`, { method: 'DELETE' });
      await loadFiles();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setRemovingFileId((current) => (current === file.id ? null : current));
    }
  };

  const addGrant = async () => {
    setError('');
    const bridge = window.cybershadowDesktop;
    if (!bridge?.pickLocalFolder) {
      setError('Folder picking is only available in the desktop app.');
      return;
    }
    try {
      const result = await bridge.pickLocalFolder();
      if (!result || result.canceled || !result.path) return;
      const picked = result.path.split(/[\\/]/).filter(Boolean).pop() || 'Folder';
      const base = picked.replace(/[^A-Za-z0-9 _.-]/g, ' ').replace(/\s+/g, ' ').trim().replace(/^[^A-Za-z0-9]+/, '').slice(0, 140) || 'Folder';
      let name = base;
      for (let suffix = 2; grants.some((grant) => grant.name === name); suffix += 1) name = `${base} ${suffix}`;
      await request('/api/v1/me/local-folder-grants', { method: 'POST', body: JSON.stringify({ name, path: result.path }) });
      await loadGrants();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const revokeGrant = async (grant: LocalGrant) => {
    if (revokingGrantId === grant.id) return;
    if (grantArmed !== grant.id) {
      if (grantArmTimer.current !== null) clearTimeout(grantArmTimer.current);
      setGrantArmed(grant.id);
      grantArmTimer.current = setTimeout(() => {
        grantArmTimer.current = null;
        setGrantArmed((was) => (was === grant.id ? null : was));
      }, 4500);
      return;
    }
    if (grantArmTimer.current !== null) {
      clearTimeout(grantArmTimer.current);
      grantArmTimer.current = null;
    }
    setGrantArmed(null);
    setRevokingGrantId(grant.id);
    setError('');
    try {
      await request(`/api/v1/me/local-folder-grants/${grant.id}`, { method: 'DELETE' });
      await loadGrants();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setRevokingGrantId((current) => (current === grant.id ? null : current));
    }
  };

  return (
    <div
      className={'page assistant-page' + (restrictDownloads ? ' temp-read-only' : '')}
      onCopy={restrictDownloads ? (event) => event.preventDefault() : undefined}
      onCut={restrictDownloads ? (event) => event.preventDefault() : undefined}
      onContextMenu={restrictDownloads ? (event) => event.preventDefault() : undefined}
    >
      <header className="page-head">
        <div className="page-head-text">
          <h2 className="page-title">Ask the assistant</h2>
          <p className="page-lede">
            Searches your documents as you, does maths exactly, and drafts files for you to approve. In a Personal workspace with local
            folder access enabled, it can also read and propose edits to files in folders you explicitly grant.
          </p>
        </div>
      </header>

      <div className="assistant-layout">
        <div className="assistant-main">
          {enabled === false && <p className="assistant-notice">The assistant&apos;s tools are not available on this server.</p>}

          {turns.length > 0 && (
            <div className="assistant-log" role="log" aria-live="polite">
              {turns.map((turn, index) => (
                <Message
                  key={index}
                  turn={turn}
                  decisions={decisions}
                  decidingTokens={decidingTokens}
                  onDecide={(proposal, approve) => void decide(proposal, approve)}
                  onOpenDoc={onOpenDoc}
                />
              ))}
              {busy && (
                <p className="assistant-working">
                  <span className="spinner" aria-hidden="true" />
                  Working… the model can take a minute.
                </p>
              )}
              <div ref={logEnd} />
            </div>
          )}

          {error && <p className="assistant-error" role="alert">{error}</p>}
          {notice && <p className="assistant-notice">{notice}</p>}

          {turns.length === 0 && enabled !== false && (
            <section className="assistant-intro" aria-labelledby="assistant-intro-title">
              <span className="assistant-intro-icon" aria-hidden="true">
                <Icon name="Spark" size={19} />
              </span>
              <div className="assistant-intro-copy">
                <h3 id="assistant-intro-title">Start with a question or a task</h3>
                <p>
                  Ask in plain language. The assistant searches what you can already open, shows its sources, and asks
                  before it drafts or edits a file.
                </p>
                <div className="assistant-prompts" aria-label="Example requests">
                  <button type="button" onClick={() => usePrompt('Summarize the travel policy for me.')}>
                    Summarize a policy
                  </button>
                  <button type="button" onClick={() => usePrompt('Calculate 18% of 240.')}>
                    Do a calculation
                  </button>
                  <button type="button" onClick={() => usePrompt('Draft a one-page onboarding checklist for a new hire.')}>
                    Draft a checklist
                  </button>
                </div>
              </div>
            </section>
          )}

          <form className="assistant-form" onSubmit={(event) => void send(event)}>
            <label htmlFor="assistant-input" className="assistant-sr">Message the assistant</label>
            <textarea
              id="assistant-input"
              value={input}
              placeholder="Ask about your documents, calculate something, or request a file…"
              maxLength={MAX_MESSAGE_CHARS}
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => { if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) { event.preventDefault(); void send(); } }}
            />
            <div className="assistant-form-bar">
              <small>Ctrl + Enter to send</small>
              <div className="assistant-actions">
                {busy && <button type="button" className="ghost" onClick={() => abort.current?.abort()}>Stop</button>}
                <button type="submit" disabled={busy || !input.trim() || enabled === false}>
                  Send <Icon name="Send" size={15} />
                </button>
              </div>
            </div>
          </form>
        </div>

        <aside className="assistant-rail" aria-label="Assistant context">
          <section className="rail-card spotlight assistant-capabilities-card">
            <h3>What it can do</h3>
            <ul className="assistant-capabilities">
              <li><Icon name="Search" size={15} /> Search documents you can open</li>
              <li><Icon name="Cpu" size={15} /> Calculate exactly</li>
              <li><Icon name="Documents" size={15} /> Draft files for your approval</li>
              {localFolders && (
                <>
                  <li><Icon name="Folder" size={15} /> List &amp; search granted local folders</li>
                  <li><Icon name="FileText" size={15} /> Read &amp; propose edits to local files</li>
                </>
              )}
            </ul>
          </section>

          {localFolders && enabled !== false && (
            <section className="rail-card spotlight assistant-grant-card">
              <div className="rail-head">
                <div className="rail-title">
                  <h3>Local folders</h3>
                  {grants.length > 0 && <span className="tag">{grants.length}</span>}
                </div>
                <button type="button" className="assistant-grant-add" onClick={() => void addGrant()} aria-label="Add folder grant">
                  <Icon name="Plus" size={13} /> Add folder
                </button>
              </div>
              {grants.length === 0 ? (
                <div className="assistant-grant-empty">
                  <span className="assistant-grant-empty-icon" aria-hidden="true">
                    <Icon name="Folder" size={15} />
                  </span>
                  <p>Grant a folder to let the assistant list, search, and read its files. Edits always need your approval.</p>
                </div>
              ) : (
                <ul className="assistant-file-list assistant-grant-list">
                  {grants.map((grant) => (
                    <li key={grant.id} className="assistant-grant-item">
                      <span className="assistant-grant-icon" aria-hidden="true">
                        <Icon name="Folder" size={14} />
                      </span>
                      <div className="assistant-grant-body">
                        <span className="assistant-file-name assistant-grant-name">
                          <strong>{grant.name}</strong>
                          <small className="assistant-grant-path" title={grant.path}>{grant.path}</small>
                        </span>
                        <span className="assistant-file-actions">
                          <button
                            type="button"
                            className={'ghost' + (grantArmed === grant.id ? ' assistant-armed' : '')}
                            disabled={revokingGrantId === grant.id}
                            onClick={() => void revokeGrant(grant)}
                            aria-label={grantArmed === grant.id ? `Confirm revoking access to ${grant.name}` : `Revoke access to ${grant.name}`}
                          >
                            {revokingGrantId === grant.id ? 'Revoking…' : grantArmed === grant.id ? 'Confirm revoke' : 'Revoke access'}
                          </button>
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}

          <section className="rail-card spotlight assistant-files-card">
            <div className="rail-head">
              <div className="rail-title">
                <h3>My files</h3>
                {files.length > 0 && <span className="tag">{files.length}</span>}
              </div>
            </div>
            {files.length === 0 ? (
              <p className="rail-empty">Files you approve appear here.</p>
            ) : (
              <ul className="assistant-file-list">
                {files.map((file) => (
                  <li key={file.id}>
                    <span className="assistant-file-name">
                      <strong>{file.filename}</strong>
                      <small>{formatBytes(file.size_bytes)}</small>
                    </span>
                    <span className="assistant-file-actions">
                      {!restrictDownloads && (
                        <button
                          type="button"
                          className="ghost"
                          aria-label={`Download ${file.filename}`}
                          onClick={() => void downloadFile(file).catch((e: unknown) => setError(errorText(e)))}
                        >
                          Download
                        </button>
                      )}
                      <button
                        type="button"
                        className={'ghost' + (armed === file.id ? ' assistant-armed' : '')}
                        disabled={removingFileId === file.id}
                        aria-label={armed === file.id ? `Confirm deleting ${file.filename}` : `Delete ${file.filename}`}
                        onClick={() => void removeFile(file)}
                      >
                        {removingFileId === file.id ? 'Deleting…' : armed === file.id ? 'Confirm delete' : 'Delete'}
                      </button>
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}