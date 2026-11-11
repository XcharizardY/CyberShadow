// Tool-using assistant interface for scoped search and approval-gated file proposals.
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { API, callText, type ViewerTarget } from '../api';
import { Icon } from '../icons';
import './assistant.css';

const MAX_HISTORY_TURNS = 10;
const MAX_MESSAGE_CHARS = 4000; // the server's limit per message

interface Step { tool: string; arguments: Record<string, unknown>; ok: boolean; summary: string }
interface Source { document_id: number | null; filename: string; excerpt: string; url?: string; kind?: 'document' | 'web' | 'web_result' }
interface Proposal { token: string; tool: string; arguments: { filename: string; content: string }; summary: string }
interface AgentReply { answer: string; steps: Step[]; sources: Source[]; pending: Proposal[]; generation_mode: string }
interface FileInfo { id: number; filename: string; size_bytes: number; created_at: string | null }
interface Turn { role: 'user' | 'assistant'; content: string; reply?: AgentReply }
type Decision = 'approved' | 'declined' | 'failed';

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : 'Something went wrong';
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  // The session is an HttpOnly cookie: fetch sends it automatically, and page scripts never hold the JWT.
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
    } catch {
      /* keep the generic message */
    }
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

function describeStep(step: Step): string {
  const args = step.arguments;
  if (step.tool === 'search_documents' && typeof args.query === 'string') return `Searched for “${args.query}”`;
  if (step.tool === 'search_web') return 'Searched the public web using your message';
  if (step.tool === 'calculate' && typeof args.expression === 'string') return `Calculated ${args.expression}`;
  if (step.tool === 'read_url' && typeof args.url === 'string') {
    try {
      return `Read ${new URL(args.url).hostname}`;
    } catch {
      return 'Read a web page';
    }
  }
  if (step.tool === 'create_file') return 'Prepared a file';
  return step.tool;
}

function ProposalCard({ proposal, decision, onDecide }: { proposal: Proposal; decision: Decision | undefined; onDecide: (proposal: Proposal, approve: boolean) => void }) {
  const { filename, content } = proposal.arguments;
  return (
    <div className="assistant-proposal">
      <div className="assistant-proposal-head">
        <strong>{filename}</strong>
        <span>{formatBytes(new TextEncoder().encode(content).length)} · {decision === undefined ? 'waiting for your approval' : decision === 'approved' ? 'approved' : decision === 'declined' ? 'declined' : 'failed'}</span>
      </div>
      <pre tabIndex={0} aria-label={`Contents of ${filename}`}>{content}</pre>
      {decision === undefined && (
        <div className="assistant-actions">
          <button type="button" onClick={() => onDecide(proposal, true)}>Create file</button>
          <button type="button" className="ghost" onClick={() => onDecide(proposal, false)}>Decline</button>
        </div>
      )}
      {decision === 'approved' && <p className="assistant-decision ok">Created. Find it under My files.</p>}
      {decision === 'declined' && <p className="assistant-decision">Declined. Nothing was created.</p>}
      {decision === 'failed' && <p className="assistant-decision bad">Could not create it. Ask the assistant again.</p>}
    </div>
  );
}

function Message({ turn, decisions, onDecide, onOpenDoc }: {
  turn: Turn;
  decisions: Record<string, Decision>;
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
      {reply?.pending.map((proposal) => <ProposalCard key={proposal.token} proposal={proposal} decision={decisions[proposal.token]} onDecide={onDecide} />)}
      {reply && reply.sources.length > 0 && (
        <details className="assistant-sources">
          <summary>{reply.sources.length} source{reply.sources.length === 1 ? '' : 's'}</summary>
          <ul>
            {reply.sources.map((source) => {
              const documentId = source.document_id;
              const isWeb = source.kind === 'web' || source.kind === 'web_result' || typeof source.url === 'string';
              const webUrl = source.kind === 'web' && source.url && /^https?:\/\//i.test(source.url) ? source.url : '';
              return (
                <li key={`${source.kind ?? 'document'}-${documentId ?? ''}-${source.url ?? source.filename}`}>
                  <strong>{source.filename}{isWeb && <span className="assistant-source-tag">Web</span>}</strong>
                  <span>{source.excerpt}</span>
                  {webUrl ? (
                    <a className="assistant-source-link" href={webUrl} target="_blank" rel="noreferrer noopener">Open page</a>
                  ) : documentId !== null && onOpenDoc && (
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
  const [webEnabled, setWebEnabled] = useState(false);
  const [files, setFiles] = useState<FileInfo[]>([]);
  const [decisions, setDecisions] = useState<Record<string, Decision>>({});
  const [armed, setArmed] = useState<number | null>(null);
  const abort = useRef<AbortController | null>(null);
  const logEnd = useRef<HTMLDivElement | null>(null);

  const loadFiles = useCallback(async () => {
    try {
      setFiles((await request<{ files: FileInfo[] }>('/api/v1/me/files')).files);
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    request<{ enabled: boolean; web_enabled?: boolean }>('/api/v1/agent/tools')
      .then((result) => { if (!cancelled) { setEnabled(result.enabled); setWebEnabled(result.web_enabled === true); } })
      .catch((e: unknown) => { if (!cancelled) { setEnabled(false); setError(errorText(e)); } });
    void loadFiles();
    return () => { cancelled = true; abort.current?.abort(); };
  }, [loadFiles]);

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
    if (!approve) {
      setDecisions((previous) => ({ ...previous, [proposal.token]: 'declined' }));
      return;
    }
    setError('');
    try {
      await request('/api/v1/agent/approve', { method: 'POST', body: JSON.stringify({ token: proposal.token, tool: proposal.tool, arguments: proposal.arguments }) });
      setDecisions((previous) => ({ ...previous, [proposal.token]: 'approved' }));
      await loadFiles();
    } catch (e) {
      setDecisions((previous) => ({ ...previous, [proposal.token]: 'failed' }));
      setError(errorText(e));
    }
  };

  const removeFile = async (file: FileInfo) => {
    if (armed !== file.id) {
      // Two-step deletion, like the document library: arm, then confirm. Auto-disarms.
      setArmed(file.id);
      window.setTimeout(() => setArmed((was) => (was === file.id ? null : was)), 4500);
      return;
    }
    setArmed(null);
    try {
      await request(`/api/v1/me/files/${file.id}`, { method: 'DELETE' });
      await loadFiles();
    } catch (e) {
      setError(errorText(e));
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
            Searches your documents as you, does maths exactly, and drafts files for you to approve. It cannot change
            anything on its own.
          </p>
        </div>
      </header>

      <div className="assistant-layout">
        <div className="assistant-main">
          {enabled === false && <p className="assistant-notice">The assistant&apos;s tools are not available on this server.</p>}
          {webEnabled && (
            <p className="assistant-notice assistant-web-notice">
              Web access is on. If used, the current message&apos;s first 500 characters go to the configured search service.
              Your files are not included. Public pages are untrusted and read-only. The assistant cannot sign in, click,
              submit forms, download files or use your browser.
            </p>
          )}

          {turns.length > 0 && (
            <div className="assistant-log" role="log" aria-live="polite">
              {turns.map((turn, index) => (
                <Message key={index} turn={turn} decisions={decisions} onDecide={(proposal, approve) => void decide(proposal, approve)} onOpenDoc={onOpenDoc} />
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
                  before it drafts a file.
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
              placeholder={webEnabled ? 'Ask about your documents or the public web, calculate something, or request a file…' : 'Ask about your documents, calculate something, or request a file…'}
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
          <section className="rail-card spotlight">
            <h3>What it can do</h3>
            <ul className="assistant-capabilities">
              <li><Icon name="Search" size={15} /> Search documents you can open</li>
              <li><Icon name="Cpu" size={15} /> Calculate exactly</li>
              <li><Icon name="Documents" size={15} /> Draft files for your approval</li>
              {webEnabled && <li><Icon name="Globe" size={15} /> Search and read public web pages</li>}
            </ul>
          </section>

          <section className="rail-card spotlight">
            <div className="rail-head">
              <h3>My files</h3>
              {files.length > 0 && <span className="tag">{files.length}</span>}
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
                      {!restrictDownloads && <button type="button" className="ghost" onClick={() => void downloadFile(file).catch((e: unknown) => setError(errorText(e)))}>Download</button>}
                      <button type="button" className={'ghost' + (armed === file.id ? ' assistant-armed' : '')} onClick={() => void removeFile(file)}>
                        {armed === file.id ? 'Confirm delete' : 'Delete'}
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
