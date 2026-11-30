// Grounded document question view with answer status and source citations.
import { useEffect, useState } from 'react';
import { isComposing, type Citation, type Doc, type ViewerTarget } from '../api';
import { Icon } from '../icons';
import { Answer } from '../markdown';
import type { AskController } from '../useAsk';

const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ';

// Suggestions come from the documents this account can actually read, so a click never lands on a
// question the workspace cannot answer. Alternating the wording keeps the index from reading as a list
// of duplicates.
function documentQuestion(filename: string, index: number): string {
  const title = filename.replace(/\.[^.]+$/, '').replace(/[-_]+/g, ' ').trim();
  if (!title) return 'What can you tell me about this document?';
  return index % 2 === 0 ? `What does the ${title} say?` : `Summarize the ${title}.`;
}

type Props = {
  ask: AskController;
  query: string;
  setQuery: (q: string) => void;
  ownKey: boolean;
  providerLabel?: string;
  webEnabled: boolean;
  externalAiEnabled: boolean;
  deploymentMode: string;
  workspaceType?: string;
  docs: Doc[];
  docCount: number;
  docsUnavailable: boolean;
  isAdmin: boolean;
  companyGettingStartedOpen: boolean;
  onShowCompanyGettingStarted: () => void;
  onDismissCompanyGettingStarted: () => void;
  onOpenDoc: (t: ViewerTarget) => void;
  onOpenFiles: () => void;
  rolesFor: (id: number) => string;
};

function Dots() {
  return (
    <span className="dots" aria-hidden="true">
      <i />
      <i />
      <i />
    </span>
  );
}

export function AskView({
  ask,
  query,
  setQuery,
  ownKey,
  providerLabel,
  webEnabled,
  externalAiEnabled,
  deploymentMode,
  workspaceType,
  docs,
  docCount,
  docsUnavailable,
  isAdmin,
  companyGettingStartedOpen,
  onShowCompanyGettingStarted,
  onDismissCompanyGettingStarted,
  onOpenDoc,
  onOpenFiles,
  rolesFor,
}: Props) {
  const { answer, streaming, error, setError, runAsk, reset, recents, clearRecents, abort } = ask;
  const [copied, setCopied] = useState(false);
  const [historyMode, setHistoryMode] = useState(false);
  const [pinned, setPinned] = useState(1);
  const personal = workspaceType === 'PERSONAL';

  useEffect(() => {
    setPinned(1);
  }, [answer?.at]);

  const submit = (e: { preventDefault: () => void }) => {
    e.preventDefault();
    if (query.trim()) runAsk(query, historyMode);
  };

  const copyAnswer = () => {
    if (!answer) return;
    const parts: string[] = [];
    if (answer.answer) parts.push(answer.answer.trim());
    const cites = answer.citations || [];
    if (cites.length)
      parts.push(
        'Sources:\n' +
          cites
            .map(
              (c, i) =>
                `  ${i + 1}. ${c.filename}${c.lifecycle === 'superseded' ? ' (superseded)' : ''}${c.excerpt ? ' — "' + c.excerpt.slice(0, 220) + (c.excerpt.length > 220 ? '…' : '') + '"' : ''}`,
            )
            .join('\n'),
      );
    else if (answer.closest_passages.length)
      parts.push(
        'Closest passage (unverified):\n' +
          answer.closest_passages
            .map((p) => `  - ${p.filename} — "${String(p.passage).slice(0, 220)}${String(p.passage).length > 220 ? '…' : ''}"`)
            .join('\n'),
      );
    const text = parts.join('\n');
    if (!text) return setError('Nothing to copy yet.');
    if (!navigator.clipboard) return setError('Clipboard unavailable; select the answer text manually.');
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      })
      .catch(() => setError('Clipboard unavailable; select the answer text manually.'));
  };

  const externalAnswer = !!answer && (ownKey || externalAiEnabled || answer.generation_mode.includes('(your API key)'));
  const stage =
    streaming && answer && !answer.answer
      ? answer.citations.length
        ? `Reading ${answer.citations.length} source${answer.citations.length === 1 ? '' : 's'}`
        : 'Searching your documents'
      : '';

  const privacyTone = ownKey || externalAiEnabled ? 'warn' : deploymentMode ? 'ok' : 'bad';
  const privacyText = ownKey
    ? `Answers use your ${providerLabel || 'provider'} key. Questions and retrieved passages are sent to that provider.`
    : externalAiEnabled
      ? 'Questions and matching passages may be processed by your organisation’s cloud AI service.'
      : deploymentMode === 'ON_PREMISES'
        ? 'Model requests use the endpoints configured for this deployment.'
        : deploymentMode === 'LOCAL'
          ? 'Model requests stay on administrator-approved endpoints.'
          : 'Deployment status is unavailable.';

  const citations = answer?.citations ?? [];
  const closest = answer?.closest_passages ?? [];
  const suggestions = docs
    .filter((d) => d.lifecycle !== 'superseded')
    .slice(0, 4)
    .map((d, index) => documentQuestion(d.filename, index));
  const hasAnswer = !!answer;
  const pinnedCitation = citations[pinned - 1];

  const claimExhibit = (claim: number) => {
    const citation = citations[claim - 1];
    if (!citation) return null;
    const roles = rolesFor(citation.document_id);
    return (
      <aside className="claim-exhibit" aria-label={`Evidence for claim ${claim}`}>
        <div className="claim-exhibit-top">
          <span className="claim-exhibit-pin">Claim {String(claim).padStart(2, '0')}</span>
          {citation.lifecycle === 'superseded' && <span className="tag tag-warn">Superseded</span>}
        </div>
        <p className="claim-exhibit-file">
          <span>{citation.filename}</span>
          <span className="claim-exhibit-score">
            {typeof citation.score === 'number' ? Math.round(citation.score * 100) : '—'}
          </span>
        </p>
        <p className="claim-exhibit-snippet">{citation.excerpt}</p>
        <div className="claim-exhibit-foot">
          <span>{roles ? `Visible to ${roles}` : 'Visible to your role'}</span>
          <button
            type="button"
            className="leaf-open"
            onClick={() => onOpenDoc({ id: citation.document_id, filename: citation.filename, excerpt: citation.excerpt })}
          >
            Open source <Icon name="Chevron" size={12} />
          </button>
        </div>
      </aside>
    );
  };

  return (
    <div className="ask-layout">
      <div className="ask-main">
        <header className="ask-head">
          <div className="ask-heading-copy">
            <h2 className="ask-title">Ask the documents</h2>
            <p className="ask-lede">
              Answers are drawn only from files your role can open, and every claim keeps the passage behind it in view.
            </p>
          </div>
          {workspaceType === 'COMPANY' && (
            <button
              type="button"
              className="btn btn-ghost btn-sm company-guide-reopen"
              aria-expanded={companyGettingStartedOpen}
              aria-controls={companyGettingStartedOpen ? 'company-getting-started' : undefined}
              onClick={companyGettingStartedOpen ? onDismissCompanyGettingStarted : onShowCompanyGettingStarted}
            >
              {companyGettingStartedOpen ? 'Dismiss guide' : 'Getting started'}
            </button>
          )}
        </header>

        {workspaceType === 'COMPANY' && companyGettingStartedOpen && (
          <section id="company-getting-started" className="company-getting-started" aria-labelledby="company-getting-started-title">
            <div className="company-getting-started-copy">
              <p className="eyebrow-label">Company workspace</p>
              <h3 id="company-getting-started-title">Getting started</h3>
              <p>Ask searches company files your account is allowed to open. Open a source to check where an answer came from.</p>
              <ol>
                <li>Browse the shared files available to your account.</li>
                <li>Ask a question about those files and open the cited source.</li>
                <li>If a file is missing, ask your company administrator to update your access.</li>
              </ol>
            </div>
            <div className="company-getting-started-actions">
              <button type="button" className="btn btn-primary btn-sm" onClick={onOpenFiles}>Browse shared files</button>
            </div>
          </section>
        )}

        {docCount > 0 ? (
          <form className="ask-composer" onSubmit={submit} aria-busy={streaming}>
            <div className="ask-composer-line">
              <textarea
                id="ask-input"
                value={query}
                rows={1}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey && !isComposing(e)) submit(e);
                }}
                placeholder="Ask anything…"
                aria-label="Your question"
              />
              {query && (
                <button type="button" className="icon-btn composer-reset" onClick={() => setQuery('')} aria-label="Clear question" title="Clear question">
                  <Icon name="Close" size={14} />
                </button>
              )}
            </div>
            <div className="composer-actions">
              <label className="ask-history-control">
                <input
                  type="checkbox"
                  checked={historyMode}
                  onChange={(e) => setHistoryMode(e.target.checked)}
                />
                Include superseded documents
              </label>
              <span className="composer-hint">
                {historyMode ? 'Retired versions may be cited.' : <><kbd>Enter</kbd> to send</>}
              </span>
              {streaming && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={abort}>
                  Stop
                </button>
              )}
              <button className="btn btn-primary" disabled={!query.trim() || streaming} aria-label="Ask">
                {streaming ? 'Working' : 'Ask'}
                <Icon name="Send" size={14} />
              </button>
            </div>
          </form>
        ) : null}

        {docCount === 0 && !docsUnavailable && (
          <section className="ask-empty-state" aria-labelledby="ask-empty-title">
            <h3 id="ask-empty-title">{personal ? 'No documents yet' : 'No shared files are available yet'}</h3>
            <p>
              {personal
                ? 'Add your first document to this workspace. Ask searches only the files you add.'
                : isAdmin
                  ? 'Add your first company file in Shared files. Search will include it only for people who have permission to open it.'
                  : 'Ask searches only files your account can access. Browse Shared files, or ask a workspace admin to add documents or update your access.'}
            </p>
            <button type="button" className="btn btn-primary" onClick={onOpenFiles}>
              <Icon name="Documents" size={15} />
              {personal
                ? isAdmin ? 'Add your first document' : 'Open Documents'
                : isAdmin ? 'Add your first file' : 'Open Shared files'}
            </button>
          </section>
        )}

        {error && (
          <p className="alert alert-error" role="alert">
            {error}
          </p>
        )}

        {!answer && docCount > 0 ? (
          <>
            {suggestions.length > 0 && (
              <section className="suggestions" aria-label="Suggested questions">
                <div className="suggestions-head">
                  <span>Common questions</span>
                </div>
                <ol className="suggestion-list">
                  {suggestions.map((s, index) => (
                    <li key={s}>
                      <button
                        type="button"
                        className="suggestion"
                        onClick={() => {
                          setQuery(s);
                          runAsk(s, historyMode);
                        }}
                      >
                        <span className="suggestion-no">{String(index + 1).padStart(2, '0')}</span>
                        <span className="suggestion-text">{s}</span>
                        <Icon name="Chevron" size={14} className="suggestion-arrow" />
                      </button>
                    </li>
                  ))}
                </ol>
              </section>
            )}
            <p className="ask-footnote">
              Press <kbd>/</kbd> anywhere to jump back to the question box. Answers cite only current versions unless
              history mode is on.
            </p>
          </>
        ) : answer ? (
          <article className="answer-card" aria-live="polite" aria-busy={streaming}>
            <header className="answer-head">
              <div className="answer-meta">
                <span
                  className={'privacy-pill' + (externalAnswer ? ' is-ext' : '')}
                  title={
                    externalAnswer
                      ? 'This question and the retrieved passages were sent to the configured external AI provider.'
                      : 'Generation used the AI endpoint configured for this deployment. Retrieved documents are role-scoped.'
                  }
                >
                  <span className={'dot ' + (externalAnswer ? 'dot-warn' : 'dot-ok')} />
                  {externalAnswer ? 'External AI · ' + answer.generation_mode.split(':')[0] : personal ? 'Your AI endpoint' : 'Company AI endpoint'}
                </span>
                <small className="mono muted">
                  {answer.generation_mode}
                  {' · ' + new Date(answer.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                </small>
              </div>
              {!streaming && (
                <div className="answer-actions">
                  {answer.answer && (
                    <button className="btn btn-ghost btn-sm" onClick={copyAnswer}>
                      <Icon name={copied ? 'Check' : 'Copy'} size={14} />
                      {copied ? 'Copied' : 'Copy'}
                    </button>
                  )}
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick={() => {
                      reset();
                      setQuery('');
                      setCopied(false);
                    }}
                  >
                    <Icon name="Plus" size={14} />
                    New question
                  </button>
                </div>
              )}
            </header>

            <div className="answer-request">
              <h2 className="answer-question">{answer.question}</h2>
            </div>

            {answer.history_mode && (
              <p className="alert alert-info" role="status">
                History mode was on for this answer. Superseded sources are labelled below and are not current policy.
              </p>
            )}

            {stage ? (
              <p className="stage">
                <span className="spinner" aria-hidden="true" />
                {stage}
                <Dots />
              </p>
            ) : null}

            {answer.answer ? (
              <Answer
                text={answer.answer}
                claims={citations.length > 0}
                activeClaim={pinned}
                onClaim={setPinned}
                afterClaim={(claim) => (pinned === claim ? claimExhibit(claim) : null)}
              />
            ) : null}

            {!answer.answer && !stage && !streaming ? <p className="muted small">No answer text was returned.</p> : null}

            {streaming && answer.answer && (
              <p className="stage stage-tail">
                Writing answer
                <Dots />
              </p>
            )}

            <footer className="answer-foot">
              <span><b>{citations.length}</b> source{citations.length === 1 ? '' : 's'} in scope · 0 withheld</span>
              <span>
                {pinnedCitation
                  ? `Showing source ${LETTERS[(pinned - 1) % LETTERS.length]}`
                  : 'Select a claim to see its source'}
              </span>
            </footer>
          </article>
        ) : null}
      </div>

      <aside
        className={'ask-rail evidence-leaf' + (hasAnswer && citations.length ? ' has-exhibits' : '')}
        aria-label={hasAnswer && citations.length ? 'Pinned evidence' : 'Question context'}
      >
        {hasAnswer && citations.length > 0 ? (
          <>
            <div className="leaf-heading">
              <h3 className="leaf-title">Sources</h3>
              <span className="leaf-count">{citations.length}</span>
            </div>
            <p className="leaf-sub">Every claim keeps the passage behind it. Ranked by match.</p>
            <ol className="leaf-list">
              {citations.map((c: Citation, index) => {
                const n = index + 1;
                const letter = LETTERS[index % LETTERS.length];
                return (
                  <li className={'leaf-exhibit' + (pinned === n ? ' is-pinned' : '')} key={c.document_id + c.excerpt}>
                    <button
                      type="button"
                      className="leaf-exhibit-main"
                      onClick={() => setPinned(n)}
                      aria-pressed={pinned === n}
                      aria-label={`Show source ${letter} for claim ${n}`}
                    >
                      <span className="leaf-name">{c.filename}</span>
                      <span className="leaf-score">
                        {typeof c.score === 'number' ? Math.round(c.score * 100) : '—'}
                      </span>
                      <span className="leaf-snippet">{c.excerpt}</span>
                    </button>
                    <span className="leaf-meta">
                      {c.lifecycle === 'superseded' && <span className="tag tag-warn">Superseded</span>}
                      {rolesFor(c.document_id) && <span>Visible to {rolesFor(c.document_id)}</span>}
                      <button
                        type="button"
                        className="leaf-open"
                        onClick={() => onOpenDoc({ id: c.document_id, filename: c.filename, excerpt: c.excerpt })}
                      >
                        Open <Icon name="Chevron" size={12} />
                      </button>
                    </span>
                  </li>
                );
              })}
            </ol>
            <div className="leaf-note">
              <b>Access</b>
              Role and folder permissions. {citations.length} source{citations.length === 1 ? '' : 's'} in scope, 0
              withheld from this account.
            </div>
          </>
        ) : hasAnswer && closest.length > 0 ? (
          <>
            <div className="leaf-heading">
              <h3 className="leaf-title">Closest text</h3>
              <span className="leaf-count">{closest.length}</span>
            </div>
            <p className="leaf-sub">
              I couldn&apos;t answer this confidently. This is the closest text you can access, and it may not answer the
              question.
            </p>
            <ol className="leaf-list">
              {closest.map((p) => (
                <li className="leaf-exhibit" key={p.chunk_id}>
                  <button
                    type="button"
                    className="leaf-exhibit-main"
                    onClick={() => onOpenDoc({ id: p.document_id, filename: p.filename, excerpt: p.passage })}
                  >
                    <span className="leaf-name">{p.filename}</span>
                    <span className="leaf-score">?</span>
                    <span className="leaf-snippet">{p.passage}</span>
                  </button>
                  <span className="leaf-meta">
                    {p.lifecycle === 'superseded' && <span className="tag tag-warn">Superseded</span>}
                    {rolesFor(p.document_id) && <span>Visible to {rolesFor(p.document_id)}</span>}
                  </span>
                </li>
              ))}
            </ol>
          </>
        ) : (
          <>
            <div className="leaf-heading">
              <h3 className="leaf-title">Context</h3>
            </div>
            <p className="leaf-sub">What this page does, and what stays in scope.</p>

            <section className="leaf-section">
              <div className="leaf-head">
                <h4>Recent questions</h4>
                {recents.length > 0 && (
                  <button className="text-btn" onClick={clearRecents} title="Clear stored question history">
                    Clear
                  </button>
                )}
              </div>
              {docsUnavailable ? (
                <p className="leaf-empty">Recent questions return when the server reconnects.</p>
              ) : docCount === 0 ? (
                <p className="leaf-empty">Recent questions appear when files are in scope.</p>
              ) : recents.length > 0 ? (
                <ol className="leaf-recents">
                  {recents.map((q) => (
                    <li key={q}>
                      <button
                        className="leaf-recent"
                        title={q}
                        disabled={streaming}
                        onClick={() => {
                          setQuery(q);
                          runAsk(q, historyMode);
                        }}
                      >
                        <Icon name="History" size={12} />
                        <span>{q}</span>
                      </button>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="leaf-empty">Your last questions will appear here.</p>
              )}
            </section>

            <section className="leaf-section">
              <div className="leaf-head"><h4>How answers work</h4></div>
              <ol className="leaf-steps">
                <li>Search the documents your role can open.</li>
                <li>Generate an answer from the passages that support it.</li>
                <li>Select a claim to read its source, or open the document in context.</li>
              </ol>
            </section>

            <section className="leaf-section">
              <div className="leaf-head"><h4>Privacy</h4></div>
              <p className="leaf-note-inline">
                <span className={'dot dot-' + privacyTone} />
                {privacyText}
              </p>
              {webEnabled && (
                <p className="leaf-note-inline">
                  <span className="dot dot-warn" />
                  The Assistant can also read administrator-approved public pages.
                </p>
              )}
            </section>
          </>
        )}
      </aside>
    </div>
  );
}
