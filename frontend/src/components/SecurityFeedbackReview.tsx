// Administrator-only feedback review queue with workspace totals and audited review transitions.
import { useEffect, useRef, useState } from 'react';
import {
  reviewSecurityFeedback,
  securityFeedbackReviewQueue,
  securityFeedbackSummary,
} from '../api';
import { Icon } from '../icons';
import { when } from '../securityFormat';
import type {
  SecurityFeedbackRating,
  SecurityFeedbackReason,
  SecurityFeedbackReviewItem,
  SecurityFeedbackReviewRequest,
  SecurityFeedbackReviewStatus,
  SecurityFeedbackStatus,
  SecurityFeedbackSummary,
} from '../securityTypes';

const PAGE_SIZE = 25;

type StatusFilter = 'open' | SecurityFeedbackStatus;
type Filters = { status: StatusFilter; rating: SecurityFeedbackRating | '' };

const DEFAULT_FILTERS: Filters = { status: 'open', rating: '' };

const RATINGS: SecurityFeedbackRating[] = ['useful', 'not_useful', 'incorrect', 'unsafe'];
const REASONS: SecurityFeedbackReason[] = ['wrong_fact', 'missing_source', 'stale_data', 'access_issue', 'other'];
const STATUSES: SecurityFeedbackStatus[] = ['new', 'reviewing', 'resolved', 'dismissed'];

const RATING_META: Record<SecurityFeedbackRating, { label: string; tone: string }> = {
  useful: { label: 'Useful', tone: 'tag-ok' },
  not_useful: { label: 'Not useful', tone: 'tag-warn' },
  incorrect: { label: 'Incorrect', tone: 'tag-bad' },
  unsafe: { label: 'Unsafe', tone: 'tag-bad' },
};

const REASON_LABELS: Record<SecurityFeedbackReason, string> = {
  wrong_fact: 'Wrong fact',
  missing_source: 'Missing source',
  stale_data: 'Stale data',
  access_issue: 'Access issue',
  other: 'Other',
};

const STATUS_META: Record<SecurityFeedbackStatus, { label: string; tone: string }> = {
  new: { label: 'New', tone: 'tag-warn' },
  reviewing: { label: 'Reviewing', tone: 'tag-muted' },
  resolved: { label: 'Resolved', tone: 'tag-ok' },
  dismissed: { label: 'Dismissed', tone: 'tag-muted' },
};

const STATUS_FILTERS: { value: StatusFilter; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'new', label: 'New' },
  { value: 'reviewing', label: 'Reviewing' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'dismissed', label: 'Dismissed' },
];

const REVIEW_TRANSITIONS: Record<SecurityFeedbackStatus, SecurityFeedbackReviewStatus[]> = {
  new: ['reviewing', 'resolved', 'dismissed'],
  reviewing: ['resolved', 'dismissed'],
  resolved: [],
  dismissed: [],
};

const ACTION_LABELS: Record<SecurityFeedbackReviewStatus, string> = {
  reviewing: 'Start review',
  resolved: 'Resolve',
  dismissed: 'Dismiss',
};

const BUSY_LABELS: Record<SecurityFeedbackReviewStatus, string> = {
  reviewing: 'Starting…',
  resolved: 'Resolving…',
  dismissed: 'Dismissing…',
};

function isOpen(status: SecurityFeedbackStatus) {
  return status === 'new' || status === 'reviewing';
}

function isDefaultFilters(filters: Filters) {
  return filters.status === DEFAULT_FILTERS.status && filters.rating === DEFAULT_FILTERS.rating;
}

function Count({ label, value, warn = false }: { label: string; value: number; warn?: boolean }) {
  return (
    <div className="stat">
      <small className="eyebrow-label">{label}</small>
      <span className={'stat-num' + (warn ? ' is-warn' : '')}>{value.toLocaleString()}</span>
    </div>
  );
}

function SummaryBreakdown({ summary }: { summary: SecurityFeedbackSummary }) {
  const groups: { title: string; rows: [string, number][] }[] = [
    { title: 'By rating', rows: RATINGS.map((value) => [RATING_META[value].label, summary.by_rating[value]]) },
    { title: 'By reason', rows: REASONS.map((value) => [REASON_LABELS[value], summary.by_reason[value]]) },
    { title: 'By status', rows: STATUSES.map((value) => [STATUS_META[value].label, summary.by_status[value]]) },
  ];
  return (
    <div className="security-review-breakdown">
      {groups.map((group) => (
        <div className="security-review-breakdown-group" key={group.title}>
          <h3 className="eyebrow-label">{group.title}</h3>
          <dl>
            {group.rows.map(([label, count]) => (
              <div key={label}>
                <dt>{label}</dt>
                <dd>{count.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </div>
  );
}

function reviewedSummary(item: SecurityFeedbackReviewItem) {
  if (!item.reviewed_at) return null;
  const action =
    item.status === 'reviewing'
      ? 'Opened for review'
      : item.status === 'resolved'
        ? 'Resolved'
        : item.status === 'dismissed'
          ? 'Dismissed'
          : 'Reviewed';
  return `${action} by ${item.reviewed_by || 'unknown reviewer'} · ${when(item.reviewed_at)}`;
}

function reviewErrorMessage(caught: any) {
  const detail = typeof caught?.message === 'string' ? caught.message.trim() : '';
  switch (caught?.status) {
    case 403:
      return 'Reviewing feedback needs administrator access.';
    case 404:
      return `${detail || 'This feedback is no longer available.'} The queue was refreshed.`;
    case 409:
      return `${detail || 'This feedback changed before the action was recorded.'} The queue was refreshed to show its current state.`;
    case 422:
      return detail || 'The review update was not accepted.';
    default:
      return detail || 'The review update could not be recorded.';
  }
}

/** Administrator-only queue of answer feedback, with summary counts, filters and audited transitions. */
export function SecurityFeedbackReview() {
  const [filters, setFilters] = useState<Filters>(DEFAULT_FILTERS);
  const [queryVersion, setQueryVersion] = useState(0);
  const [rows, setRows] = useState<SecurityFeedbackReviewItem[]>([]);
  const [total, setTotal] = useState(0);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [actionError, setActionError] = useState<{ id: number; message: string } | null>(null);
  const [busy, setBusy] = useState<{ id: number; status: SecurityFeedbackReviewStatus } | null>(null);
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [armedDismiss, setArmedDismiss] = useState<number | null>(null);

  const [summary, setSummary] = useState<SecurityFeedbackSummary | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [summaryError, setSummaryError] = useState('');
  const [summaryVersion, setSummaryVersion] = useState(0);

  const requestID = useRef(0);
  const busyRef = useRef(false);
  const dismissTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const disarmDismiss = () => {
    if (dismissTimer.current !== null) {
      clearTimeout(dismissTimer.current);
      dismissTimer.current = null;
    }
    setArmedDismiss(null);
  };

  useEffect(
    () => () => {
      if (dismissTimer.current !== null) clearTimeout(dismissTimer.current);
    },
    [],
  );

  const loadPage = async (reset: boolean) => {
    const current = ++requestID.current;
    if (reset) {
      setLoading(true);
      setLoadingMore(false);
    } else {
      setLoadingMore(true);
    }
    try {
      const page = await securityFeedbackReviewQueue({
        status: filters.status,
        rating: filters.rating,
        limit: PAGE_SIZE,
        offset: reset ? 0 : nextOffset ?? 0,
      });
      if (current !== requestID.current) return;
      setRows((existing) => (reset ? page.feedback : [...existing, ...page.feedback]));
      setTotal(page.total_visible);
      setHasMore(page.has_more);
      setNextOffset(page.next_offset);
      setError('');
    } catch (caught: any) {
      if (current !== requestID.current) return;
      setError(caught?.message || 'The feedback review queue could not be loaded.');
    } finally {
      if (current === requestID.current) {
        setLoading(false);
        setLoadingMore(false);
      }
    }
  };

  useEffect(() => {
    void loadPage(true);
    return () => {
      requestID.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, queryVersion]);

  useEffect(() => {
    let active = true;
    setSummaryLoading(true);
    setSummaryError('');
    securityFeedbackSummary()
      .then((data) => {
        if (active) setSummary(data);
      })
      .catch((caught: any) => {
        if (active) setSummaryError(caught?.message || 'The feedback summary could not be loaded.');
      })
      .finally(() => {
        if (active) setSummaryLoading(false);
      });
    return () => {
      active = false;
    };
  }, [summaryVersion]);

  const changeFilters = (next: Filters) => {
    if (isDefaultFilters(next) && isDefaultFilters(filters)) return;
    if (next.status === filters.status && next.rating === filters.rating) return;
    disarmDismiss();
    requestID.current += 1;
    setRows([]);
    setTotal(0);
    setNextOffset(null);
    setHasMore(false);
    setLoading(true);
    setLoadingMore(false);
    setError('');
    setNotice('');
    setActionError(null);
    setFilters(next);
  };

  const refresh = () => {
    if (busyRef.current) return;
    disarmDismiss();
    setNotice('');
    setActionError(null);
    setError('');
    setSummaryVersion((value) => value + 1);
    setQueryVersion((value) => value + 1);
  };

  const loadMore = () => {
    if (loading || loadingMore || !hasMore || nextOffset === null) return;
    void loadPage(false);
  };

  const act = async (item: SecurityFeedbackReviewItem, status: SecurityFeedbackReviewStatus) => {
    if (busyRef.current) return;
    disarmDismiss();
    const draft = (notes[item.id] ?? '').trim();
    if (draft.length > 2000) {
      setActionError({ id: item.id, message: 'The review note is too long (the limit is 2,000 characters).' });
      return;
    }
    const payload: SecurityFeedbackReviewRequest = { status };
    if (draft) payload.note = draft;

    busyRef.current = true;
    setBusy({ id: item.id, status });
    setNotice('');
    setActionError(null);
    try {
      const updated = await reviewSecurityFeedback(item.id, payload);
      // The transition response is authoritative. Orphan any list request that began before the write so its
      // pre-write snapshot cannot replace this result; then reload the current queue and summary from the server.
      requestID.current += 1;
      setSummaryVersion((value) => value + 1);
      const matches =
        filters.status === 'open' ? isOpen(updated.status) : updated.status === filters.status;
      if (matches) {
        setRows((current) =>
          current.map((row) =>
            row.id === updated.id
              ? {
                  ...row,
                  status: updated.status,
                  reviewed_by: updated.reviewed_by,
                  reviewed_at: updated.reviewed_at,
                  review_note: draft || row.review_note,
                }
              : row,
          ),
        );
      } else {
        setRows((current) => current.filter((row) => row.id !== updated.id));
        setTotal((value) => Math.max(0, value - 1));
        setNextOffset((value) => (value === null ? null : Math.max(0, value - 1)));
      }
      setNotes((current) => {
        if (!(item.id in current)) return current;
        const next = { ...current };
        delete next[item.id];
        return next;
      });
      setNotice(
        `Feedback #${updated.id} ${
          updated.status === 'reviewing'
            ? 'is now in review'
            : updated.status === 'resolved'
              ? 'marked resolved'
              : 'dismissed'
        } by ${updated.reviewed_by}.`,
      );
      setQueryVersion((value) => value + 1);
    } catch (caught: any) {
      const message = reviewErrorMessage(caught);
      setActionError({ id: item.id, message });
      if (caught?.status === 409 || caught?.status === 404) {
        requestID.current += 1;
        setSummaryVersion((value) => value + 1);
        setQueryVersion((value) => value + 1);
      }
    } finally {
      busyRef.current = false;
      setBusy(null);
    }
  };

  const refreshDisabled = loading || loadingMore || summaryLoading || busy !== null;
  const filtersActive = !isDefaultFilters(filters);
  const emptyTitle = filtersActive
    ? 'No feedback matches these filters'
    : summary && summary.total > 0 && summary.open === 0
      ? 'Nothing is waiting for review'
      : 'No feedback yet';
  const emptyBody = filtersActive
    ? 'Clear the filters to return to the open review queue. Workspace totals above still cover every feedback row.'
    : summary && summary.total > 0
      ? 'All submitted feedback has been reviewed. Reviewed rows remain available under Resolved and Dismissed.'
      : 'Ratings submitted on security answers will appear here for administrator review.';

  return (
    <div className="security-review-page">
      <header className="security-page-head">
        <div>
          <h2>Feedback review</h2>
          <p>
            Ratings submitted on security answers, newest first. Comments and review notes are encrypted and visible only
            here; each transition records the reviewer and time and is audited by feedback id and status only.
          </p>
        </div>
        <div className="security-page-actions">
          <button type="button" className="btn btn-ghost" onClick={refresh} disabled={refreshDisabled}>
            <Icon name="Refresh" size={15} /> {loading || summaryLoading ? 'Loading…' : 'Refresh'}
          </button>
        </div>
      </header>

      <section
        className="panel security-review-summary"
        aria-labelledby="security-review-summary-title"
        aria-busy={summaryLoading}
      >
        <div className="panel-head">
          <span className="panel-icon" aria-hidden="true">
            <Icon name="Ask" size={18} />
          </span>
          <div>
            <h2 id="security-review-summary-title">Feedback summary</h2>
            <p>Workspace totals across every rating and status. The queue filters below do not change these counts.</p>
          </div>
        </div>
        {summaryError && (
          <p className="alert alert-error" role="alert">
            {summaryError}{' '}
            <button type="button" className="text-btn" onClick={() => setSummaryVersion((value) => value + 1)}>
              Retry
            </button>
          </p>
        )}
        {summary ? (
          <>
            <div className="stat-grid">
              <Count label="Open" value={summary.open} warn={summary.open > 0} />
              <Count label="Reviewed" value={summary.reviewed} />
              <Count label="Total feedback" value={summary.total} />
            </div>
            <SummaryBreakdown summary={summary} />
          </>
        ) : summaryLoading ? (
          <p className="stage">
            <span className="spinner" aria-hidden="true" /> Loading feedback summary…
          </p>
        ) : null}
      </section>

      <section className="panel security-review-queue" aria-labelledby="security-review-queue-title" aria-busy={loading}>
        <div className="panel-head">
          <span className="panel-icon" aria-hidden="true">
            <Icon name="Shield" size={18} />
          </span>
          <div>
            <h2 id="security-review-queue-title">Review queue</h2>
            <p>
              {loading && rows.length === 0
                ? 'Loading feedback…'
                : `${total.toLocaleString()} feedback row${total === 1 ? '' : 's'} match the current filters.`}
            </p>
          </div>
        </div>

        <div className="security-review-toolbar">
          <div className="segmented" role="group" aria-label="Feedback status filter">
            {STATUS_FILTERS.map((option) => (
              <button
                key={option.value}
                type="button"
                aria-pressed={filters.status === option.value}
                onClick={() => changeFilters({ ...filters, status: option.value })}
              >
                {option.label}
              </button>
            ))}
          </div>
          <div className="security-review-toolbar-end">
            <label className="security-review-rating" htmlFor="security-review-rating-filter">
              <span>Rating</span>
              <select
                id="security-review-rating-filter"
                value={filters.rating}
                onChange={(event) =>
                  changeFilters({ ...filters, rating: event.target.value as SecurityFeedbackRating | '' })
                }
              >
                <option value="">All ratings</option>
                {RATINGS.map((value) => (
                  <option key={value} value={value}>
                    {RATING_META[value].label}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => changeFilters(DEFAULT_FILTERS)}
              disabled={!filtersActive}
            >
              Reset
            </button>
          </div>
        </div>

        {error && (
          <p className="alert alert-error" role="alert">
            {error}{' '}
            <button
              type="button"
              className="text-btn"
              onClick={() => {
                setError('');
                setQueryVersion((value) => value + 1);
              }}
            >
              Retry
            </button>
          </p>
        )}
        {actionError && (
          <p className="alert alert-error" role="alert">
            Feedback #{actionError.id}: {actionError.message}
          </p>
        )}
        {notice && (
          <p className="alert alert-info" role="status">
            {notice}
          </p>
        )}

        {loading && rows.length === 0 ? (
          <p className="stage">
            <span className="spinner" aria-hidden="true" /> Loading the feedback queue…
          </p>
        ) : rows.length === 0 ? (
          !error && (
            <div className="empty-state security-review-empty">
              <div className="empty-state-top">
                <span className="empty-icon" aria-hidden="true">
                  <Icon name="Ask" size={21} />
                </span>
                <div>
                  <h2>{emptyTitle}</h2>
                  <p>{emptyBody}</p>
                </div>
              </div>
              {filtersActive && (
                <button type="button" className="btn btn-ghost" onClick={() => changeFilters(DEFAULT_FILTERS)}>
                  Clear filters
                </button>
              )}
            </div>
          )
        ) : (
          <ul className="security-review-list">
            {rows.map((item) => {
              const rating = RATING_META[item.rating];
              const status = STATUS_META[item.status];
              const reviewed = reviewedSummary(item);
              const draft = notes[item.id] ?? '';
              const rowBusy = busy?.id === item.id;
              return (
                <li className="security-review-item" key={item.id}>
                  <header className="security-review-item-head">
                    <div className="security-review-item-tags">
                      <span className="security-review-id">#{item.id}</span>
                      <span className={'tag ' + rating.tone}>{rating.label}</span>
                      {item.reason && <span className="tag tag-muted">{REASON_LABELS[item.reason]}</span>}
                      <span className={'tag ' + status.tone}>{status.label}</span>
                    </div>
                    <span className="security-review-meta">
                      {item.submitted_by || 'Unknown user'} · {when(item.created_at)}
                    </span>
                  </header>

                  <p className={'security-review-comment' + (item.comment ? '' : ' is-empty')}>
                    {item.comment || 'No comment provided.'}
                  </p>

                  <p className="security-review-trace">
                    <span className="eyebrow-label">Answer trace</span>
                    <span className="mono">{item.answer_id}</span>
                  </p>

                  {reviewed && <p className="security-review-reviewed">{reviewed}</p>}

                  {item.review_note && (
                    <div className="security-review-note">
                      <span className="eyebrow-label">Review note</span>
                      <p>{item.review_note}</p>
                    </div>
                  )}

                  {isOpen(item.status) && (
                    <div className="security-review-form" aria-busy={rowBusy}>
                      <div className="security-review-note-field">
                        <label htmlFor={`feedback-review-note-${item.id}`}>
                          Review note{' '}
                          <small>
                            Optional · 2,000 characters
                            {item.review_note ? ' · leave blank to keep the saved note' : ''}
                          </small>
                        </label>
                        <textarea
                          id={`feedback-review-note-${item.id}`}
                          value={draft}
                          rows={2}
                          maxLength={2000}
                          disabled={rowBusy}
                          placeholder="What did the reviewer find? Visible only to administrators."
                          onChange={(event) => {
                            const value = event.target.value;
                            setNotes((current) => ({ ...current, [item.id]: value }));
                          }}
                        />
                      </div>
                      <div className="security-review-form-foot">
                        <span className="feedback-count">{draft.length.toLocaleString()} / 2,000</span>
                        <div className="security-review-actions">
                          {REVIEW_TRANSITIONS[item.status].map((next) => {
                            const dismissArmed = next === 'dismissed' && armedDismiss === item.id;
                            const label = dismissArmed ? 'Confirm dismiss' : ACTION_LABELS[next];
                            return (
                              <button
                                key={next}
                                type="button"
                                className={
                                  'btn btn-sm' +
                                  (next === 'dismissed' ? ' btn-danger' : next === 'reviewing' ? ' btn-ghost' : '') +
                                  (dismissArmed ? ' is-armed' : '')
                                }
                                disabled={busy !== null}
                                title={
                                  next === 'dismissed'
                                    ? 'Dismissing is final; the feedback leaves the open queue.'
                                    : undefined
                                }
                                aria-label={`${label} feedback #${item.id}`}
                                onClick={() => {
                                  if (next !== 'dismissed') {
                                    void act(item, next);
                                  } else if (dismissArmed) {
                                    void act(item, next);
                                  } else {
                                    disarmDismiss();
                                    setArmedDismiss(item.id);
                                    dismissTimer.current = setTimeout(() => {
                                      dismissTimer.current = null;
                                      setArmedDismiss((current) => (current === item.id ? null : current));
                                    }, 4000);
                                  }
                                }}
                              >
                                {rowBusy && busy?.status === next ? BUSY_LABELS[next] : label}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}

        <div className="security-review-pager">
          <span className="muted small" aria-live="polite">
            {loading && rows.length === 0
              ? 'Loading feedback…'
              : `Showing ${rows.length.toLocaleString()} of ${total.toLocaleString()} feedback row${total === 1 ? '' : 's'}`}
          </span>
          {hasMore && nextOffset !== null && (
            <button type="button" className="btn btn-ghost" onClick={loadMore} disabled={loading || loadingMore}>
              {loadingMore ? 'Loading…' : 'Load more'}
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
