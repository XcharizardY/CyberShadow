// Manager controls for assigning, commenting on, and transitioning a finding.
import { useEffect, useState } from 'react';
import { securityTriageFinding } from '../api';
import { Icon } from '../icons';
import { label } from '../securityFormat';
import type {
  SecurityTriageOptions,
  SecurityTriageRequest,
  SecurityTriageResult,
} from '../securityTypes';
import { StatusBadge } from './RiskBadge';

const EVENT_TEXT: Record<string, string> = {
  triaged: 'triaged',
  assigned: 'assigned',
  commented: 'comment added',
  status_changed: 'status changed',
  reopened: 'reopened',
};

function statusName(value: string) {
  const text = label(value);
  return text === '—' ? text : text.charAt(0).toUpperCase() + text.slice(1);
}

function writtenSummary(events: string[], hasComment: boolean) {
  const names = events.map((event) => EVENT_TEXT[event] || label(event));
  if (hasComment && !names.includes('comment added')) names.push('comment added');
  return names.join(', ');
}

function triageError(caught: any) {
  const detail = typeof caught?.message === 'string' ? caught.message : '';
  switch (caught?.status) {
    case 403:
      return 'Triage needs folder manager or administrator access.';
    case 404:
      return 'This finding is no longer readable. It may have been removed or moved.';
    case 409:
      return `${detail || 'The finding changed before this request was written.'} Reload the finding to see the current state.`;
    case 422:
      return detail || 'The triage change was not accepted.';
    default:
      return detail || 'The triage change could not be recorded.';
  }
}

type Props = {
  options: SecurityTriageOptions;
  onSaved: (result: SecurityTriageResult) => void;
  onReload: () => void;
};

/** Manager-only status, assignment and comment controls for one finding; every write is audited by the server. */
export function FindingTriage({ options, onSaved, onReload }: Props) {
  const [status, setStatus] = useState('');
  const [assignedTo, setAssignedTo] = useState('');
  const [comment, setComment] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    setStatus('');
    setAssignedTo(options.assigned_to ? String(options.assigned_to.id) : '');
    setComment('');
    setError('');
  }, [options]);

  const currentAssignee = options.assigned_to?.id ?? null;
  const nextAssignee = assignedTo === '' ? null : Number(assignedTo);
  const assignmentChanged = nextAssignee !== currentAssignee;
  const statusChanged = status !== '' && status !== options.status;
  const hasComment = comment.trim().length > 0;
  const dirty = statusChanged || assignmentChanged || hasComment;
  const reopenBlocked = options.reopen_allowed === false;

  const assignees = options.assignees;
  const currentIsListed =
    options.assigned_to !== null && assignees.some((row) => row.id === options.assigned_to?.id);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!dirty || saving) return;
    const payload: SecurityTriageRequest = {};
    if (statusChanged) payload.status = status;
    if (assignmentChanged) payload.assigned_to = nextAssignee;
    if (hasComment) payload.comment = comment.trim();

    setSaving(true);
    setError('');
    setNotice('');
    try {
      const result = await securityTriageFinding(options.finding_id, payload);
      const written = writtenSummary(result.events, Boolean(payload.comment));
      setNotice(result.changed ? `Triage saved: ${written || 'change recorded'}.` : 'No change was recorded.');
      setStatus('');
      setComment('');
      onSaved(result);
    } catch (caught: any) {
      setError(triageError(caught));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="panel finding-rail-panel triage-panel" aria-labelledby="finding-triage-title">
      <div className="panel-head">
        <span className="panel-icon" aria-hidden="true">
          <Icon name="User" size={18} />
        </span>
        <div>
          <h2 id="finding-triage-title">Triage</h2>
          <p>Change the state, owner or note. Every accepted change is written to the finding history.</p>
        </div>
      </div>

      <div className="triage-current">
        <StatusBadge status={options.status} />
        <span className="triage-owner">
          {options.can_triage
            ? options.assigned_to
              ? `Assigned to ${options.assigned_to.username}`
              : 'Unassigned'
            : 'Read-only triage state'}
        </span>
      </div>

      {!options.can_triage ? (
        <p className="security-note">
          Triage needs folder manager or administrator access. The finding, its evidence and its history stay readable.
        </p>
      ) : (
        <form className="triage-form" onSubmit={submit} aria-busy={saving}>
          <div className="field">
            <label htmlFor="finding-triage-status">Status</label>
            <select
              id="finding-triage-status"
              value={status}
              disabled={saving}
              onChange={(event) => setStatus(event.target.value)}
            >
              <option value="">Keep {statusName(options.status).toLowerCase()}</option>
              {options.allowed_transitions.map((next) => (
                <option key={next} value={next} disabled={next === 'open' && reopenBlocked}>
                  {statusName(next)}
                </option>
              ))}
            </select>
            {reopenBlocked && (
              <small className="muted">
                Reopening a {label(options.status)} finding needs a scanner observation newer than the resolution.
              </small>
            )}
          </div>

          <div className="field">
            <label htmlFor="finding-triage-assignee">Owner</label>
            <select
              id="finding-triage-assignee"
              value={assignedTo}
              disabled={saving}
              onChange={(event) => setAssignedTo(event.target.value)}
            >
              <option value="">Unassigned</option>
              {options.assigned_to && !currentIsListed && (
                <option value={options.assigned_to.id}>
                  {options.assigned_to.username}
                  {options.assigned_to.active === false ? ' (inactive)' : ''}
                </option>
              )}
              {assignees.map((row) => (
                <option key={row.id} value={row.id}>
                  {row.username}
                </option>
              ))}
            </select>
            <small className="muted">Only active accounts that can read this asset are listed.</small>
            {options.assignees_truncated && (
              <small className="muted">The list is bounded; use the API to assign another eligible account.</small>
            )}
          </div>

          <div className="field">
            <label htmlFor="finding-triage-comment">Comment</label>
            <textarea
              id="finding-triage-comment"
              value={comment}
              rows={4}
              maxLength={2000}
              disabled={saving}
              placeholder="Why this change? The comment is stored with the event."
              onChange={(event) => setComment(event.target.value)}
            />
            <small className="muted">
              {comment.length.toLocaleString()} / 2,000. Comments are never returned by the history read.
            </small>
          </div>

          {error && (
            <div className="alert alert-error triage-error" role="alert">
              <p>{error}</p>
              <button
                type="button"
                className="text-btn"
                onClick={() => {
                  setError('');
                  onReload();
                }}
              >
                Reload the finding
              </button>
            </div>
          )}
          {notice && (
            <p className="alert alert-info triage-notice" role="status">
              {notice}
            </p>
          )}

          <div className="form-actions">
            <button type="submit" className="btn btn-primary btn-sm" disabled={!dirty || saving}>
              {saving ? 'Recording…' : 'Record triage'}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
