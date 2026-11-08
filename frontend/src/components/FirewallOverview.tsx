// Global firewall counts and activity summaries for administrators.
import { useEffect, useState } from 'react';
import { loadFirewallStatus } from '../api';
import { Icon } from '../icons';
import type { FirewallStatus } from '../firewallTypes';
import { clock, when } from '../firewallFormat';

type Props = {
  version: number;
  onRefresh: () => void;
  onGoAlerts: () => void;
  onGoEvents: () => void;
  onGoImport: () => void;
};

function Count({ label, value, warn = false }: { label: string; value: number; warn?: boolean }) {
  return (
    <div className="stat">
      <small className="eyebrow-label">{label}</small>
      <span className={'stat-num' + (warn ? ' is-warn' : '')}>{value.toLocaleString()}</span>
    </div>
  );
}

/** Global counts, activity timeline, rule breakdown and blocked sources. */
export function FirewallOverview({ version, onRefresh, onGoAlerts, onGoEvents, onGoImport }: Props) {
  const [status, setStatus] = useState<FirewallStatus | null>(null);
  const [bucket, setBucket] = useState(5);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    loadFirewallStatus(bucket)
      .then((next) => {
        if (cancelled) return;
        setStatus(next);
        setError('');
      })
      .catch((caught: any) => {
        if (!cancelled) setError(caught?.message || 'Firewall status could not be loaded.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [bucket, version]);

  const timeline = status?.timeline ?? [];
  const maxTotal = Math.max(1, ...timeline.map((item) => item.total));
  const maxRule = Math.max(1, ...(status?.rule_counts ?? []).map((item) => item.count));
  const firstBucket = timeline[0]?.bucket;
  const lastBucket = timeline[timeline.length - 1]?.bucket;

  return (
    <div className="firewall-page">
      <header className="firewall-page-head">
        <div>
          <h2>Network telemetry at a glance</h2>
          <p>
            Global counts cover every imported firewall event. The timeline samples recent activity, while alerts use the
            three deterministic detection rules and are deduplicated by their evidence.
          </p>
        </div>
        <div className="firewall-page-actions">
          <button type="button" className="btn btn-ghost" onClick={onRefresh} disabled={loading}>
            <Icon name="Refresh" size={15} /> {loading ? 'Refreshing…' : 'Refresh'}
          </button>
          <button type="button" className="btn btn-ghost" onClick={onGoImport}>
            <Icon name="Upload" size={15} /> Import log
          </button>
        </div>
      </header>

      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}

      {loading && !status ? (
        <p className="muted small">
          <span className="spinner" aria-hidden="true" /> Loading firewall status…
        </p>
      ) : status ? (
        <>
          <div className="stat-grid">
            <Count label="Events" value={status.events_total} />
            <Count label="Blocked" value={status.events_blocked} warn={status.events_blocked > 0} />
            <Count label="Allowed" value={status.events_allowed} />
            <Count label="Blocked sources" value={status.blocked_sources} warn={status.blocked_sources > 0} />
            <Count label="Alerts" value={status.alerts_total} warn={status.alerts_high > 0} />
            <Count label="Open alerts" value={status.alerts_open} warn={status.alerts_open > 0} />
            <Count label="Acknowledged" value={status.alerts_acknowledged} />
            <Count label="High severity" value={status.alerts_high} warn={status.alerts_high > 0} />
          </div>

          <section className="panel" aria-labelledby="firewall-activity-title">
            <div className="panel-head">
              <span className="panel-icon" aria-hidden="true">
                <Icon name="Globe" size={18} />
              </span>
              <div>
                <h2 id="firewall-activity-title">Activity</h2>
                <p>Blocked and allowed events in recent time buckets. The newest buckets appear on the right.</p>
              </div>
              <div className="segmented firewall-bucket-picker" role="group" aria-label="Timeline bucket size">
                <button type="button" aria-pressed={bucket === 5} onClick={() => setBucket(5)}>
                  5m
                </button>
                <button type="button" aria-pressed={bucket === 15} onClick={() => setBucket(15)}>
                  15m
                </button>
                <button type="button" aria-pressed={bucket === 60} onClick={() => setBucket(60)}>
                  1h
                </button>
              </div>
            </div>

            {timeline.length === 0 ? (
              <div className="firewall-empty">
                <p className="muted small">No events have been imported yet.</p>
                <button type="button" className="btn btn-primary" onClick={onGoImport}>
                  <Icon name="Upload" size={15} /> Import a firewall log
                </button>
              </div>
            ) : (
              <>
                <div
                  className="firewall-timeline"
                  role="img"
                  aria-label={`Firewall activity from ${when(firstBucket)} to ${when(lastBucket)}`}
                >
                  {timeline.map((item) => {
                    const height = Math.max(3, Math.round((item.total / maxTotal) * 100));
                    const blockedShare = item.total ? (item.blocked / item.total) * 100 : 0;
                    return (
                      <div
                        className="firewall-bar-col"
                        key={item.bucket}
                        title={`${when(item.bucket)} · ${item.total} events · ${item.blocked} blocked · ${item.allowed} allowed`}
                      >
                        <div className="firewall-bar" style={{ height: `${height}%` }}>
                          <span className="firewall-bar-blocked" style={{ height: `${blockedShare}%` }} />
                          <span className="firewall-bar-allowed" style={{ height: `${100 - blockedShare}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
                <div className="firewall-timeline-foot">
                  <div className="firewall-legend">
                    <span>
                      <i className="firewall-swatch is-blocked" aria-hidden="true" /> Blocked
                    </span>
                    <span>
                      <i className="firewall-swatch is-allowed" aria-hidden="true" /> Allowed
                    </span>
                  </div>
                  <span className="muted small">
                    {clock(firstBucket)}–{clock(lastBucket)}
                  </span>
                </div>
              </>
            )}

            <dl className="firewall-facts">
              <div>
                <dt>Latest event</dt>
                <dd>{when(status.latest_event_at)}</dd>
              </div>
              <div>
                <dt>Latest alert</dt>
                <dd>{when(status.latest_alert_at)}</dd>
              </div>
              <div>
                <dt>Latest import</dt>
                <dd>{when(status.latest_import_at)}</dd>
              </div>
              <div>
                <dt>Checked</dt>
                <dd>{when(status.checked_at)}</dd>
              </div>
            </dl>
          </section>

          <div className="firewall-overview-grid">
            <section className="panel" aria-labelledby="firewall-rules-title">
              <div className="panel-head">
                <span className="panel-icon" aria-hidden="true">
                  <Icon name="Filter" size={18} />
                </span>
                <div>
                  <h2 id="firewall-rules-title">Detection rules</h2>
                  <p>Alert counts by rule. Thresholds match the original tracker configuration.</p>
                </div>
              </div>
              {status.rule_counts.length === 0 ? (
                <p className="muted small">No alerts have been generated yet.</p>
              ) : (
                <div className="firewall-rule-list">
                  {status.rule_counts.map((item) => (
                    <div className="firewall-rule-row" key={item.rule}>
                      <div className="firewall-rule-text">
                        <b>{item.label}</b>
                        <small className="mono">{item.rule}</small>
                      </div>
                      <span className="mono">{item.count.toLocaleString()}</span>
                      <div className="firewall-rule-track" aria-hidden="true">
                        <span style={{ width: `${(item.count / maxRule) * 100}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <div className="form-actions">
                <button type="button" className="btn btn-ghost" onClick={onGoAlerts}>
                  <Icon name="Shield" size={15} /> View alerts
                </button>
              </div>
            </section>

            <section className="panel" aria-labelledby="firewall-sources-title">
              <div className="panel-head">
                <span className="panel-icon" aria-hidden="true">
                  <Icon name="Layers" size={18} />
                </span>
                <div>
                  <h2 id="firewall-sources-title">Top blocked sources</h2>
                  <p>Sources with the most blocked events, and how many destination ports they targeted.</p>
                </div>
              </div>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Blocked</th>
                      <th>Ports</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.top_blocked_sources.length === 0 && (
                      <tr>
                        <td colSpan={3} className="muted">
                          No blocked events in the current data.
                        </td>
                      </tr>
                    )}
                    {status.top_blocked_sources.map((source) => (
                      <tr key={source.src_ip}>
                        <td className="mono">{source.src_ip}</td>
                        <td className="mono">{source.blocked.toLocaleString()}</td>
                        <td className="mono">{source.targeted_ports.toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="form-actions">
                <button type="button" className="btn btn-ghost" onClick={onGoEvents}>
                  View all events
                </button>
              </div>
            </section>
          </div>
        </>
      ) : (
        <p className="muted small">Firewall status is unavailable.</p>
      )}
    </div>
  );
}
