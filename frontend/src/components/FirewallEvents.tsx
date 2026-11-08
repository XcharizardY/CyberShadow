// Global firewall event list with validated filters and bounded pagination.
import { useEffect, useRef, useState } from 'react';
import { firewallEvents } from '../api';
import { Icon } from '../icons';
import type { FirewallEvent } from '../firewallTypes';
import { when } from '../firewallFormat';

const PAGE_SIZE = 50;

type Filters = {
  direction: string;
  action: string;
  protocol: string;
  src_ip: string;
  since: string;
  until: string;
};

const EMPTY_FILTERS: Filters = {
  direction: '',
  action: '',
  protocol: '',
  src_ip: '',
  since: '',
  until: '',
};

function toIso(value: string) {
  if (!value) return '';
  const date = new Date(value);
  return isNaN(date.getTime()) ? '' : date.toISOString();
}

/** Newest-first firewall events with server-validated filters and bounded pagination. */
export function FirewallEvents() {
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<Filters>(EMPTY_FILTERS);
  const [queryVersion, setQueryVersion] = useState(0);
  const [events, setEvents] = useState<FirewallEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const requestID = useRef(0);

  const load = async (reset: boolean) => {
    const current = ++requestID.current;
    setLoading(true);
    try {
      const page = await firewallEvents({
        ...applied,
        limit: PAGE_SIZE,
        offset: reset ? 0 : nextOffset ?? 0,
      });
      if (current !== requestID.current) return;
      setEvents((rows) => (reset ? page.events : [...rows, ...page.events]));
      setTotal(page.total);
      setHasMore(page.has_more);
      setNextOffset(page.next_offset);
      setError('');
    } catch (caught: any) {
      if (current !== requestID.current) return;
      setError(caught?.message || 'Firewall events could not be loaded.');
    } finally {
      if (current === requestID.current) setLoading(false);
    }
  };

  useEffect(() => {
    void load(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [applied, queryVersion]);

  const apply = (event: React.FormEvent) => {
    event.preventDefault();
    setApplied({ ...filters, since: toIso(filters.since), until: toIso(filters.until) });
    setQueryVersion((current) => current + 1);
  };

  const reset = () => {
    setFilters(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
    setQueryVersion((current) => current + 1);
  };

  return (
    <div className="firewall-page">
      <header className="firewall-page-head">
        <div>
          <h2>Firewall events</h2>
          <p>
            One row per validated log record. Re-importing the same event is ignored, and every filter is bound and
            validated by the server. Newest first.
          </p>
        </div>
        <div className="firewall-page-actions">
          <button type="button" className="btn btn-ghost" onClick={() => void load(true)} disabled={loading}>
            <Icon name="Refresh" size={15} /> {loading ? 'Loading…' : 'Refresh'}
          </button>
        </div>
      </header>

      <form className="filters" onSubmit={apply} aria-label="Event filters">
        <div className="field">
          <label htmlFor="firewall-event-direction">Direction</label>
          <select
            id="firewall-event-direction"
            value={filters.direction}
            onChange={(event) => setFilters({ ...filters, direction: event.target.value })}
          >
            <option value="">Any direction</option>
            <option value="INBOUND">Inbound</option>
            <option value="OUTBOUND">Outbound</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="firewall-event-action">Action</label>
          <select
            id="firewall-event-action"
            value={filters.action}
            onChange={(event) => setFilters({ ...filters, action: event.target.value })}
          >
            <option value="">Any action</option>
            <option value="ALLOW">Allow</option>
            <option value="BLOCK">Block</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="firewall-event-protocol">Protocol</label>
          <select
            id="firewall-event-protocol"
            value={filters.protocol}
            onChange={(event) => setFilters({ ...filters, protocol: event.target.value })}
          >
            <option value="">Any protocol</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="firewall-event-source">Source IP</label>
          <input
            id="firewall-event-source"
            value={filters.src_ip}
            onChange={(event) => setFilters({ ...filters, src_ip: event.target.value })}
            maxLength={64}
            autoComplete="off"
            placeholder="e.g. 198.51.100.77"
          />
        </div>
        <div className="field">
          <label htmlFor="firewall-event-since">Since</label>
          <input
            id="firewall-event-since"
            type="datetime-local"
            value={filters.since}
            onChange={(event) => setFilters({ ...filters, since: event.target.value })}
          />
        </div>
        <div className="field">
          <label htmlFor="firewall-event-until">Until</label>
          <input
            id="firewall-event-until"
            type="datetime-local"
            value={filters.until}
            onChange={(event) => setFilters({ ...filters, until: event.target.value })}
          />
        </div>
        <div className="filters-actions">
          <button className="btn btn-primary" type="submit" disabled={loading}>
            Apply
          </button>
          <button className="btn btn-ghost" type="button" onClick={reset} disabled={loading}>
            Reset
          </button>
        </div>
      </form>

      {error && (
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      )}

      <section className="panel" aria-labelledby="firewall-events-title">
        <div className="panel-head">
          <span className="panel-icon" aria-hidden="true">
            <Icon name="Layers" size={18} />
          </span>
          <div>
            <h2 id="firewall-events-title">Events</h2>
            <p>{total.toLocaleString()} event{total === 1 ? '' : 's'} match the current filters.</p>
          </div>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Direction</th>
                <th>Action</th>
                <th>Protocol</th>
                <th>Source</th>
                <th>Destination</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 && !loading && (
                <tr>
                  <td colSpan={6} className="muted">
                    No events match the current filters.
                  </td>
                </tr>
              )}
              {events.map((event) => (
                <tr key={event.id}>
                  <td className="mono">{when(event.timestamp)}</td>
                  <td>
                    <span className="tag tag-muted">{event.direction}</span>
                  </td>
                  <td>
                    <span className={'tag ' + (event.action === 'BLOCK' ? 'tag-bad' : 'tag-ok')}>{event.action}</span>
                  </td>
                  <td className="mono">{event.protocol}</td>
                  <td className="mono">
                    {event.src_ip}:{event.src_port}
                  </td>
                  <td className="mono">
                    {event.dst_ip}:{event.dst_port}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="firewall-pager">
          <span className="muted small">
            {loading ? 'Loading events…' : `Showing ${events.length.toLocaleString()} of ${total.toLocaleString()}`}
          </span>
          {hasMore && (
            <button type="button" className="btn btn-ghost" onClick={() => void load(false)} disabled={loading}>
              {loading ? 'Loading…' : 'Load more'}
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
