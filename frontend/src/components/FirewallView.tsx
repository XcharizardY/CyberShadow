// Administrator-only shell for firewall telemetry screens.
import { useState } from 'react';
import { FirewallAlerts } from './FirewallAlerts';
import { FirewallEvents } from './FirewallEvents';
import { FirewallImport } from './FirewallImport';
import { FirewallOverview } from './FirewallOverview';

type Section = 'overview' | 'alerts' | 'events' | 'import';

/** Administrator-only shell for global firewall telemetry, detections and log imports. */
export function FirewallView() {
  const [section, setSection] = useState<Section>('overview');
  const [version, setVersion] = useState(0);
  const refresh = () => setVersion((current) => current + 1);

  return (
    <div className="firewall-view console-view">
      <header className="console-head">
        <h2>Firewall workspace</h2>
        <p className="console-note">
          Global network telemetry. Imports are deduplicated, detections use the original rule thresholds, and errors never
          include log payloads.
        </p>
        <div className="segmented firewall-nav" role="group" aria-label="Firewall workspace sections">
          <button type="button" aria-pressed={section === 'overview'} onClick={() => setSection('overview')}>
            Overview
          </button>
          <button type="button" aria-pressed={section === 'alerts'} onClick={() => setSection('alerts')}>
            Alerts
          </button>
          <button type="button" aria-pressed={section === 'events'} onClick={() => setSection('events')}>
            Events
          </button>
          <button type="button" aria-pressed={section === 'import'} onClick={() => setSection('import')}>
            Import
          </button>
        </div>
      </header>

      {section === 'overview' && (
        <FirewallOverview
          version={version}
          onRefresh={refresh}
          onGoAlerts={() => setSection('alerts')}
          onGoEvents={() => setSection('events')}
          onGoImport={() => setSection('import')}
        />
      )}
      {section === 'alerts' && <FirewallAlerts />}
      {section === 'events' && <FirewallEvents />}
      {section === 'import' && <FirewallImport onImported={refresh} />}
    </div>
  );
}
