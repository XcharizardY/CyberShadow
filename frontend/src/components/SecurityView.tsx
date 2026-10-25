// Security workspace shell for scoped questions, risk queue, and data status.
import { useEffect, useState } from 'react';
import type { ViewerTarget } from '../api';
import type { SecurityStatus as SecurityScopeStatus } from '../securityTypes';
import { FindingsTable } from './FindingsTable';
import { SecurityAsk } from './SecurityAsk';
import { SecurityImport } from './SecurityImport';
import { SecurityStatus } from './SecurityStatus';

type Props = {
  status: SecurityScopeStatus;
  isAdmin: boolean;
  onRefreshStatus: () => Promise<void> | void;
  onOpenDoc: (target: ViewerTarget) => void;
};

type Section = 'ask' | 'findings' | 'status' | 'import';

/** Shell for the Security tab: scoped Q&A, the risk-ordered findings queue, data status, and administrator-only import. */
export function SecurityView({ status, isAdmin, onRefreshStatus, onOpenDoc }: Props) {
  const [section, setSection] = useState<Section>('ask');

  // A role change can remove the import screen while it is open.
  useEffect(() => {
    if (!isAdmin && section === 'import') setSection('status');
  }, [isAdmin, section]);

  return (
    <div className="security-view console-view">
      <header className="console-head">
        <h2>Security workspace</h2>
        <p className="console-note">
          Ask and the findings queue cover only records your account can read. The queue is ordered by risk-v1 and explains
          each score. Import is administrator-only and cannot change a finding.
        </p>
        <div className="segmented security-nav" role="group" aria-label="Security workspace sections">
          <button type="button" aria-pressed={section === 'ask'} onClick={() => setSection('ask')}>
            Ask
          </button>
          <button type="button" aria-pressed={section === 'findings'} onClick={() => setSection('findings')}>
            Findings
          </button>
          <button type="button" aria-pressed={section === 'status'} onClick={() => setSection('status')}>
            Status
          </button>
          {isAdmin && (
            <button type="button" aria-pressed={section === 'import'} onClick={() => setSection('import')}>
              Import
            </button>
          )}
        </div>
      </header>

      {section === 'ask' && <SecurityAsk status={status} onRefreshStatus={onRefreshStatus} onOpenDoc={onOpenDoc} />}
      {section === 'findings' && (
        <FindingsTable isAdmin={isAdmin} onGoImport={() => setSection('import')} />
      )}
      {section === 'status' && (
        <SecurityStatus
          status={status}
          isAdmin={isAdmin}
          onRefreshStatus={onRefreshStatus}
          onGoImport={() => setSection('import')}
        />
      )}
      {section === 'import' && isAdmin && (
        <SecurityImport onImported={onRefreshStatus} onGoStatus={() => setSection('status')} />
      )}
    </div>
  );
}
