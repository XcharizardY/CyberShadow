// Administrator workspace for accounts, file groups, permissions, and pending file changes.
import { useEffect, useState } from 'react';
import { call } from '../api';
import { Icon } from '../icons';

const OVLABEL: Record<string, string> = {
  mode: 'Mode',
  cloud_ai_enabled: 'Cloud AI',
  storage_encryption_enabled: 'Content encryption',
  sqlite_encryption_enabled: 'Database encryption',
  embedding_provider: 'Embedding provider',
  embedding_model: 'Embedding model',
  embedding_health: 'Embedding health',
  llm_provider: 'Model provider',
  llm_model: 'Model',
  llm_health: 'Model health',
  documents: 'Documents',
  chunks: 'Chunks',
  users: 'Users',
  vector_store: 'Vector store',
  external_endpoints: 'External endpoints',
};

const OVERVIEW_GROUPS: { title: string; keys: string[] }[] = [
  { title: 'Deployment', keys: ['mode', 'vector_store', 'external_endpoints'] },
  { title: 'Models and retrieval', keys: ['cloud_ai_enabled', 'embedding_provider', 'embedding_model', 'llm_provider', 'llm_model'] },
  { title: 'Security', keys: ['storage_encryption_enabled', 'sqlite_encryption_enabled'] },
  { title: 'Health', keys: ['embedding_health', 'llm_health'] },
];

const isHealth = (v: any) => !!v && typeof v === 'object' && !Array.isArray(v) && 'available' in v;

function toLocalDateTime(value?: string | null) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 16);
}

function Value({ v }: { v: any }) {
  if (isHealth(v))
    return (
      <div className="stat-health">
        <span className={'tag ' + (v.available ? 'tag-ok' : 'tag-bad')}>
          <span className={'dot ' + (v.available ? 'dot-ok' : 'dot-bad')} />
          {v.available ? 'Available' : 'Unavailable'}
        </span>
        {v.detail && <small className="muted">{v.detail}</small>}
      </div>
    );
  if (Array.isArray(v)) return <p className="stat-text">{v.length ? v.join(', ') : 'None'}</p>;
  if (typeof v === 'number') return <p className="stat-num">{v.toLocaleString()}</p>;
  if (typeof v === 'boolean') return <span className={'tag ' + (v ? 'tag-warn' : 'tag-muted')}>{v ? 'On' : 'Off'}</span>;
  return <p className="stat-text mono">{String(v)}</p>;
}

export function AdminView({ currentUsername, workspaceType, onOpenDocuments }: { currentUsername: string; workspaceType: string; onOpenDocuments: () => void }) {
  const [view, setView] = useState<'overview' | 'audit' | 'library'>('overview');
  const [data, setData] = useState<Record<string, any>>();
  const [events, setEvents] = useState<any[]>([]);
  const [actor, setActor] = useState('');
  const [action, setAction] = useState('');
  const [outcome, setOutcome] = useState('');
  const [target, setTarget] = useState('');
  const [ov, setOv] = useState<'loading' | 'error' | 'ready'>('loading');
  const [auditLoading, setAuditLoading] = useState(true);
  const [auditError, setAuditError] = useState('');
  const [libraryLoading, setLibraryLoading] = useState(false);
  const [folders, setFolders] = useState<any[]>([]);
  const [users, setUsers] = useState<any[]>([]);
  const [roleDrafts, setRoleDrafts] = useState<Record<number, string>>({});
  const [emailDrafts, setEmailDrafts] = useState<Record<number, string>>({});
  const [expiryDrafts, setExpiryDrafts] = useState<Record<number, string>>({});
  const [savingRoleId, setSavingRoleId] = useState<number | null>(null);
  const [savingExpiryId, setSavingExpiryId] = useState<number | null>(null);
  const [deletingUserId, setDeletingUserId] = useState<number | null>(null);
  const [passwordTarget, setPasswordTarget] = useState<any | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [resetPasswordConfirmation, setResetPasswordConfirmation] = useState('');
  const [resetBusy, setResetBusy] = useState(false);
  const [groups, setGroups] = useState<any[]>([]);
  const [invitations, setInvitations] = useState<any[]>([]);
  const [createdInvitation, setCreatedInvitation] = useState<{ username: string; code: string; expires_at: string } | null>(null);
  const [invitationCopied, setInvitationCopied] = useState(false);
  const [groupNameDrafts, setGroupNameDrafts] = useState<Record<number, string>>({});
  const [selectedFolder, setSelectedFolder] = useState('');
  const [folderName, setFolderName] = useState('');
  const [folderNameDrafts, setFolderNameDrafts] = useState<Record<number, string>>({});
  const [parentFolder, setParentFolder] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newAccountType, setNewAccountType] = useState<'standard' | 'elevated' | 'temporary'>('standard');
  const [newAccountRole, setNewAccountRole] = useState('employee');
  const [newTemporaryRole, setNewTemporaryRole] = useState('viewer');
  const [newExpiresAt, setNewExpiresAt] = useState('');
  const [newUserGroups, setNewUserGroups] = useState<number[]>([]);
  const [newGroupName, setNewGroupName] = useState('');
  const [membershipGroup, setMembershipGroup] = useState('');
  const [membershipUser, setMembershipUser] = useState('');
  const [rules, setRules] = useState<any[]>([]);
  const [principalType, setPrincipalType] = useState<'user' | 'group'>('group');
  const [principalId, setPrincipalId] = useState('');
  const [accessLevel, setAccessLevel] = useState('viewer');
  const [accessEffect, setAccessEffect] = useState<'allow' | 'deny'>('allow');
  const [libraryNotice, setLibraryNotice] = useState('');
  const [libraryError, setLibraryError] = useState('');

  const loadOverview = () => {
    setOv('loading');
    call('/api/v1/admin/overview')
      .then((d: any) => {
        setData(d);
        setOv('ready');
      })
      .catch(() => setOv('error'));
  };

  const openLibrary = (sectionId?: string) => {
    setView('library');
    loadLibrary().catch((err: any) => setLibraryError(err.message));
    if (sectionId) requestAnimationFrame(() => document.getElementById(sectionId)?.scrollIntoView({ block: 'start' }));
  };

  const loadAudit = (f = { actor, action, outcome, target }) => {
    const params = new URLSearchParams();
    if (f.actor) params.set('actor', f.actor);
    if (f.action) params.set('action', f.action);
    if (f.outcome) params.set('outcome', f.outcome);
    if (f.target) params.set('target', f.target);
    setAuditLoading(true);
    setAuditError('');
    call('/api/v1/admin/audit?' + params.toString())
      .then((r: any) => setEvents(r.events))
      .catch((err: any) => setAuditError(err.message || 'Could not load the audit log.'))
      .finally(() => setAuditLoading(false));
  };

  const loadLibrary = async () => {
    setLibraryLoading(true);
    let problem = '';
    const [folderResult, userResult, groupResult, invitationResult] = await Promise.allSettled([
      call('/api/v1/admin/folders'),
      call('/api/v1/admin/users'),
      call('/api/v1/admin/groups'),
      workspaceType === 'COMPANY' ? call('/api/v1/admin/invitations') : Promise.resolve({ invitations: [] }),
    ]);
    if (folderResult.status === 'fulfilled') {
      setFolders(folderResult.value.folders);
      setFolderNameDrafts(Object.fromEntries(folderResult.value.folders.map((folder: any) => [folder.id, folder.name])));
    } else {
      setFolders([]);
      setFolderNameDrafts({});
      // The folder library needs encryption; accounts and groups do not, so only report unexpected failures.
      if (folderResult.reason?.status !== 503) problem = folderResult.reason?.message || 'Could not load shared folders.';
    }
    if (userResult.status === 'fulfilled') {
      setUsers(userResult.value.users);
      setRoleDrafts(Object.fromEntries(userResult.value.users.map((account: any) => [account.id, account.role])));
      setEmailDrafts(Object.fromEntries(userResult.value.users.map((account: any) => [account.id, account.email || ''])));
      setExpiryDrafts(Object.fromEntries(userResult.value.users.map((account: any) => [account.id, toLocalDateTime(account.expires_at)])));
    } else {
      problem = problem || userResult.reason?.message || 'Could not load accounts.';
    }
    if (groupResult.status === 'fulfilled') {
      setGroups(groupResult.value.groups);
      setGroupNameDrafts(Object.fromEntries(groupResult.value.groups.map((group: any) => [group.id, group.name])));
    } else {
      problem = problem || groupResult.reason?.message || 'Could not load groups.';
    }
    if (invitationResult.status === 'fulfilled') {
      setInvitations(invitationResult.value.invitations);
    } else if (workspaceType === 'COMPANY') {
      problem = problem || invitationResult.reason?.message || 'Could not load invitations.';
    }
    setLibraryError(problem);
    setLibraryLoading(false);
  };

  const folderPath = (folder: any) => {
    const names = [folder.name];
    const visited = new Set([folder.id]);
    let parentId = folder.parent_id;
    while (parentId && !visited.has(parentId)) {
      visited.add(parentId);
      const parent = folders.find((candidate) => candidate.id === parentId);
      if (!parent) break;
      names.push(parent.name);
      parentId = parent.parent_id;
    }
    return names.reverse().join(' / ');
  };

  const loadRules = async (id: string) => {
    if (!id) { setRules([]); return; }
    try { setRules((await call(`/api/v1/admin/folders/${id}/acl`)).rules); }
    catch (err: any) { setLibraryError(err.message); }
  };

  const createFolder = async (e: React.FormEvent) => {
    e.preventDefault(); setLibraryError(''); setLibraryNotice('');
    try {
      await call('/api/v1/admin/folders', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: folderName, parent_id: parentFolder ? Number(parentFolder) : null }) });
      setFolderName(''); await loadLibrary(); setLibraryNotice('Folder created. Add a group or user below to share it.');
    } catch (err: any) { setLibraryError(err.message); }
  };

  const renameFolder = async (event: React.FormEvent, folder: any) => {
    event.preventDefault();
    const name = (folderNameDrafts[folder.id] || '').trim();
    if (!name || name === folder.name) return;
    setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/folders/${folder.id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) });
      await loadLibrary();
      setLibraryNotice(`Folder renamed. Its contents and access rules remain in place; its path is now ${folderPath({ ...folder, name })}.`);
    } catch (err: any) { setLibraryError(err.message); }
  };

  const addRule = async (e: React.FormEvent) => {
    e.preventDefault(); if (!selectedFolder || !principalId) return;
    setLibraryError(''); setLibraryNotice('');
    try {
      const payload = { [principalType === 'user' ? 'user_id' : 'group_id']: Number(principalId), access_level: accessLevel, effect: accessEffect };
      await call(`/api/v1/admin/folders/${selectedFolder}/acl`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      await loadRules(selectedFolder); setLibraryNotice('Folder access saved.');
    } catch (err: any) { setLibraryError(err.message); }
  };

  const removeRule = async (ruleId: number) => {
    if (!selectedFolder) return;
    setLibraryError('');
    try { await call(`/api/v1/admin/folders/${selectedFolder}/acl/${ruleId}`, { method: 'DELETE' }); await loadRules(selectedFolder); }
    catch (err: any) { setLibraryError(err.message); }
  };

  const createAccount = async (e: React.FormEvent) => {
    e.preventDefault(); setLibraryError(''); setLibraryNotice('');
    try {
      if (workspaceType === 'COMPANY' && newAccountType === 'standard') {
        const created = await call('/api/v1/admin/invitations', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: newUsername, group_ids: newUserGroups }),
        });
        setCreatedInvitation({ username: created.invitation.username, code: created.code, expires_at: created.invitation.expires_at });
        setInvitationCopied(false);
        setNewUsername(''); setNewUserGroups([]);
        await loadLibrary();
        setLibraryNotice(`Invitation created for ${created.invitation.username}. Copy the code and share it privately.`);
        return;
      }
      const temporary = newAccountType === 'temporary';
      const payload = {
        username: newUsername,
        ...(newEmail.trim() ? { email: newEmail.trim() } : {}),
        password: newPassword,
        role: temporary ? 'employee' : newAccountRole,
        group_ids: newUserGroups,
        ...(temporary ? { temporary_role: newTemporaryRole, expires_at: new Date(newExpiresAt).toISOString() } : {}),
      };
      await call('/api/v1/admin/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      setNewUsername(''); setNewEmail(''); setNewPassword(''); setNewUserGroups([]); setNewExpiresAt(''); await loadLibrary();
      setLibraryNotice(temporary ? 'Temporary account created. Its file access ends at the selected time.' : `${newAccountRole[0].toUpperCase()}${newAccountRole.slice(1)} account created.`);
    } catch (err: any) { setLibraryError(err.message); }
  };

  const revokeInvitation = async (invitationId: number) => {
    setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/invitations/${invitationId}/revoke`, { method: 'POST' });
      await loadLibrary();
      setLibraryNotice('Invitation revoked. Its code can no longer be used.');
    } catch (err: any) { setLibraryError(err.message); }
  };

  const copyInvitationCode = async () => {
    if (!createdInvitation) return;
    try {
      await navigator.clipboard.writeText(createdInvitation.code);
      setInvitationCopied(true);
      setLibraryError('');
    } catch {
      setLibraryError('Could not copy the code. Select and copy it manually.');
    }
  };

  const saveAccountExpiry = async (account: any) => {
    const value = expiryDrafts[account.id];
    if (!value || savingExpiryId !== null) return;
    setSavingExpiryId(account.id); setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/users/${account.id}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ expires_at: new Date(value).toISOString() }),
      });
      await loadLibrary(); setLibraryNotice(`${account.username}'s temporary access expiry was updated. Their existing sessions were revoked; they need to sign in again.`);
    } catch (err: any) { setLibraryError(err.message); }
    finally { setSavingExpiryId(null); }
  };

  const saveAccountEmail = async (account: any) => {
    const email = (emailDrafts[account.id] || '').trim();
    if ((email || null) === (account.email || null)) return;
    setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/users/${account.id}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: email || null }),
      });
      await loadLibrary();
      setLibraryNotice(`${account.username}'s work email was updated. Any linked provider was removed, and they must sign in again.`);
    } catch (err: any) { setLibraryError(err.message); }
  };

  const createGroup = async (e: React.FormEvent) => {
    e.preventDefault(); setLibraryError(''); setLibraryNotice('');
    try {
      await call('/api/v1/admin/groups', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: newGroupName }) });
      setNewGroupName(''); await loadLibrary(); setLibraryNotice('Group and private chat room created. Add employee accounts below.');
    } catch (err: any) { setLibraryError(err.message); }
  };

  const renameGroup = async (event: React.FormEvent, group: any) => {
    event.preventDefault();
    const name = (groupNameDrafts[group.id] || '').trim();
    if (!name || name === group.name) return;
    setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/groups/${group.id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) });
      await loadLibrary();
      setLibraryNotice(`Group renamed to ${name}. Its people, folder access, and chat history stay connected.`);
    } catch (err: any) { setLibraryError(err.message); }
  };

  const changeMembership = async (groupId: number, userId: number, remove = false) => {
    setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/groups/${groupId}/members/${userId}`, { method: remove ? 'DELETE' : 'PUT' });
      await loadLibrary(); setLibraryNotice(remove ? 'Account removed from group.' : 'Account added to group.');
    } catch (err: any) { setLibraryError(err.message); }
  };

  const changeAccountStatus = async (account: any) => {
    const active = !account.active;
    if (!active && !window.confirm(`Deactivate ${account.username}? They will be signed out and lose access. Their group and folder assignments stay in place, so reactivation restores that access.`)) return;
    setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/users/${account.id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ active }) });
      await loadLibrary();
      setLibraryNotice(active ? `${account.username} is active again. Their current group and folder access is restored.` : `${account.username} was deactivated. Their sessions and access are disabled.`);
    } catch (err: any) { setLibraryError(err.message); }
  };

  const deleteAccount = async (account: any) => {
    if (workspaceType !== 'COMPANY' || account.active || account.username === currentUsername || deletingUserId !== null) return;
    const confirmed = window.confirm(
      `Permanently delete ${account.username}? Its access rules, provider links, tokens, and personal assistant files will be removed. Audit history stays. Accounts with direct chats or file-change history cannot be deleted; keep those deactivated instead.`,
    );
    if (!confirmed) return;
    setDeletingUserId(account.id); setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/users/${account.id}`, { method: 'DELETE' });
      await loadLibrary();
      setLibraryNotice(`${account.username} was deleted. Its audit history was retained.`);
    } catch (err: any) { setLibraryError(err.message); }
    finally { setDeletingUserId(null); }
  };

  const saveAccountRole = async (account: any) => {
    const role = roleDrafts[account.id] || account.role;
    if (role === account.role || savingRoleId !== null) return;
    if (!window.confirm(`Change ${account.username}'s role from ${account.role} to ${role}? This changes which administrative actions they can perform.`)) {
      setRoleDrafts((current) => ({ ...current, [account.id]: account.role }));
      return;
    }
    setSavingRoleId(account.id); setLibraryError(''); setLibraryNotice('');
    try {
      await call(`/api/v1/admin/users/${account.id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role }) });
      await loadLibrary();
      setLibraryNotice(`${account.username}'s role changed to ${role}.`);
    } catch (err: any) { setLibraryError(err.message); }
    finally { setSavingRoleId(null); }
  };

  const submitPasswordReset = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!passwordTarget || resetBusy) return;
    setLibraryError(''); setLibraryNotice('');
    if (resetPassword !== resetPasswordConfirmation) { setLibraryError('The new passwords do not match.'); return; }
    setResetBusy(true);
    try {
      await call(`/api/v1/admin/users/${passwordTarget.id}/password`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ new_password: resetPassword }),
      });
      setLibraryNotice(`Password reset for ${passwordTarget.username}. Give the new password to them privately; their previous sessions and access tokens were revoked.`);
      setPasswordTarget(null); setResetPassword(''); setResetPasswordConfirmation('');
    } catch (err: any) { setLibraryError(err.message || 'Could not reset the password.'); }
    finally { setResetBusy(false); }
  };

  useEffect(() => {
    loadOverview();
    loadAudit();
  }, []);

  const entries = data ? Object.entries(data) : [];
  const numeric = entries.filter(([, v]) => typeof v === 'number');
  const rest = entries.filter(([, v]) => typeof v !== 'number');
  const knownKeys = new Set([...OVERVIEW_GROUPS.flatMap((group) => group.keys), 'company_setup']);
  const grouped = OVERVIEW_GROUPS.map((group) => ({
    title: group.title,
    entries: group.keys
      .map((key) => [key, data?.[key]] as [string, any])
      .filter(([, value]) => value !== undefined),
  })).filter((group) => group.entries.length > 0);
  const otherEntries = rest.filter(([key]) => !knownKeys.has(key));
  if (otherEntries.length > 0) grouped.push({ title: 'Other', entries: otherEntries });
  const setup = data?.company_setup as Record<string, boolean> | null | undefined;
  const setupItems = setup ? [
    { key: 'secure_storage', title: 'Secure company storage', detail: 'Content encryption and whole-database encryption are both enabled.' },
    { key: 'employee_in_group', title: 'Add an employee to a group', detail: 'At least one active employee account belongs to a company group.' },
    { key: 'shared_folder', title: 'Share a folder with the team', detail: 'An active employee can open at least one shared folder.' },
    { key: 'readable_file', title: 'Make a file available', detail: 'An active employee can open a current, indexed file in a shared folder.' },
  ] : [];
  const setupComplete = setupItems.filter((item) => setup?.[item.key]).length;

  return (
    <div className="page admin-page">
      <header className="page-head">
        <div className="page-head-text">
          <h2 className="page-title">Administration</h2>
          <p className="page-lede">
            {view === 'overview'
              ? 'Live configuration and health of this deployment.'
              : view === 'audit'
                ? 'Every sign-in, question and configuration change.'
                : 'Folders, groups, accounts and folder-level access rules.'}
          </p>
        </div>
        <div className="segmented" role="group" aria-label="Admin sections">
          <button type="button" aria-pressed={view === 'overview'} onClick={() => { setView('overview'); loadOverview(); }}>
            Overview
          </button>
          <button type="button" aria-pressed={view === 'audit'} onClick={() => setView('audit')}>
            Audit log
          </button>
          <button
            type="button"
            aria-pressed={view === 'library'}
            onClick={() => {
              openLibrary();
            }}
          >
            Library
          </button>
        </div>
      </header>

      {view === 'overview' && !data && ov === 'error' && (
        <div className="alert alert-error" role="alert">
          <span>Could not load the overview.</span>
          <button className="btn btn-ghost btn-sm" onClick={loadOverview}>
            <Icon name="Refresh" size={14} />
            Retry
          </button>
        </div>
      )}

      {view === 'overview' && !data && ov !== 'error' && (
        <>
          <div className="stat-row" aria-hidden="true">
            {[0, 1, 2, 3].map((i) => (
              <div className="stat skeleton" key={i}>
                <span className="skeleton-line is-label" />
                <span className="skeleton-line is-num" />
              </div>
            ))}
          </div>
          <p className="empty">
            <span className="spinner" aria-hidden="true" /> Loading overview…
          </p>
        </>
      )}

      {view === 'overview' && data && (
        <>
          {workspaceType === 'COMPANY' && setup && (
            <section className="admin-setup-checklist" aria-labelledby="admin-setup-title">
              <header className="admin-setup-head">
                <div>
                  <p className="eyebrow-label">Company setup</p>
                  <h2 id="admin-setup-title">Get your team ready</h2>
                  <p className="muted">Progress updates from your current security, account, sharing, and file settings.</p>
                </div>
                <button type="button" className="btn btn-ghost btn-sm" onClick={loadOverview} disabled={ov === 'loading'}>
                  <Icon name="Refresh" size={14} /> Refresh status
                </button>
              </header>
              <div className="admin-setup-progress">
                <progress value={setupComplete} max={setupItems.length} aria-label={`${setupComplete} of ${setupItems.length} company setup steps complete`} />
                <span>{setupComplete} of {setupItems.length} complete</span>
              </div>
              <ol className="admin-setup-list">
                {setupItems.map((item) => {
                  const complete = setup[item.key] === true;
                  const action = item.key === 'employee_in_group'
                    ? 'Open people and groups'
                    : item.key === 'shared_folder'
                      ? 'Open folder sharing'
                      : item.key === 'readable_file' && setup.secure_storage && setup.shared_folder
                        ? 'Add a company file'
                        : '';
                  return (
                    <li className={'admin-setup-item' + (complete ? ' is-complete' : '')} key={item.key}>
                      <span className="admin-setup-mark" aria-hidden="true">{complete ? '✓' : '○'}</span>
                      <div className="admin-setup-copy">
                        <h3>{item.title}</h3>
                        <p className="muted">{item.detail}</p>
                      </div>
                      <span className={'admin-setup-state' + (complete ? ' is-complete' : '')} role="status">{complete ? 'Complete' : 'To do'}</span>
                      {!complete && action && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm admin-setup-action"
                          onClick={item.key === 'readable_file' && setup.secure_storage && setup.shared_folder
                            ? onOpenDocuments
                            : () => openLibrary(item.key === 'shared_folder' ? 'admin-setup-folders' : 'admin-setup-people')}
                        >
                          {action}
                        </button>
                      )}
                      {!complete && item.key === 'secure_storage' && (
                        <p className="admin-setup-guidance">Configure both encryption keys on the Company server and restart it before adding shared files.</p>
                      )}
                    </li>
                  );
                })}
              </ol>
              {setupComplete === setupItems.length && <p className="admin-setup-ready" role="status">Your team can sign in and open a shared company file.</p>}
            </section>
          )}
          {numeric.length > 0 && (
            <div className="stat-row">
              {numeric.map(([k, v]) => (
                <div className="stat stat-big spotlight" key={k}>
                  <small className="eyebrow-label">{OVLABEL[k] || k.replaceAll('_', ' ')}</small>
                  <Value v={v} />
                </div>
              ))}
            </div>
          )}
          {grouped.map((group) => (
            <section className="admin-stat-group" key={group.title}>
              <h2>{group.title}</h2>
              <div className="stat-grid">
                {group.entries.map(([k, v]) => (
                  <div className="stat spotlight" key={k}>
                    <small className="eyebrow-label">{OVLABEL[k] || k.replaceAll('_', ' ')}</small>
                    <Value v={v} />
                  </div>
                ))}
              </div>
            </section>
          ))}
        </>
      )}

      {view === 'audit' && (
        <>
          <form
            className="filters"
            onSubmit={(e) => {
              e.preventDefault();
              loadAudit();
            }}
          >
            <div className="field">
              <label htmlFor="audit-actor">Actor</label>
              <input id="audit-actor" value={actor} onChange={(e) => setActor(e.target.value)} placeholder="username" />
            </div>
            <div className="field">
              <label htmlFor="audit-action">Action</label>
              <input
                id="audit-action"
                value={action}
                onChange={(e) => setAction(e.target.value)}
                placeholder="login, chat, ai_key_set…"
              />
            </div>
            <div className="field">
              <label htmlFor="audit-outcome">Outcome</label>
              <select id="audit-outcome" value={outcome} onChange={(e) => setOutcome(e.target.value)}>
                <option value="">All</option>
                <option value="success">Success</option>
                <option value="denied">Denied</option>
                <option value="failure">Failure</option>
                <option value="throttled">Throttled</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="audit-target">Target</label>
              <input
                id="audit-target"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder="document, provider…"
              />
            </div>
            <div className="filters-actions">
              <button className="btn btn-primary">
                <Icon name="Filter" size={14} />
                Apply
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  setActor('');
                  setAction('');
                  setOutcome('');
                  setTarget('');
                  loadAudit({ actor: '', action: '', outcome: '', target: '' });
                }}
              >
                Clear
              </button>
            </div>
          </form>

          {auditError && (
            <p className="alert alert-error" role="alert">
              {auditError}
            </p>
          )}

          {auditLoading ? (
            <p className="empty">
              <span className="spinner" aria-hidden="true" /> Loading audit events…
            </p>
          ) : events.length > 0 ? (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Outcome</th>
                    <th>Target</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((e: any) => (
                    <tr key={e.id}>
                      <td className="mono muted nowrap">{new Date(e.at).toLocaleString()}</td>
                      <td>
                        <b>{e.actor}</b>
                      </td>
                      <td className="mono">{e.action}</td>
                      <td>
                        <span className={'tag ' + (e.outcome === 'success' ? 'tag-ok' : 'tag-bad')}>{e.outcome}</span>
                      </td>
                      <td className="muted cell-wrap">{e.target}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="empty">No matching audit events.</p>
          )}
          {events.length >= 200 && (
            <p className="muted small">Showing the newest 200 events. Narrow the filters to see older ones.</p>
          )}
        </>
      )}

      {view === 'library' && (
        <section className="admin-library">
          {libraryError && <p className="alert alert-error" role="alert">{libraryError}</p>}
          {libraryNotice && <p className="alert alert-info" role="status">{libraryNotice}</p>}

          {libraryLoading && users.length === 0 ? (
            <p className="empty">
              <span className="spinner" aria-hidden="true" /> Loading library…
            </p>
          ) : (
            <>
              <section className="admin-section" id="admin-setup-folders">
                <header className="admin-section-head">
                  <div>
                    <h2>Shared folders</h2>
                    <p>Top-level folders start private. Child folders inherit their parent’s access until you add folder-specific rules.</p>
                  </div>
                </header>
                {data && (data.storage_encryption_enabled !== true || data.sqlite_encryption_enabled !== true) && (
                  <p className="alert alert-error" role="alert">
                    Content encryption and whole-database encryption must both be on before creating shared folders.
                  </p>
                )}
                {data?.storage_encryption_enabled === true && data?.sqlite_encryption_enabled === true && (
                  <form className="filters" onSubmit={createFolder}>
                    <div className="field"><label htmlFor="folder-name">New folder</label><input id="folder-name" value={folderName} onChange={(e) => setFolderName(e.target.value)} required maxLength={160} /></div>
                    <div className="field"><label htmlFor="folder-parent">Inside</label><select id="folder-parent" value={parentFolder} onChange={(e) => setParentFolder(e.target.value)}><option value="">Top level</option>{folders.map((folder) => <option key={folder.id} value={folder.id}>{folderPath(folder)}</option>)}</select></div>
                    <div className="filters-actions"><button className="btn btn-primary">Create folder</button></div>
                  </form>
                )}
                {folders.length > 0 && (
                  <div className="admin-folders-list">
                    <h3>Existing folders</h3>
                    {folders.map((folder) => (
                      <form className="admin-folder-row" key={folder.id} onSubmit={(event) => renameFolder(event, folder)}>
                        <label htmlFor={`folder-rename-${folder.id}`}>{folderPath(folder)}</label>
                        <input id={`folder-rename-${folder.id}`} value={folderNameDrafts[folder.id] ?? folder.name} onChange={(event) => setFolderNameDrafts((current) => ({ ...current, [folder.id]: event.target.value }))} required maxLength={160} />
                        <button className="btn btn-ghost btn-sm" disabled={(folderNameDrafts[folder.id] ?? folder.name).trim() === folder.name}>Save name</button>
                      </form>
                    ))}
                  </div>
                )}
              </section>

              <section className="admin-section" id="admin-setup-people">
                <header className="admin-section-head">
                  <div>
                    <h2>People and groups</h2>
                    <p>
                      {workspaceType === 'COMPANY'
                        ? 'Invite standard employees to choose their own password, create elevated or temporary accounts, and organize people into groups.'
                        : 'Create workspace accounts, organize them into groups, then share folders with those groups.'}
                    </p>
                  </div>
                </header>
                <div className="admin-library-forms">
                  <form className="filters" onSubmit={createAccount}>
                    <div className="field"><label htmlFor="new-username">{workspaceType === 'COMPANY' && newAccountType === 'standard' ? 'Employee username' : 'New account'}</label><input id="new-username" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required minLength={3} maxLength={80} pattern="[A-Za-z0-9_.\-]+" autoComplete="off" /></div>
                    {workspaceType === 'COMPANY' && (
                      <div className="field"><label htmlFor="new-account-type">Account access</label><select id="new-account-type" value={newAccountType} onChange={(e) => { const value = e.target.value as 'standard' | 'elevated' | 'temporary'; setNewAccountType(value); if (value === 'elevated' && newAccountRole === 'employee') setNewAccountRole('manager'); }}><option value="standard">Employee invitation</option><option value="elevated">Manager or administrator</option><option value="temporary">Temporary file access</option></select></div>
                    )}
                    {!(workspaceType === 'COMPANY' && newAccountType === 'standard') && (
                      <>
                        <div className="field"><label htmlFor="new-email">{workspaceType === 'COMPANY' ? 'Work email for Google or company SSO' : 'Email (optional)'}</label><input id="new-email" type="email" autoComplete="off" maxLength={320} value={newEmail} onChange={(e) => setNewEmail(e.target.value)} /></div>
                        <div className="field"><label htmlFor="new-password">Initial password</label><input id="new-password" type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required minLength={12} maxLength={256} autoComplete="new-password" /></div>
                      </>
                    )}
                    {workspaceType === 'COMPANY' && newAccountType === 'temporary' ? (
                      <>
                        <div className="field"><label htmlFor="new-temporary-role">Temporary role</label><select id="new-temporary-role" value={newTemporaryRole} onChange={(e) => setNewTemporaryRole(e.target.value)}><option value="viewer">Viewer · read files</option><option value="intern">Intern · read files</option><option value="freelancer">Freelancer · read and contribute files</option><option value="manager">Manager · manage file sharing</option></select></div>
                        <div className="field"><label htmlFor="new-expires-at">Access ends</label><input id="new-expires-at" type="datetime-local" value={newExpiresAt} onChange={(e) => setNewExpiresAt(e.target.value)} required /></div>
                        <small className="muted field-full">Temporary roles cannot administer user accounts. Access ends automatically at the selected time; folder deny rules still block access. Copy controls, watermarks and focus shielding deter casual sharing and identify the viewer, but cannot prevent screenshots, OCR, transcription or direct API use.</small>
                      </>
                    ) : (
                      (workspaceType !== 'COMPANY' || newAccountType === 'elevated') && <div className="field"><label htmlFor="new-account-role">Role</label><select id="new-account-role" value={newAccountRole} onChange={(e) => setNewAccountRole(e.target.value)}>{workspaceType === 'COMPANY' ? <><option value="manager">Manager</option><option value="admin">Administrator</option></> : <><option value="employee">Employee</option><option value="manager">Manager</option><option value="admin">Administrator</option></>}</select></div>
                    )}
                    <fieldset className="field field-full admin-group-choices"><legend>Join groups (optional)</legend>
                      {groups.length ? groups.map((group) => <label className="admin-group-choice" key={group.id}><input type="checkbox" checked={newUserGroups.includes(group.id)} onChange={(e) => setNewUserGroups((current) => e.target.checked ? [...current, group.id] : current.filter((id) => id !== group.id))} /><span>{group.name}</span></label>) : <small className="muted">Create a group first to add employees during setup.</small>}
                    </fieldset>
                    <div className="filters-actions"><button className="btn btn-primary">{workspaceType === 'COMPANY' && newAccountType === 'standard' ? 'Create invitation' : `Create ${workspaceType === 'COMPANY' && newAccountType === 'temporary' ? 'temporary account' : 'account'}`}</button></div>
                  </form>
                  <form className="filters" onSubmit={createGroup}>
                    <div className="field"><label htmlFor="new-group">New group</label><input id="new-group" value={newGroupName} onChange={(e) => setNewGroupName(e.target.value)} required minLength={2} maxLength={80} pattern="[A-Za-z0-9 _.\-]+" /></div>
                    <div className="filters-actions"><button className="btn btn-primary">Create group</button></div>
                  </form>
                </div>
                {createdInvitation && (
                  <div className="alert alert-success" role="status">
                    <strong>One-time invitation for {createdInvitation.username}</strong>
                    <p>Share this code privately. It expires {new Date(createdInvitation.expires_at).toLocaleString()} and cannot be shown again after you close this screen.</p>
                    <code className="mono">{createdInvitation.code}</code>
                    <div className="filters-actions"><button type="button" className="btn btn-primary btn-sm" onClick={() => void copyInvitationCode()}>{invitationCopied ? 'Copied' : 'Copy code'}</button><button type="button" className="btn btn-ghost btn-sm" onClick={() => { setCreatedInvitation(null); setInvitationCopied(false); }}>Hide code</button></div>
                  </div>
                )}
                {workspaceType === 'COMPANY' && (
                  <div className="table-wrap">
                    <div className="document-change-head"><div><h3>Employee invitations</h3><p>Codes are shown only once, when created. Unused codes expire after seven days.</p></div><button type="button" className="btn btn-ghost btn-sm" onClick={() => void loadLibrary()}>Refresh</button></div>
                    {invitations.length ? (
                      <table className="table">
                        <thead><tr><th>Employee</th><th>Groups</th><th>Status</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
                        <tbody>{invitations.map((invitation) => <tr key={invitation.id}><td>{invitation.username}</td><td>{invitation.groups.length ? invitation.groups.join(', ') : 'None'}</td><td><span className={'tag ' + (invitation.status === 'pending' ? 'tag-warn' : invitation.status === 'redeemed' ? 'tag-ok' : 'tag-muted')}>{invitation.status}</span></td><td>{new Date(invitation.expires_at).toLocaleString()}</td><td className="cell-end">{invitation.status === 'pending' && <button type="button" className="btn btn-ghost btn-sm" onClick={() => void revokeInvitation(invitation.id)}>Revoke</button>}</td></tr>)}</tbody>
                      </table>
                    ) : <p className="muted">No employee invitations yet.</p>}
                  </div>
                )}
                {groups.length > 0 && (
                  <div className="admin-groups-list">
                    <h3>Existing groups</h3>
                    {groups.map((group) => (
                      <form className="admin-group-row" key={group.id} onSubmit={(event) => renameGroup(event, group)}>
                        <label htmlFor={`group-name-${group.id}`}>{group.name} <small className="muted">· {group.members.length} {group.members.length === 1 ? 'person' : 'people'}</small></label>
                        <input id={`group-name-${group.id}`} value={groupNameDrafts[group.id] ?? group.name} onChange={(event) => setGroupNameDrafts((current) => ({ ...current, [group.id]: event.target.value }))} required minLength={2} maxLength={80} pattern="[A-Za-z0-9 _.\-]+" />
                        <button className="btn btn-ghost btn-sm" disabled={(groupNameDrafts[group.id] ?? group.name).trim() === group.name}>Save name</button>
                      </form>
                    ))}
                  </div>
                )}
                {groups.length > 0 && users.length > 0 && (
                  <form className="filters" onSubmit={(e) => { e.preventDefault(); if (membershipGroup && membershipUser) changeMembership(Number(membershipGroup), Number(membershipUser)); }}>
                    <div className="field"><label htmlFor="membership-group">Group</label><select id="membership-group" value={membershipGroup} onChange={(e) => setMembershipGroup(e.target.value)} required><option value="">Choose</option>{groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}</select></div>
                    <div className="field"><label htmlFor="membership-user">Employee</label><select id="membership-user" value={membershipUser} onChange={(e) => setMembershipUser(e.target.value)} required><option value="">Choose</option>{users.filter((u) => u.role === 'employee').map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}</select></div>
                    <div className="filters-actions"><button className="btn btn-primary">Add to group</button></div>
                  </form>
                )}
                {groups.some((group) => group.members.length > 0) && (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Group</th><th>Employee</th><th></th></tr></thead>
                      <tbody>
                        {groups.flatMap((group) => group.members.map((member: any) => (
                          <tr key={`${group.id}-${member.id}`}>
                            <td>{group.name}</td>
                            <td>{member.username}</td>
                            <td className="cell-end"><button type="button" className="btn btn-ghost btn-sm" onClick={() => changeMembership(group.id, member.id, true)}>Remove</button></td>
                          </tr>
                        )))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="admin-section">
                <header className="admin-section-head">
                  <div>
                    <h2>Accounts</h2>
                    <p>Deactivation signs an account out and keeps its access assignments for reactivation. In Company workspaces, admins can permanently delete inactive accounts when no chat or file-change history needs to be retained.</p>
                  </div>
                </header>
                {passwordTarget && (
                  <form className="filters admin-password-reset" onSubmit={submitPasswordReset}>
                    <div className="field field-full"><strong>Reset password for {passwordTarget.username}</strong><small className="muted">Choose a temporary password and give it to them privately. The password is not included in the audit log.</small></div>
                    <div className="field"><label htmlFor="admin-reset-password">Temporary password</label><input id="admin-reset-password" type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} /></div>
                    <div className="field"><label htmlFor="admin-reset-confirm">Confirm password</label><input id="admin-reset-confirm" type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={resetPasswordConfirmation} onChange={(event) => setResetPasswordConfirmation(event.target.value)} /></div>
                    <div className="filters-actions"><button className="btn btn-primary" disabled={resetBusy}>{resetBusy ? 'Resetting…' : 'Reset password'}</button><button type="button" className="btn btn-ghost" disabled={resetBusy} onClick={() => { setPasswordTarget(null); setResetPassword(''); setResetPasswordConfirmation(''); }}>Cancel</button></div>
                  </form>
                )}
                {users.length > 0 && (
                  <div className="table-wrap">
                    <table className="table">
                      <thead><tr><th>Account</th><th>Role</th><th>Status</th><th>Groups</th><th><span className="sr-only">Actions</span></th></tr></thead>
                      <tbody>
                        {users.map((account) => {
                          const expired = !!account.expires_at && new Date(account.expires_at).getTime() <= Date.now();
                          return (
                          <tr key={account.id}>
                            <td><b>{account.username}</b><div className="account-email-control"><input aria-label={`Work email for ${account.username}`} type="email" maxLength={320} value={emailDrafts[account.id] || ''} onChange={(e) => setEmailDrafts((current) => ({ ...current, [account.id]: e.target.value }))} /><button type="button" className="btn btn-ghost btn-sm" disabled={(emailDrafts[account.id] || '').trim() === (account.email || '')} onClick={() => saveAccountEmail(account)}>Save email</button></div></td>
                            <td>
                              <div className="account-role-control"><select aria-label={`Role for ${account.username}`} value={roleDrafts[account.id] || account.role} disabled={account.username === currentUsername || savingRoleId !== null} onChange={(e) => setRoleDrafts((current) => ({ ...current, [account.id]: e.target.value }))}><option value="employee">Employee</option><option value="manager">Manager</option><option value="admin">Administrator</option></select>{roleDrafts[account.id] !== account.role && <button type="button" className="btn btn-ghost btn-sm" disabled={account.username === currentUsername || savingRoleId !== null} onClick={() => saveAccountRole(account)}>{savingRoleId === account.id ? 'Saving…' : 'Save'}</button>}</div>
                              {account.temporary_role && <div className="account-expiry-control"><small className="muted">Temporary {account.temporary_role} access · {account.expires_at ? new Date(account.expires_at).toLocaleString() : 'expiry missing'}</small><input aria-label={`New access expiry for ${account.username}`} type="datetime-local" value={expiryDrafts[account.id] || ''} onChange={(e) => setExpiryDrafts((current) => ({ ...current, [account.id]: e.target.value }))} /><button type="button" className="btn btn-ghost btn-sm" disabled={savingExpiryId !== null || !expiryDrafts[account.id] || expiryDrafts[account.id] === toLocalDateTime(account.expires_at)} onClick={() => saveAccountExpiry(account)}>{savingExpiryId === account.id ? 'Saving…' : 'Update expiry'}</button></div>}
                            </td>
                            <td><span className={'tag ' + (account.active ? 'tag-ok' : 'tag-muted')}>{account.active ? 'Active' : expired ? 'Expired' : 'Inactive'}</span></td>
                            <td className="cell-wrap">{account.groups.length ? account.groups.join(', ') : <span className="muted">No groups</span>}</td>
                            <td><div className="account-actions"><button type="button" className="btn btn-ghost btn-sm" disabled={account.username === currentUsername} aria-label={`Reset password for ${account.username}`} onClick={() => { setPasswordTarget(account); setResetPassword(''); setResetPasswordConfirmation(''); }}>Reset password</button><button type="button" className="btn btn-ghost btn-sm" disabled={(account.active && account.username === currentUsername) || (expired && !account.active)} aria-label={`${account.active ? 'Deactivate' : 'Reactivate'} ${account.username}`} onClick={() => changeAccountStatus(account)}>{account.active ? 'Deactivate' : 'Reactivate'}</button>{workspaceType === 'COMPANY' && !account.active && account.username !== currentUsername && <button type="button" className="btn btn-ghost btn-sm" disabled={deletingUserId !== null} aria-label={`Delete account ${account.username}`} onClick={() => deleteAccount(account)}>{deletingUserId === account.id ? 'Deleting…' : 'Delete account'}</button>}</div></td>
                          </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="admin-section">
                <header className="admin-section-head">
                  <div>
                    <h2>Folder access</h2>
                    <p>Grant or block a group or account on a specific folder. Folder managers can add contributors.</p>
                  </div>
                </header>
                <div className="field" style={{ maxWidth: 420 }}>
                  <label htmlFor="managed-folder">Manage sharing</label>
                  <select id="managed-folder" value={selectedFolder} onChange={(e) => { setSelectedFolder(e.target.value); loadRules(e.target.value); }}><option value="">Choose a folder</option>{folders.map((folder) => <option key={folder.id} value={folder.id}>{folderPath(folder)}</option>)}</select>
                </div>
                {selectedFolder && (
                  <>
                    <form className="filters" onSubmit={addRule}>
                      <div className="field"><label htmlFor="principal-type">Share with</label><select id="principal-type" value={principalType} onChange={(e) => { setPrincipalType(e.target.value as 'user' | 'group'); setPrincipalId(''); }}><option value="group">Group</option><option value="user">Account</option></select></div>
                      <div className="field"><label htmlFor="principal">{principalType === 'group' ? 'Group' : 'Account'}</label><select id="principal" required value={principalId} onChange={(e) => setPrincipalId(e.target.value)}><option value="">Choose</option>{(principalType === 'group' ? groups : users).map((item) => <option key={item.id} value={item.id}>{principalType === 'group' ? item.name : item.username}</option>)}</select></div>
                      <div className="field"><label htmlFor="access-level">Access</label><select id="access-level" value={accessLevel} onChange={(e) => setAccessLevel(e.target.value)}><option value="viewer">Viewer</option><option value="contributor">Contributor</option><option value="manager">Folder manager</option></select></div>
                      <div className="field"><label htmlFor="access-effect">Rule</label><select id="access-effect" value={accessEffect} onChange={(e) => setAccessEffect(e.target.value as 'allow' | 'deny')}><option value="allow">Grant access</option><option value="deny">Block access</option></select></div>
                      <div className="filters-actions"><button className="btn btn-primary">Save rule</button></div>
                    </form>
                    {rules.length > 0 ? (
                      <div className="table-wrap">
                        <table className="table">
                          <thead><tr><th>Person or group</th><th>Access</th><th><span className="sr-only">Actions</span></th></tr></thead>
                          <tbody>
                            {rules.map((rule) => (
                              <tr key={rule.id}>
                                <td>{rule.user || rule.group || 'Unknown'}{rule.user ? ' (account)' : ' (group)'}</td>
                                <td>{rule.effect === 'deny' ? 'Blocked' : rule.access_level}</td>
                                <td className="cell-end"><button className="btn btn-ghost btn-sm" onClick={() => removeRule(rule.id)}>Remove</button></td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="empty">No direct sharing rules. This folder is visible only through inherited access and administrator access.</p>
                    )}
                  </>
                )}
              </section>
            </>
          )}
        </section>
      )}
    </div>
  );
}
