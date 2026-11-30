// Main signed-in workspace shell: restores the session, loads shared data, and routes between work areas.
import { useEffect, useRef, useState } from 'react';
import {
  API,
  call,
  loadAllDocuments,
  loadSecurityStatus,
  type Doc,
  type Tab,
  type User,
  type ViewerTarget,
} from './api';
import { Icon, type IconName } from './icons';
import { useAsk } from './useAsk';
import { Login } from './components/Login';
import { Sidebar } from './components/Sidebar';
import { AskView } from './components/AskView';
import { Assistant } from './components/Assistant';
import { DocumentsView } from './components/DocumentsView';
import { DocumentViewer } from './components/DocumentViewer';
import { SettingsView } from './components/SettingsView';
import { AdminView } from './components/AdminView';
import { ChatView } from './components/ChatView';
import { CommandPalette } from './components/CommandPalette';
import { SecurityView } from './components/SecurityView';
import { FirewallView } from './components/FirewallView';
import { TemporaryWatermark } from './components/TemporaryWatermark';
import { useSpotlight } from './useSpotlight';
import type { SecurityStatus } from './securityTypes';
import { dismissCompanyGettingStarted, isCompanyGettingStartedDismissed } from './company-onboarding.mjs';
import { collectChatNotificationCandidates } from './chat-notifications.mjs';

const TITLES: Record<Tab, string> = {
  Ask: 'Ask',
  Chat: 'Chat',
  Assistant: 'Assistant',
  Documents: 'Documents',
  Security: 'Security',
  Firewall: 'Firewall',
  Settings: 'Settings',
  Admin: 'Admin',
};

function loadErrorMessage(reason: unknown): string {
  const detail = reason instanceof Error ? reason.message : typeof reason === 'string' ? reason : '';
  if (!detail || /failed to fetch|network ?error|load failed|fetch failed/i.test(detail)) {
    return 'CyberShadow could not reach its server. Check that the service is running, then retry.';
  }
  return `CyberShadow could not load its workspace data: ${detail.replace(/\.$/, '')}. Retry, or ask an administrator to check the server logs.`;
}

const TAB_ICONS: Record<Tab, IconName> = {
  Ask: 'Ask',
  Chat: 'Chat',
  Assistant: 'Assistant',
  Documents: 'Documents',
  Security: 'Shield',
  Firewall: 'Flame',
  Settings: 'Settings',
  Admin: 'Admin',
};

export default function App() {
  const [signedIn, setSignedIn] = useState(false);
  const [checking, setChecking] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [status, setStatus] = useState<any>(null);
  const [ai, setAi] = useState<any>(null);
  const [docs, setDocs] = useState<Doc[]>([]);
  const [securityStatus, setSecurityStatus] = useState<SecurityStatus | null>(null);
  const [loadError, setLoadError] = useState('');
  const [tab, setTab] = useState<Tab>('Ask');
  const [query, setQuery] = useState('');
  const [viewer, setViewer] = useState<ViewerTarget | null>(null);
  const [navOpen, setNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [uploadRequested, setUploadRequested] = useState(false);
  const [darkTheme, setDarkTheme] = useState(() => document.documentElement.dataset.theme === 'dark');
  const [temporarySessionHidden, setTemporarySessionHidden] = useState(false);
  const [companyGettingStartedOpen, setCompanyGettingStartedOpen] = useState(false);
  const [chatUnreadCount, setChatUnreadCount] = useState(0);
  const [chatNotificationsEnabled, setChatNotificationsEnabled] = useState(false);
  const [pendingChatRoomKey, setPendingChatRoomKey] = useState<string | null>(null);
  const chatNotificationCursors = useRef(new Map<string, number>());
  useSpotlight();

  useEffect(() => {
    if (!signedIn || status?.workspace_type !== 'COMPANY' || !user?.id) {
      setCompanyGettingStartedOpen(false);
      return;
    }
    setCompanyGettingStartedOpen(!isCompanyGettingStartedDismissed(API || window.location.origin, user.id));
  }, [signedIn, status?.workspace_type, user?.id]);

  useEffect(() => {
    if (!signedIn || status?.workspace_type !== 'COMPANY' || !user?.id) {
      setChatUnreadCount(0);
      setChatNotificationsEnabled(false);
      return;
    }
    let stored = false;
    try {
      stored = localStorage.getItem(`cybershadow-chat-notifications:${API || window.location.origin}:${user.id}`) === 'on';
    } catch { /* Notifications remain off when local preferences cannot be read. */ }
    setChatNotificationsEnabled(stored);
    chatNotificationCursors.current.clear();
    void window.cybershadowDesktop?.setChatNotificationsEnabled(stored).catch(() => {});
  }, [signedIn, status?.workspace_type, user?.id]);

  const changeChatNotifications = async (enabled: boolean) => {
    if (enabled) {
      if (!('Notification' in window)) throw new Error('Windows notifications are unavailable in this app.');
      const permission = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
      if (permission !== 'granted') throw new Error('Allow CyberShadow notifications in Windows settings, then try again.');
    }
    const key = `cybershadow-chat-notifications:${API || window.location.origin}:${user?.id}`;
    try {
      if (enabled) localStorage.setItem(key, 'on'); else localStorage.removeItem(key);
    } catch {
      throw new Error('CyberShadow could not save this computer’s notification setting.');
    }
    setChatNotificationsEnabled(enabled);
    chatNotificationCursors.current.clear();
    await window.cybershadowDesktop?.setChatNotificationsEnabled(enabled);
  };

  useEffect(() => {
    if (!signedIn || status?.workspace_type !== 'COMPANY') {
      chatNotificationCursors.current.clear();
      return;
    }
    if (!chatNotificationsEnabled) chatNotificationCursors.current.clear();
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    let loading = false;
    const refresh = async () => {
      if (cancelled || loading) return;
      loading = true;
      try {
        const result: any = await call('/api/v1/chats/unread');
        if (!cancelled) {
          setChatUnreadCount(Math.max(0, Number(result.unread_count) || 0));
          const candidates = chatNotificationsEnabled
            ? collectChatNotificationCandidates(Array.isArray(result.chats) ? result.chats : [], chatNotificationCursors.current)
            : [];
          if (chatNotificationsEnabled && (!document.hasFocus() || document.visibilityState !== 'visible') && 'Notification' in window && Notification.permission === 'granted') {
            for (const candidate of candidates) {
              const notification = new Notification('New Company chat message', {
                body: `${candidate.sender} · ${candidate.room}`,
                tag: `cybershadow-chat-${candidate.key}`,
                renotify: false,
              });
              notification.onclick = () => {
                setPendingChatRoomKey(candidate.key);
                setTab('Chat');
                void window.cybershadowDesktop?.focusChatRoom(candidate.key);
                notification.close();
              };
            }
          }
        }
      } catch (error: any) {
        if (!cancelled && error?.status === 503) setChatUnreadCount(0);
      } finally {
        loading = false;
        if (!cancelled) timer = setTimeout(refresh, 5000);
      }
    };
    const onVisible = () => { clearTimeout(timer); void refresh(); };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);
    void refresh();
    return () => {
      cancelled = true;
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
    };
  }, [signedIn, status?.workspace_type, chatNotificationsEnabled]);

  useEffect(() => {
    if (!user?.temporary_role) {
      setTemporarySessionHidden(false);
      return;
    }
    const hide = () => setTemporarySessionHidden(true);
    const syncVisibility = () => setTemporarySessionHidden(document.visibilityState !== 'visible' || !document.hasFocus());
    window.addEventListener('blur', hide);
    window.addEventListener('focus', syncVisibility);
    document.addEventListener('visibilitychange', syncVisibility);
    syncVisibility();
    return () => {
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', syncVisibility);
      document.removeEventListener('visibilitychange', syncVisibility);
    };
  }, [user?.id, user?.temporary_role]);

  const go = (view: Tab) => {
    setTab(view);
    setNavOpen(false);
  };

  useEffect(() => {
    const theme = darkTheme ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme;
    document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', theme);
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', darkTheme ? '#0a0c0b' : '#e9ebe6');
    try {
      localStorage.setItem('cybershadow-theme', theme);
    } catch {
      // The selected theme still applies for this session if storage is unavailable.
    }
  }, [darkTheme]);

  const ownKey = !!(ai?.enabled && ai?.setting?.active);
  const generationMode = ownKey
    ? `${ai.setting.provider_label}:${ai.setting.model} (your API key)`
    : status
      ? `${status.llm.provider}:${status.llm.model}`
      : '';
  const ask = useAsk(generationMode, user?.id);
  // Non-admins need at least one readable record or document. Administrators keep the tab
  // regardless of status so a transient request failure never removes a permitted workspace.
  const securityReady = user?.role === 'admin' ||
    (!!securityStatus &&
      (securityStatus.assets > 0 || securityStatus.documents > 0 || securityStatus.findings_total > 0));

  // A role or scope change can remove the last readable security record while the tab is open.
  useEffect(() => {
    if (tab === 'Security' && !securityReady) setTab('Ask');
  }, [tab, securityReady]);

  // Firewall telemetry is global, so a role change must close the administrator-only tab immediately.
  useEffect(() => {
    if (tab === 'Firewall' && user?.role !== 'admin') setTab('Ask');
  }, [tab, user?.role]);

  const signOut = async () => {
    ask.abort();
    ask.reset();
    ask.clearRecents();
    localStorage.removeItem('agent_last_run'); // proposals persisted by older builds must not outlive the session
    try {
      await call('/api/v1/auth/logout', { method: 'POST' });
    } catch {
      // the cookie may already be gone; the UI signs out either way
    }
    setSignedIn(false);
    setUser(null);
    setChatUnreadCount(0);
    setDocs([]);
    setSecurityStatus(null);
    setTab('Ask');
    setPaletteOpen(false);
  };

  const load = async () => {
    try {
      setUser(await call('/api/v1/auth/me'));
      setSignedIn(true);
    } catch (e: any) {
      if (e?.status === 401) setSignedIn(false);
      else setLoadError(loadErrorMessage(e));
      setChecking(false);
      return;
    }
    const [st, aiRes, docList, secStatus] = await Promise.allSettled([
      call('/api/v1/system/status'),
      call('/api/v1/me/ai'),
      loadAllDocuments(),
      loadSecurityStatus(),
    ]);
    setLoadError('');
    setStatus(st.status === 'fulfilled' ? st.value : null);
    setAi(aiRes.status === 'fulfilled' ? aiRes.value : null);
    setSecurityStatus(secStatus.status === 'fulfilled' ? secStatus.value : null);
    if (docList.status === 'rejected') setLoadError(loadErrorMessage(docList.reason));
    else setDocs(docList.value);
    setChecking(false);
  };

  const refreshSecurityStatus = async () => {
    setSecurityStatus(await loadSecurityStatus());
  };

  useEffect(() => {
    load();
  }, []);

  // "/" or Ctrl+K jumps to the question box from anywhere.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const shortcut = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'p';
      if (shortcut && signedIn && !viewer) {
        e.preventDefault();
        setPaletteOpen(true);
        return;
      }
      if (e.key === 'Escape' && paletteOpen) {
        setPaletteOpen(false);
        return;
      }
      if (e.key === 'Escape' && navOpen) {
        setNavOpen(false);
        return;
      }
      if (!signedIn || viewer) return;
      const t = e.target as HTMLElement | null;
      const typing =
        !!t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
      const jump = e.key === '/' || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k');
      if (jump && !typing && !e.altKey) {
        e.preventDefault();
        const target = tab === 'Security' ? 'security-ask-input' : 'ask-input';
        if (tab !== 'Security') setTab('Ask');
        setTimeout(() => document.getElementById(target)?.focus(), 40);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [signedIn, viewer, navOpen, paletteOpen, tab]);

  if (checking) return <div className="boot" aria-busy="true" />;

  if (!signedIn)
    return (
      <Login
        onLogin={() => {
          setChecking(true);
          load();
        }}
      />
    );

  const navItems: Tab[] = [
    'Ask',
    'Documents',
    'Chat',
    ...(securityReady ? (['Security'] as Tab[]) : []),
    ...(user?.role === 'admin' ? (['Firewall'] as Tab[]) : []),
    'Assistant',
    'Settings',
    ...(user?.role === 'admin' ? (['Admin'] as Tab[]) : []),
  ];

  const rolesFor = (id: number) => docs.find((d) => d.id === id)?.allowed_roles || '';

  const tagline = status
    ? [
        status.workspace_type === 'COMPANY' ? 'Company workspace' : 'Personal workspace',
        status.mode === 'LOCAL' ? 'Local mode' : `${String(status.mode).replace('_', ' ')} deployment`,
        status.external_ai_enabled ? 'Cloud AI' : null,
        status.web_access_enabled ? 'Web search and reading' : null,
      ].filter(Boolean).join(' · ')
    : 'Deployment status unavailable';
  const modeLabel = !status
    ? 'Offline'
    : status.workspace_type === 'COMPANY' ? 'Company' : 'Personal';

  return (
    <div className={'app' + (user?.temporary_role ? ' temporary-access-session' : '')} data-tab={tab.toLowerCase()}>
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <div className="shell">
        <Sidebar
          tab={tab}
          navItems={navItems}
          onNav={go}
          user={user}
          onSignOut={signOut}
          open={navOpen}
          onClose={() => setNavOpen(false)}
          onOpenMore={() => setNavOpen(true)}
          chatUnreadCount={chatUnreadCount}
        />

        <div className="main">
          <header className="topbar">
            <button
              type="button"
              className="topbar-menu icon-btn"
              onClick={() => setNavOpen(true)}
              aria-label="Open navigation"
              aria-expanded={navOpen}
              aria-controls="primary-sidebar"
            >
              <Icon name="Menu" size={18} />
            </button>
            <button
              type="button"
              className="command-center"
              onClick={() => setPaletteOpen(true)}
              aria-keyshortcuts="Control+P"
              aria-label="Search the manual Ctrl P"
            >
              <Icon name="Search" size={14} />
              <span>Search the manual</span>{' '}
              <kbd aria-hidden="true">Ctrl P</kbd>
            </button>
            <div className="topbar-actions">
              <button
                type="button"
                className="icon-btn theme-toggle"
                aria-label={darkTheme ? 'Switch to light theme' : 'Switch to dark theme'}
                aria-pressed={darkTheme}
                title={darkTheme ? 'Switch to light theme' : 'Switch to dark theme'}
                onClick={() => setDarkTheme((current) => !current)}
              >
                <Icon name={darkTheme ? 'Sun' : 'Moon'} size={16} />
              </button>
              <span
                className={'mode-pill' + (status && (!status.local_enforced || status.web_access_enabled) ? ' is-warn' : '')}
                title={tagline}
              >
                <span
                  className={
                    'dot ' +
                    (!status ? 'dot-bad' : status.external_ai_enabled || status.web_access_enabled ? 'dot-warn' : 'dot-ok')
                  }
                />
                <span className="mode-text">{modeLabel}</span>
              </span>
            </div>
          </header>

          <main
            className={'content' + (user?.temporary_role ? ' temporary-read-only' : '')}
            id="main-content"
            tabIndex={-1}
            onCopy={user?.temporary_role ? (event) => event.preventDefault() : undefined}
            onCut={user?.temporary_role ? (event) => event.preventDefault() : undefined}
            onContextMenu={user?.temporary_role ? (event) => event.preventDefault() : undefined}
            onDragStart={user?.temporary_role ? (event) => event.preventDefault() : undefined}
            onKeyDownCapture={user?.temporary_role ? (event) => {
              if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'p') event.preventDefault();
            } : undefined}
          >
            {!!user?.temporary_role && <p className="temporary-access-notice" role="status">Temporary access for {user.username}: file and assistant text is watermarked; app copy, download and print controls are disabled. Operating-system screenshots and direct API access cannot be fully blocked.</p>}
            {loadError && (
              <div className="alert alert-error" role="alert">
                <span>{loadError}</span>
                <button className="btn btn-ghost btn-sm" onClick={load}>
                  <Icon name="Refresh" size={14} />
                  Retry
                </button>
              </div>
            )}

            {tab === 'Ask' && (
              <AskView
                ask={ask}
                query={query}
                setQuery={setQuery}
                ownKey={ownKey}
                providerLabel={ai?.setting?.provider_label}
                webEnabled={!!status?.web_access_enabled}
                externalAiEnabled={!!status?.external_ai_enabled}
                deploymentMode={String(status?.mode ?? '')}
                workspaceType={status?.workspace_type ?? ''}
                docs={docs}
                docCount={docs.length}
                docsUnavailable={!!loadError}
                isAdmin={user?.role === 'admin'}
                companyGettingStartedOpen={companyGettingStartedOpen && status?.workspace_type === 'COMPANY'}
                onShowCompanyGettingStarted={() => setCompanyGettingStartedOpen(true)}
                onDismissCompanyGettingStarted={() => {
                  if (user?.id) dismissCompanyGettingStarted(API || window.location.origin, user.id);
                  setCompanyGettingStartedOpen(false);
                }}
                onOpenDoc={setViewer}
                onOpenFiles={() => {
                  go('Documents');
                  setUploadRequested(user?.role === 'admin');
                }}
                rolesFor={rolesFor}
              />
            )}
            {tab === 'Assistant' && <Assistant onOpenDoc={setViewer} restrictDownloads={!!user?.temporary_role} />}
            {tab === 'Chat' && <ChatView docs={docs} currentUsername={user?.username ?? ''} onOpenDoc={setViewer} requestedRoomKey={pendingChatRoomKey} onRoomRequestHandled={() => setPendingChatRoomKey(null)} />}
            {tab === 'Security' && securityStatus && securityReady && (
              <SecurityView
                status={securityStatus}
                isAdmin={user?.role === 'admin'}
                onRefreshStatus={refreshSecurityStatus}
                onOpenDoc={setViewer}
              />
            )}
            {tab === 'Firewall' && user?.role === 'admin' && <FirewallView />}
            {tab === 'Documents' && (
              <DocumentsView
                user={user}
                docs={docs}
                setDocs={setDocs}
                reload={load}
                openUpload={uploadRequested}
                onUploadOpened={() => setUploadRequested(false)}
                onOpenDoc={setViewer}
              />
            )}
            {tab === 'Settings' && <SettingsView ai={ai} status={status} reload={load} isAdmin={user?.role === 'admin'} notificationsEnabled={chatNotificationsEnabled} onNotificationsChange={changeChatNotifications} />}
            {tab === 'Admin' && <AdminView
              currentUsername={user?.username ?? ''}
              workspaceType={status?.workspace_type ?? 'PERSONAL'}
              onOpenDocuments={() => { go('Documents'); setUploadRequested(true); }}
            />}
          </main>
        </div>
      </div>

      {paletteOpen && (
        <CommandPalette
          onClose={() => setPaletteOpen(false)}
          commands={[
            ...navItems.map((view) => ({
              id: `view-${view.toLowerCase()}`,
              label: `Go to ${TITLES[view]}`,
              hint: 'Workspace',
              icon: TAB_ICONS[view],
              run: () => go(view),
            })),
            {
              id: 'toggle-theme',
              label: `Switch to ${darkTheme ? 'light' : 'dark'} theme`,
              hint: 'Appearance',
              icon: 'Sun' as const,
              run: () => setDarkTheme((current) => !current),
            },
          ]}
        />
      )}
      {viewer && <DocumentViewer target={viewer} onClose={() => setViewer(null)} restricted={!!user?.temporary_role} username={user?.username} />}
      {!!user?.temporary_role && <TemporaryWatermark username={user.username} />}
      {temporarySessionHidden && (
        <div className="temporary-screen-shield" role="status">
          <strong>Temporary session hidden</strong>
          <span>Return to this window to continue viewing company information.</span>
        </div>
      )}
    </div>
  );
}
