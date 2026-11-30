// Primary workspace navigation, current account identity, and sign-out action.
import { useEffect, useRef } from 'react';
import type { Tab, User } from '../api';
import { Icon, type IconName } from '../icons';
import { BrandMark } from './BrandMark';

type Props = {
  tab: Tab;
  navItems: Tab[];
  onNav: (t: Tab) => void;
  user: User | null;
  onSignOut: () => void;
  open: boolean;
  onClose: () => void;
  onOpenMore: () => void;
  chatUnreadCount: number;
};

const LABELS: Record<Tab, string> = {
  Ask: 'Ask',
  Documents: 'Documents',
  Chat: 'Chat',
  Security: 'Security',
  Firewall: 'Firewall',
  Assistant: 'Assistant',
  Settings: 'Settings',
  Admin: 'Admin',
};

const TAB_ICONS: Record<Tab, IconName> = {
  Ask: 'Ask',
  Documents: 'Documents',
  Chat: 'Chat',
  Security: 'Shield',
  Firewall: 'Flame',
  Assistant: 'Assistant',
  Settings: 'Settings',
  Admin: 'Admin',
};

export function Sidebar({ tab, navItems, onNav, user, onSignOut, open, onClose, onOpenMore, chatUnreadCount }: Props) {
  const groups: { label: string; items: Tab[] }[] = [
    { label: 'Workspace', items: ['Ask', 'Documents', 'Chat', 'Security', 'Firewall'] },
    { label: 'Tools', items: ['Assistant'] },
    { label: 'Account', items: ['Settings', 'Admin'] },
  ];

  const asideRef = useRef<HTMLElement | null>(null);
  const closeRef = useRef<HTMLButtonElement | null>(null);
  const restoreRef = useRef<HTMLElement | null>(null);

  // The drawer covers the page, so focus moves into it and stays there until it closes.
  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement;
    restoreRef.current = previous instanceof HTMLElement && previous !== document.body ? previous : null;
    closeRef.current?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Tab') return;
      const root = asideRef.current;
      if (!root) return;
      const focusable = Array.from(
        root.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((element) => element.getClientRects().length > 0);
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const current = document.activeElement;
      if (event.shiftKey && (current === first || !root.contains(current))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (current === last || !root.contains(current))) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      const target = restoreRef.current?.isConnected ? restoreRef.current : document.querySelector<HTMLElement>('.topbar-menu');
      target?.focus();
    };
  }, [open]);

  const renderItem = (item: Tab) => (
    <button
      key={item}
      className={'nav-item' + (tab === item ? ' is-active' : '')}
      aria-current={tab === item ? 'page' : undefined}
      onClick={() => onNav(item)}
    >
      <Icon name={TAB_ICONS[item]} size={18} solid={tab === item} />
      <span className="nav-label">{LABELS[item]}</span>
      {item === 'Chat' && chatUnreadCount > 0 && <span className="unread-badge" aria-label={`Chat, ${chatUnreadCount} unread messages`}>{chatUnreadCount > 99 ? '99+' : chatUnreadCount}</span>}
      {item === 'Ask' && <kbd aria-hidden="true">/</kbd>}
    </button>
  );

  const mobileItems = navItems.filter((item) => ['Ask', 'Documents', 'Chat', 'Security', 'Assistant'].includes(item));

  return (
    <>
      <aside id="primary-sidebar" className={'sidebar' + (open ? ' is-open' : '')} ref={asideRef}>
        <div className="sidebar-head">
          <div className="brand">
            <BrandMark size={32} />
            <div className="brand-text">
              <span className="brand-name">CyberShadow</span>
              <span className="brand-sub">Private knowledge manual</span>
            </div>
          </div>
          <button className="icon-btn sidebar-close" onClick={onClose} aria-label="Close navigation" ref={closeRef}>
            <Icon name="Close" size={16} />
          </button>
        </div>

        <nav className="sidebar-section desktop-nav" aria-label="Main navigation">
          {groups.map((group) => {
            const items = group.items.filter((item) => navItems.includes(item));
            return items.length ? (
              <div className="nav-group" key={group.label}>
                <p className="nav-group-label">{group.label}</p>
                <div className="nav-group-items">{items.map(renderItem)}</div>
              </div>
            ) : null;
          })}
        </nav>

        <div className="sidebar-foot">
          <div className="user-row">
            <button
              type="button"
              className="user-link"
              onClick={() => onNav('Settings')}
            >
              <span className="avatar" aria-hidden="true">
                {(user?.username || '?').charAt(0).toUpperCase()}
              </span>
              <span className="user-text">
                <b title={user?.username}>{user?.username || '—'}</b>
                <small aria-hidden="true">{user?.role || ''}</small>
              </span>
              <span className="sr-only">Open settings</span>
            </button>
            <button className="icon-btn" onClick={onSignOut} title="Sign out" aria-label="Sign out">
              <Icon name="Out" size={16} />
            </button>
          </div>
        </div>
      </aside>
      <nav className="mobile-nav" aria-label="Quick navigation">
        {mobileItems.map((item) => (
          <button
            key={item}
            className={'mobile-nav-item' + (tab === item ? ' is-active' : '')}
            aria-current={tab === item ? 'page' : undefined}
            onClick={() => onNav(item)}
          >
            <Icon name={TAB_ICONS[item]} size={18} solid={tab === item} />
            <span>{LABELS[item]}</span>
            {item === 'Chat' && chatUnreadCount > 0 && <span className="unread-badge" aria-label={`${chatUnreadCount} unread messages`}>{chatUnreadCount > 99 ? '99+' : chatUnreadCount}</span>}
          </button>
        ))}
        <button
          className={'mobile-nav-item' + (open ? ' is-active' : '')}
          aria-label="More navigation"
          aria-expanded={open}
          aria-controls="primary-sidebar"
          onClick={open ? onClose : onOpenMore}
        >
          <Icon name="Menu" size={16} />
          <span>More</span>
        </button>
      </nav>
      {open && <div className="scrim" onClick={onClose} aria-hidden="true" />}
    </>
  );
}
