// Shared conversation list, message history, and chat composer.
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { call, type Doc, type ViewerTarget } from '../api';
import { Icon } from '../icons';

type ChatRoom = { id: number; kind: 'group' | 'direct'; name: string; unread_count: number };
type ChatPerson = { id: number; username: string };
const roomKey = (room: ChatRoom) => `${room.kind}:${room.id}`;
type ChatMessage = {
  id: number;
  sender: string;
  body: string;
  sent_at: string;
  document: { id: number; filename: string } | null;
  edited_at: string | null;
  deleted: boolean;
  is_own: boolean;
};
type ChatHistoryPage = { messages: ChatMessage[]; has_more: boolean };

function mergeMessages(current: ChatMessage[], incoming: ChatMessage[]): ChatMessage[] {
  const byId = new Map(current.map((message) => [message.id, message]));
  for (const message of incoming) byId.set(message.id, message);
  return [...byId.values()].sort((first, second) => first.id - second.id);
}

type Props = {
  docs: Doc[];
  currentUsername: string;
  onOpenDoc: (target: ViewerTarget) => void;
  requestedRoomKey?: string | null;
  onRoomRequestHandled?: () => void;
};

export function ChatView({ docs, currentUsername, onOpenDoc, requestedRoomKey, onRoomRequestHandled }: Props) {
  const [rooms, setRooms] = useState<ChatRoom[]>([]);
  const [activeKey, setActiveKey] = useState<string | null>(null);
  const [people, setPeople] = useState<ChatPerson[]>([]);
  const [contactId, setContactId] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [hasOlder, setHasOlder] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [body, setBody] = useState('');
  const [editingMessageId, setEditingMessageId] = useState<number | null>(null);
  const [editDraft, setEditDraft] = useState('');
  const [documentId, setDocumentId] = useState('');
  const [error, setError] = useState('');
  const [encryptionReady, setEncryptionReady] = useState(false);
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [starting, setStarting] = useState(false);
  const [unavailable, setUnavailable] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);
  const stickToBottomRef = useRef(true);
  const readThroughRef = useRef(new Map<string, number>());
  const activeKeyRef = useRef(activeKey);
  const historyInitializedRef = useRef(false);
  const loadingOlderRef = useRef<string | null>(null);
  const pendingScrollHeightRef = useRef<number | null>(null);

  const active = rooms.find((room) => roomKey(room) === activeKey);
  activeKeyRef.current = activeKey;

  useEffect(() => {
    if (!requestedRoomKey || loading) return;
    if (rooms.some((room) => roomKey(room) === requestedRoomKey)) setActiveKey(requestedRoomKey);
    onRoomRequestHandled?.();
  }, [requestedRoomKey, loading, rooms, onRoomRequestHandled]);

  useEffect(() => {
    let cancelled = false;
    Promise.all([call('/api/v1/chats'), call('/api/v1/chats/people')])
      .then(([roomResult, peopleResult]: any[]) => {
        if (cancelled) return;
        const next: ChatRoom[] = roomResult.chats;
        setRooms(next);
        setPeople(peopleResult.people);
        setActiveKey((current) => current ?? (next[0] ? roomKey(next[0]) : null));
        setEncryptionReady(true);
        setError('');
      })
      .catch((e: any) => {
        if (cancelled) return;
        if (e?.status === 503) setUnavailable(true);
        else setError(e.message || 'Could not load chats.');
      })
      .finally(() => !cancelled && setLoading(false));
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const refresh = async () => {
      try {
        const result: any = await call('/api/v1/chats');
        if (!cancelled) setRooms(result.chats);
      } catch { /* Message polling reports access loss; transient count failures keep the last value. */ }
      if (!cancelled) timer = setTimeout(refresh, 5000);
    };
    timer = setTimeout(refresh, 5000);
    return () => { cancelled = true; clearTimeout(timer); };
  }, []);

  useEffect(() => {
    if (!active) {
      historyInitializedRef.current = false;
      pendingScrollHeightRef.current = null;
      setHasOlder(false);
      setLoadingOlder(false);
      setMessages([]);
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const selected = active;
    stickToBottomRef.current = true;
    historyInitializedRef.current = false;
    loadingOlderRef.current = null;
    pendingScrollHeightRef.current = null;
    setHasOlder(false);
    setLoadingOlder(false);
    setMessages([]);
    setEditingMessageId(null);
    setEditDraft('');
    const poll = async () => {
      try {
        const base = selected.kind === 'direct' ? `/api/v1/chats/direct/${selected.id}/messages` : `/api/v1/chats/${selected.id}/messages`;
        const result: ChatHistoryPage = await call(`${base}?limit=100`);
        if (!cancelled) {
          setMessages((current) => mergeMessages(current, result.messages));
          if (!historyInitializedRef.current) {
            historyInitializedRef.current = true;
            setHasOlder(result.has_more);
          }
          setError('');
          const newest = result.messages.reduce((max: number, item: ChatMessage) => Math.max(max, item.id), 0);
          const key = roomKey(selected);
          if (newest && newest > (readThroughRef.current.get(key) || 0) && document.visibilityState === 'visible' && document.hasFocus()) {
            const readPath = selected.kind === 'direct' ? `/api/v1/chats/direct/${selected.id}/read` : `/api/v1/chats/${selected.id}/read`;
            await call(readPath, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ through_message_id: newest }) });
            readThroughRef.current.set(key, newest);
            setRooms((current) => current.map((room) => roomKey(room) === key ? { ...room, unread_count: 0 } : room));
          }
        }
      } catch (e: any) {
        if (!cancelled) {
          if (e?.status === 404) {
            setRooms((current) => current.filter((room) => roomKey(room) !== roomKey(selected)));
            setActiveKey((current) => (current === roomKey(selected) ? null : current));
          }
          setError(e.message || 'Could not refresh this chat.');
        }
      } finally {
        if (!cancelled) timer = setTimeout(poll, 3000);
      }
    };
    poll();
    return () => { cancelled = true; clearTimeout(timer); };
  }, [active?.id, active?.kind]);

  useLayoutEffect(() => {
    const node = listRef.current;
    if (!node) return;
    if (pendingScrollHeightRef.current !== null) {
      node.scrollTop += node.scrollHeight - pendingScrollHeightRef.current;
      pendingScrollHeightRef.current = null;
    } else if (stickToBottomRef.current) {
      node.scrollTop = node.scrollHeight;
    }
  }, [messages]);

  const loadOlderMessages = async () => {
    if (!active || !hasOlder || loadingOlderRef.current === roomKey(active) || messages.length === 0) return;
    const selected = active;
    const selectedKey = roomKey(selected);
    const oldestId = messages[0].id;
    const base = selected.kind === 'direct' ? `/api/v1/chats/direct/${selected.id}/messages` : `/api/v1/chats/${selected.id}/messages`;
    loadingOlderRef.current = selectedKey;
    setLoadingOlder(true);
    setError('');
    try {
      const result: ChatHistoryPage = await call(`${base}?before=${oldestId}&limit=100`);
      if (activeKeyRef.current !== selectedKey) return;
      pendingScrollHeightRef.current = listRef.current?.scrollHeight ?? 0;
      setMessages((current) => mergeMessages(current, result.messages));
      setHasOlder(result.has_more);
    } catch (e: any) {
      if (activeKeyRef.current !== selectedKey) return;
      if (e?.status === 404) {
        setRooms((current) => current.filter((room) => roomKey(room) !== selectedKey));
        setActiveKey((current) => current === selectedKey ? null : current);
      }
      setError(e.message || 'Could not load older messages.');
    } finally {
      if (loadingOlderRef.current === selectedKey) loadingOlderRef.current = null;
      if (activeKeyRef.current === selectedKey) setLoadingOlder(false);
    }
  };

  const submitMessage = async () => {
    if (!active || sending || (!body.trim() && !documentId)) return;
    setSending(true);
    setError('');
    try {
      const path = active.kind === 'direct' ? `/api/v1/chats/direct/${active.id}/messages` : `/api/v1/chats/${active.id}/messages`;
      const message: ChatMessage = await call(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ body, document_id: documentId ? Number(documentId) : null }),
      });
      stickToBottomRef.current = true;
      setMessages((current) => current.some((item) => item.id === message.id) ? current : [...current, message]);
      setBody('');
      setDocumentId('');
    } catch (e: any) {
      setError(e.message || 'Message could not be sent.');
    } finally {
      setSending(false);
    }
  };

  const saveEdit = async () => {
    if (!active || editingMessageId === null || !editDraft.trim()) return;
    const selectedKey = roomKey(active);
    setError('');
    const base = active.kind === 'direct' ? `/api/v1/chats/direct/${active.id}/messages` : `/api/v1/chats/${active.id}/messages`;
    try {
      const updated: ChatMessage = await call(`${base}/${editingMessageId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ body: editDraft }),
      });
      if (activeKeyRef.current !== selectedKey) return;
      setMessages((current) => current.map((message) => message.id === updated.id ? updated : message));
      setEditingMessageId(null);
      setEditDraft('');
    } catch (e: any) {
      setError(e.message || 'Message could not be edited.');
    }
  };

  const deleteMessage = async (message: ChatMessage) => {
    if (!active || !window.confirm('Delete this message for everyone in this chat?')) return;
    const selectedKey = roomKey(active);
    setError('');
    const base = active.kind === 'direct' ? `/api/v1/chats/direct/${active.id}/messages` : `/api/v1/chats/${active.id}/messages`;
    try {
      const deleted: ChatMessage = await call(`${base}/${message.id}`, { method: 'DELETE' });
      if (activeKeyRef.current !== selectedKey) return;
      setMessages((current) => current.map((item) => item.id === deleted.id ? deleted : item));
      if (editingMessageId === message.id) {
        setEditingMessageId(null);
        setEditDraft('');
      }
    } catch (e: any) {
      setError(e.message || 'Message could not be deleted.');
    }
  };

  const send = (event: React.FormEvent) => {
    event.preventDefault();
    void submitMessage();
  };

  const startDirectChat = async () => {
    if (!contactId || starting) return;
    setStarting(true);
    setError('');
    try {
      const room: ChatRoom = await call('/api/v1/chats/direct', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_id: Number(contactId) }),
      });
      setRooms((current) => current.some((item) => roomKey(item) === roomKey(room)) ? current : [...current, room]);
      setActiveKey(roomKey(room));
      setContactId('');
    } catch (e: any) {
      setError(e.message || 'Could not start the direct chat.');
    } finally {
      setStarting(false);
    }
  };

  if (unavailable) {
    return (
      <div className="page chat-page">
        <header className="page-head">
          <div className="page-head-text">
            <h2 className="page-title">Chat</h2>
            <p className="page-lede">Group rooms and direct messages for people in this workspace.</p>
          </div>
        </header>
        <section className="chat-unavailable">
          <span className="chat-unavailable-icon" aria-hidden="true">
            <Icon name="Lock" size={20} />
          </span>
          <h2>Enable encrypted chat</h2>
          <p className="muted">Chat stays unavailable until both encryption layers are enabled for this deployment.</p>
          <ul className="chat-requirements">
            <li className="spotlight">
              <Icon name="Lock" size={17} />
              <span><b>Content encryption</b><small>Protects message text at rest.</small></span>
            </li>
            <li className="spotlight">
              <Icon name="Shield" size={17} />
              <span><b>Database encryption</b><small>Protects stored records and metadata.</small></span>
            </li>
          </ul>
          <p className="muted chat-admin-guidance">
            Ask an administrator to configure both encryption keys, follow the documented database conversion process
            if this deployment already has data, and restart the service. Then reload this page.
          </p>
          <ol className="chat-enable-steps" aria-label="How to enable encrypted chat">
            <li>
              <b>Configure both keys</b>
              <p>Set the content and database encryption keys in the deployment environment.</p>
            </li>
            <li>
              <b>Convert existing data</b>
              <p>If messages already exist, run the documented conversion before chat is enabled.</p>
            </li>
            <li>
              <b>Restart and reload</b>
              <p>Restart the service and reload this page. Rooms replace this notice.</p>
            </li>
          </ol>
        </section>
      </div>
    );
  }

  return (
    <div className="page chat-page">
      <header className="page-head">
        <div className="page-head-text">
          <h2 className="page-title">Chat</h2>
          <p className="page-lede">Group rooms follow membership. Direct chats are for people in a shared group.</p>
        </div>
        {encryptionReady && (
          <span className="tag tag-ok">
            <Icon name="Lock" size={13} /> Encrypted at rest
          </span>
        )}
      </header>

      {error && <div className="alert alert-error" role="alert">{error}</div>}

      {loading ? (
        <p className="chat-loading"><span className="spinner" aria-hidden="true" /> Checking encrypted chat…</p>
      ) : (
      <section className="chat-shell" aria-label="Chat">
        <aside className="chat-rooms">
          <p className="eyebrow-label">Your rooms</p>
          <div className="chat-start-direct">
            <label className="eyebrow-label" htmlFor="chat-contact">Direct chat</label>
            <div className="chat-start-row">
              <select id="chat-contact" value={contactId} onChange={(event) => setContactId(event.target.value)} disabled={starting || people.length === 0}>
                <option value="">Choose person</option>
                {people.map((person) => <option key={person.id} value={person.id}>{person.username}</option>)}
              </select>
              <button type="button" className="btn btn-ghost btn-sm" onClick={startDirectChat} disabled={!contactId || starting}>
                {starting ? 'Opening…' : 'Open'}
              </button>
            </div>
          </div>
          {loading ? (
            <p className="chat-loading"><span className="spinner" aria-hidden="true" /> Loading rooms…</p>
          ) : rooms.length === 0 ? (
            <p className="muted small">Join a group to see its room and members.</p>
          ) : rooms.map((room) => (
            <button
              key={roomKey(room)}
              className={'chat-room' + (roomKey(room) === activeKey ? ' is-active' : '')}
              aria-pressed={roomKey(room) === activeKey}
              onClick={() => setActiveKey(roomKey(room))}
            >
              <Icon name="Chat" size={16} />
              <span>{room.kind === 'direct' ? room.name : `# ${room.name}`}</span>
              {room.unread_count > 0 && <span className="unread-badge" aria-label={`${room.unread_count} unread messages`}>{room.unread_count > 99 ? '99+' : room.unread_count}</span>}
            </button>
          ))}
        </aside>

        <div className="chat-conversation">
          <header className="chat-room-head">
            <div className="chat-room-avatar"><Icon name="Chat" size={18} /></div>
            <div>
              <h2>{active ? (active.kind === 'group' ? `# ${active.name}` : active.name) : 'Choose a room'}</h2>
              <p className="muted small">
                {active?.kind === 'direct'
                  ? 'Both people must continue sharing a group.'
                  : 'Only current group members can read or send messages.'}
              </p>
            </div>
          </header>

          {active && hasOlder && (
            <div className="chat-history-control">
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => void loadOlderMessages()} disabled={loadingOlder}>
                {loadingOlder ? 'Loading older messages…' : 'Load older'}
              </button>
            </div>
          )}

          <div
            className="chat-messages"
            ref={listRef}
            onScroll={(event) => {
              const node = event.currentTarget;
              stickToBottomRef.current = node.scrollHeight - node.scrollTop - node.clientHeight < 56;
            }}
            aria-live="polite"
            aria-relevant="additions"
          >
            {loading ? (
              <p className="chat-empty"><span className="spinner" aria-hidden="true" /> Loading conversation…</p>
            ) : null}
            {!active && !loading ? (
              <div className="chat-empty">
                <span className="empty-icon" aria-hidden="true"><Icon name="Chat" size={20} /></span>
                <b>No room selected</b>
                <p>Your administrator can add you to a group from the Admin page.</p>
              </div>
            ) : null}
            {active && messages.length === 0 && !loading ? (
              <p className="chat-empty">No messages yet. Start the conversation.</p>
            ) : null}
            {messages.map((message) => (
              <article className={'chat-message' + (message.is_own || message.sender === currentUsername ? ' is-own' : '')} key={message.id}>
                <div className="chat-message-meta">
                  <strong>{message.sender}</strong>
                  <time dateTime={message.sent_at}>
                    {new Date(message.sent_at).toLocaleString([], {
                      month: 'short',
                      day: 'numeric',
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </time>
                  {message.edited_at && !message.deleted && <span className="chat-edited-label">edited</span>}
                </div>
                {message.deleted ? (
                  <p className="chat-deleted-message">Message deleted</p>
                ) : editingMessageId === message.id ? (
                  <div className="chat-message-edit">
                    <textarea aria-label="Edit message" maxLength={4000} rows={3} value={editDraft} onChange={(event) => setEditDraft(event.target.value)} />
                    <div className="chat-message-actions">
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setEditingMessageId(null); setEditDraft(''); }}>Cancel</button>
                      <button type="button" className="btn btn-primary btn-sm" onClick={saveEdit} disabled={!editDraft.trim()}>Save</button>
                    </div>
                  </div>
                ) : (
                  <>
                    {message.body && <p>{message.body}</p>}
                    {message.document && (
                      <button type="button" className="chat-file-link" onClick={() => onOpenDoc({ id: message.document!.id, filename: message.document!.filename })}>
                        <Icon name="Documents" size={15} /> {message.document.filename}
                      </button>
                    )}
                    {message.is_own && (
                      <div className="chat-message-actions">
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setEditingMessageId(message.id); setEditDraft(message.body); }}>Edit</button>
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => void deleteMessage(message)}>Delete</button>
                      </div>
                    )}
                  </>
                )}
              </article>
            ))}
          </div>

          <form className="chat-compose" onSubmit={send}>
            <textarea
              aria-label="Write a message"
              maxLength={4000}
              rows={1}
              value={body}
              onChange={(event) => setBody(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  void submitMessage();
                }
              }}
              placeholder={active?.kind === 'direct' ? `Message ${active.name}…` : 'Write a message to this group…'}
              disabled={!active || sending}
            />
            <div className="chat-attach">
              <label className="chat-attach-icon" htmlFor="chat-file">
                <Icon name="Paperclip" size={16} />
                <span className="chat-attach-tooltip">Attach a document</span>
              </label>
              <select id="chat-file" value={documentId} onChange={(event) => setDocumentId(event.target.value)} disabled={!active || sending} aria-label="Attach a document">
                <option value="">No file</option>
                {docs.map((doc) => <option key={doc.id} value={doc.id}>{doc.filename}</option>)}
              </select>
            </div>
            <button
              type="submit"
              className="chat-send"
              aria-label={sending ? 'Sending message' : 'Send message'}
              title={sending ? 'Sending…' : 'Send message'}
              disabled={!active || sending || (!body.trim() && !documentId)}
            >
              {sending ? <span className="spinner" aria-hidden="true" /> : <Icon name="Send" size={17} />}
            </button>
            <div className="chat-compose-meta">
              {active && <small className="chat-keyboard-hint">Enter to send · Shift+Enter for a new line</small>}
              <small className="chat-footnote">Messages are stored encrypted. File access is checked again when each message is opened.</small>
            </div>
          </form>
        </div>
      </section>
      )}
    </div>
  );
}
