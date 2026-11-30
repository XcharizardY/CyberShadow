// Tracks per-room message cursors and emits at most one sender/room alert per poll.
export function collectChatNotificationCandidates(rooms, cursors) {
  const activeKeys = new Set();
  const candidates = [];
  for (const room of rooms) {
    const key = `${room.kind}:${room.id}`;
    activeKeys.add(key);
    const lastId = Number(room.last_message_id) || 0;
    const previous = cursors.get(key);
    if (previous === undefined) {
      cursors.set(key, lastId);
      continue;
    }
    const messageId = Number(room.latest_unread_message_id) || 0;
    if (messageId > previous && room.latest_unread_sender) {
      candidates.push({ key, room: String(room.name), sender: String(room.latest_unread_sender) });
    }
    cursors.set(key, Math.max(previous, lastId));
  }
  for (const key of cursors.keys()) if (!activeKeys.has(key)) cursors.delete(key);
  return candidates;
}
