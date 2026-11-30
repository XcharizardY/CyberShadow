export type ChatNotificationRoom = {
  id: number;
  kind: 'group' | 'direct';
  name: string;
  last_message_id: number;
  latest_unread_message_id: number | null;
  latest_unread_sender: string | null;
};
export type ChatNotificationCandidate = { key: string; room: string; sender: string };
export function collectChatNotificationCandidates(
  rooms: ChatNotificationRoom[],
  cursors: Map<string, number>,
): ChatNotificationCandidate[];
