const test = require('node:test');
const assert = require('node:assert/strict');
const { collectChatNotificationCandidates } = require('../src/chat-notifications.mjs');

const room = (id, values = {}) => ({
  id,
  kind: 'group',
  name: `Room ${id}`,
  last_message_id: 10,
  latest_unread_message_id: null,
  latest_unread_sender: null,
  ...values,
});

test('existing history establishes a baseline without an alert', () => {
  const cursors = new Map();
  assert.deepEqual(collectChatNotificationCandidates([room(1, { latest_unread_message_id: 8, latest_unread_sender: 'Sam' })], cursors), []);
  assert.equal(cursors.get('group:1'), 10);
});

test('new unread messages coalesce to one room alert and do not repeat', () => {
  const cursors = new Map([['group:1', 10]]);
  const latest = room(1, { last_message_id: 13, latest_unread_message_id: 13, latest_unread_sender: 'Sam' });
  assert.deepEqual(collectChatNotificationCandidates([latest], cursors), [{ key: 'group:1', room: 'Room 1', sender: 'Sam' }]);
  assert.deepEqual(collectChatNotificationCandidates([latest], cursors), []);
});

test('read or own-only changes advance the cursor without an alert', () => {
  const cursors = new Map([['group:1', 10]]);
  assert.deepEqual(collectChatNotificationCandidates([room(1, { last_message_id: 12 })], cursors), []);
  assert.deepEqual(collectChatNotificationCandidates([room(1, { last_message_id: 13, latest_unread_message_id: 12, latest_unread_sender: 'Sam' })], cursors), []);
});

test('a newly visible room is baselined and removed rooms lose their cursor', () => {
  const cursors = new Map([['group:1', 10]]);
  assert.deepEqual(collectChatNotificationCandidates([room(2, { latest_unread_message_id: 9, latest_unread_sender: 'Sam' })], cursors), []);
  assert.equal(cursors.has('group:1'), false);
  assert.equal(cursors.get('group:2'), 10);
});
