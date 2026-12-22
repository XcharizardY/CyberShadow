const test = require('node:test');
const assert = require('node:assert/strict');
const {
  searchChatDocuments,
  toggleChatDocumentSelection,
  pruneChatDocumentSelection,
  MAX_CHAT_DOCUMENT_LINKS,
} = require('../src/chat-document-picker.mjs');

const docs = [
  { id: 1, filename: 'Quarterly Plan.pdf', source: 'Uploads', folder_path: 'Finance/Plans' },
  { id: 2, filename: 'Handbook.docx', source: 'Uploads', folder_path: 'People' },
  { id: 3, filename: 'Safety Notes.txt', source: 'Archive', folder_path: null },
];

test('search matches filenames and folder paths without case sensitivity', () => {
  assert.deepEqual(searchChatDocuments(docs, 'QUARTER').documents.map((doc) => doc.id), [1]);
  assert.deepEqual(searchChatDocuments(docs, 'finance/plans').documents.map((doc) => doc.id), [1]);
  assert.deepEqual(searchChatDocuments(docs, 'archive').documents.map((doc) => doc.id), [3]);
});

test('search results are sorted by filename and report when more matches exist', () => {
  const result = searchChatDocuments(docs, '', 2);
  assert.deepEqual(result.documents.map((doc) => doc.filename), ['Handbook.docx', 'Quarterly Plan.pdf']);
  assert.equal(result.total, 3);
  assert.equal(result.hasMore, true);
});

test('empty query and no-match query return useful results', () => {
  assert.equal(searchChatDocuments(docs, '').total, docs.length);
  assert.deepEqual(searchChatDocuments(docs, 'missing').documents, []);
  assert.equal(searchChatDocuments(docs, 'missing').hasMore, false);
});

test('search limit is clamped to a positive bounded window', () => {
  assert.equal(searchChatDocuments(docs, '', 0).documents.length, docs.length);
  assert.equal(searchChatDocuments(docs, '', -5).documents.length, 1);
  assert.equal(searchChatDocuments(docs, '', 999).documents.length, docs.length);
});

test('search tolerates documents without optional metadata', () => {
  const minimal = [{ id: 9, filename: 'Only Name.txt' }];
  assert.deepEqual(searchChatDocuments(minimal, 'only').documents.map((doc) => doc.id), [9]);
});

test('selection toggles in order and removes without duplicating', () => {
  assert.deepEqual(toggleChatDocumentSelection([], 3), [3]);
  assert.deepEqual(toggleChatDocumentSelection([3], 5), [3, 5]);
  assert.deepEqual(toggleChatDocumentSelection([3, 5], 3), [5]);
  assert.deepEqual(toggleChatDocumentSelection([5], 5), []);
});

test('composer link cap is bounded at ten documents', () => {
  assert.equal(MAX_CHAT_DOCUMENT_LINKS, 10);
  const selected = Array.from({ length: MAX_CHAT_DOCUMENT_LINKS }, (_, index) => index + 1);
  assert.deepEqual(toggleChatDocumentSelection(selected, 11), selected);
  assert.deepEqual(toggleChatDocumentSelection(selected, 10), selected.filter((id) => id !== 10));
});

test('selection prunes removed or unreadable document ids while preserving reference when unchanged', () => {
  const initial = [1, 3];
  assert.equal(pruneChatDocumentSelection(initial, docs), initial);
  assert.deepEqual(pruneChatDocumentSelection([1, 99, 3], docs), [1, 3]);
  assert.deepEqual(pruneChatDocumentSelection([2], []), []);
});
