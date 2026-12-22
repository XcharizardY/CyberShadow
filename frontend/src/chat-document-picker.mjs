export const MAX_CHAT_DOCUMENT_LINKS = 10;
export const MAX_CHAT_DOCUMENT_RESULTS = 20;

export function toggleChatDocumentSelection(selected, documentId) {
  if (selected.includes(documentId)) return selected.filter((id) => id !== documentId);
  if (selected.length >= MAX_CHAT_DOCUMENT_LINKS) return selected;
  return [...selected, documentId];
}

export function pruneChatDocumentSelection(selected, documents) {
  if (selected.length === 0) return selected;
  const available = new Set(documents.map((document) => document.id));
  const pruned = selected.filter((id) => available.has(id));
  return pruned.length === selected.length ? selected : pruned;
}

export function searchChatDocuments(documents, query, limit = MAX_CHAT_DOCUMENT_RESULTS) {
  const needle = String(query || '').trim().toLocaleLowerCase();
  const matches = documents
    .filter((document) => {
      if (!needle) return true;
      return [document.filename, document.folder_path, document.source]
        .some((value) => String(value || '').toLocaleLowerCase().includes(needle));
    })
    .sort((first, second) => first.filename.localeCompare(second.filename, undefined, { sensitivity: 'base' }));
  const safeLimit = Math.max(1, Math.min(MAX_CHAT_DOCUMENT_RESULTS, Number(limit) || MAX_CHAT_DOCUMENT_RESULTS));
  return { documents: matches.slice(0, safeLimit), total: matches.length, hasMore: matches.length > safeLimit };
}
