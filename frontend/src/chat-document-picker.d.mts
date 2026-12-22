import type { Doc } from './api';

export const MAX_CHAT_DOCUMENT_LINKS: number;
export const MAX_CHAT_DOCUMENT_RESULTS: number;
export function toggleChatDocumentSelection(selected: number[], documentId: number): number[];
export function pruneChatDocumentSelection(selected: number[], documents: Doc[]): number[];
export function searchChatDocuments(
  documents: Doc[],
  query: string,
  limit?: number,
): { documents: Doc[]; total: number; hasMore: boolean };
