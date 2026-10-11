// Manages ask-form state, recent questions, and request lifecycle for the grounded Q&A view.
import { useEffect, useRef, useState } from 'react';
import { API, type AnswerState, type Citation, type Passage } from './api';

const RECENT_PREFIX = 'recent_qs:';
const MAX_RECENTS = 5;

function readRecents(userId?: number): string[] {
  if (!userId) return [];
  try {
    const parsed: unknown = JSON.parse(sessionStorage.getItem(`${RECENT_PREFIX}${userId}`) || '[]');
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string').slice(0, MAX_RECENTS) : [];
  } catch {
    return [];
  }
}

// Recent questions are a convenience. Storage can be blocked, full or unavailable (private windows, policy), and a failure
// here must never abort an ask that has already started, so every write and removal is best effort.
function writeRecents(userId: number, recents: string[]): void {
  try {
    sessionStorage.setItem(`${RECENT_PREFIX}${userId}`, JSON.stringify(recents));
  } catch {
    // Nothing to do: the in-memory list still works for this tab.
  }
}

function removeRecents(userId: number): void {
  try {
    sessionStorage.removeItem(`${RECENT_PREFIX}${userId}`);
  } catch {
    // Same as writeRecents: the in-memory list is already cleared.
  }
}

function clearLegacyRecents(): void {
  // Older builds persisted recent questions in localStorage; remove every copy so sensitive text does not outlive the tab.
  try {
    for (let i = localStorage.length - 1; i >= 0; i -= 1) {
      const key = localStorage.key(i);
      if (key === 'recent_qs' || key?.startsWith(RECENT_PREFIX)) localStorage.removeItem(key);
    }
  } catch {
    // Storage can be unavailable; there is nothing to migrate then.
  }
}

async function errorMessage(response: Response): Promise<string> {
  const body: { detail?: unknown } = await response.json().catch(() => ({}));
  if (typeof body.detail === 'string' && body.detail) return body.detail;
  return response.statusText || 'Request failed';
}

export function useAsk(generationMode: string, userId?: number) {
  const [answer, setAnswer] = useState<AnswerState | null>(null);
  const [answerOwner, setAnswerOwner] = useState<number | undefined>(userId);
  const [streaming, setStreaming] = useState(false);
  const [error, setError] = useState('');
  const [recents, setRecents] = useState<string[]>(() => readRecents(userId));
  const [recentsOwner, setRecentsOwner] = useState<number | undefined>(userId);
  const abortRef = useRef<AbortController | null>(null);
  const visibleRecents = recentsOwner === userId ? recents : [];
  const visibleAnswer = answerOwner === userId ? answer : null;

  useEffect(() => {
    abortRef.current?.abort();
    setRecents(readRecents(userId));
    setRecentsOwner(userId);
    setAnswer(null);
    setAnswerOwner(userId);
    setError('');
    // Questions from older builds were stored in localStorage; purge them on every account change.
    clearLegacyRecents();
  }, [userId]);

  const runAsk = async (q: string, includeSuperseded = false) => {
    if (streaming || abortRef.current || !q.trim()) return;
    setError('');
    setStreaming(true);
    const controller = new AbortController();
    abortRef.current = controller;
    const nextRecents = [q, ...visibleRecents.filter((x) => x !== q)].slice(0, MAX_RECENTS);
    setRecents(nextRecents);
    if (userId) writeRecents(userId, nextRecents);
    setAnswerOwner(userId);
    setAnswer({
      at: Date.now(),
      question: q,
      answer: '',
      citations: [],
      closest_passages: [],
      generation_mode: generationMode,
      history_mode: includeSuperseded,
    });
    try {
      const response = await fetch(API + '/api/v1/chat/stream', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q, include_superseded: includeSuperseded }),
        signal: controller.signal,
      });
      if (!response.ok || !response.body) throw new Error(await errorMessage(response));
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let finished = false;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split('\n\n');
        buffer = events.pop() || '';
        for (const event of events) {
          const type = event.match(/^event: (.+)$/m)?.[1];
          const data = event.match(/^data: (.+)$/m)?.[1];
          if (!data) continue;
          const parsed: unknown = JSON.parse(data);
          // The payload shapes below are the server's SSE contract (backend/app/main.py chat_stream); they are narrowed by
          // kind here and not validated field by field.
          if (type === 'token' && typeof parsed === 'string') setAnswer((p) => p && { ...p, answer: p.answer + parsed });
          if (type === 'citations' && Array.isArray(parsed)) setAnswer((p) => p && { ...p, citations: parsed as Citation[] });
          if (type === 'retract' && typeof parsed === 'string') setAnswer((p) => p && { ...p, answer: parsed });
          if (type === 'passages' && Array.isArray(parsed)) setAnswer((p) => p && { ...p, closest_passages: parsed as Passage[] });
          if (type === 'error') throw new Error(typeof parsed === 'string' && parsed ? parsed : 'The assistant reported an error');
          if (type === 'done') finished = true;
        }
        if (finished) break;
      }
      if (finished) {
        try {
          await reader.cancel();
        } catch {
          // The stream is already complete; failing to cancel the reader changes nothing for the user.
        }
      }
    } catch (e: unknown) {
      if (e instanceof DOMException && e.name === 'AbortError') {
        setAnswer((p) => (p && p.answer ? p : null));
      } else {
        setError(e instanceof Error ? e.message : 'Request failed');
        setAnswer((p) => (p && p.answer ? p : null));
      }
    } finally {
      abortRef.current = null;
      setStreaming(false);
    }
  };

  const reset = () => {
    setAnswer(null);
    setError('');
  };

  const clearRecents = () => {
    setRecents([]);
    if (userId) removeRecents(userId);
    clearLegacyRecents();
  };

  const abort = () => abortRef.current?.abort();

  return { answer: visibleAnswer, streaming, error, setError, recents: visibleRecents, runAsk, reset, clearRecents, abort };
}

export type AskController = ReturnType<typeof useAsk>;
