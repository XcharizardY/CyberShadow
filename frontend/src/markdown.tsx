// Small Markdown renderer for assistant messages; deliberately avoids injecting raw HTML.
import { useEffect, useRef, type ReactNode } from 'react';

function inlineMarkdown(text: string) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) =>
    part.startsWith('**') && part.endsWith('**') && part.length > 4 ? (
      <strong key={i}>{part.slice(2, -2)}</strong>
    ) : part.startsWith('`') && part.endsWith('`') && part.length > 2 ? (
      <code key={i}>{part.slice(1, -1)}</code>
    ) : (
      part
    ),
  );
}

function Inline({ text }: { text: string }) {
  return (
    <>
      {text.split('\n').map((line, i) => (
        <span key={i}>
          {i > 0 && <br />}
          {inlineMarkdown(line)}
        </span>
      ))}
    </>
  );
}

type AnswerProps = {
  text: string;
  claims?: boolean;
  activeClaim?: number;
  onClaim?: (claim: number) => void;
  afterClaim?: (claim: number) => ReactNode;
};

export function Answer({ text, claims = false, activeClaim, onClaim, afterClaim }: AnswerProps) {
  const lines = text.split('\n');
  const blocks: { kind: 'h' | 'li' | 'p'; content: string }[] = [];
  let paragraph: string[] = [];
  const flush = () => {
    if (paragraph.length) {
      blocks.push({ kind: 'p', content: paragraph.join('\n') });
      paragraph = [];
    }
  };

  for (const line of lines) {
    const head = line.match(/^\s*#{1,6}\s+(.+)$/);
    const bullet = line.match(/^\s*[-*•]\s+(.+)$/);
    if (head) {
      flush();
      blocks.push({ kind: 'h', content: head[1] });
    } else if (bullet) {
      flush();
      blocks.push({ kind: 'li', content: bullet[1] });
    } else if (!line.trim()) {
      flush();
    } else {
      paragraph.push(line);
    }
  }
  flush();

  let claimNo = 0;
  return (
    <div className={'answer' + (claims ? ' answer-claims' : '')}>
      {blocks.map((block, i) => {
        if (block.kind === 'h')
          return (
            <p className="answer-h" key={i}>
              <Inline text={block.content} />
            </p>
          );
        if (block.kind === 'li')
          return (
            <p className="answer-li" key={i}>
              <Inline text={block.content} />
            </p>
          );
        if (claims) {
          claimNo += 1;
          const n = claimNo;
          return (
            <div className={'claim' + (activeClaim === n ? ' is-active' : '')} key={i}>
              <button
                type="button"
                className="claim-no"
                onClick={() => onClaim?.(n)}
                aria-label={`Show the source for claim ${n}`}
                aria-pressed={activeClaim === n}
              >
                {String(n).padStart(2, '0')}
              </button>
              <p className="claim-text" onClick={() => onClaim?.(n)}>
                <Inline text={block.content} />
              </p>
              {activeClaim === n ? afterClaim?.(n) : null}
            </div>
          );
        }
        return (
          <p className="answer-p" key={i}>
            <Inline text={block.content} />
          </p>
        );
      })}
    </div>
  );
}

export function DocumentBody({ text, excerpt }: { text: string; excerpt?: string }) {
  const markRef = useRef<HTMLElement | null>(null);
  const flat = text.replace(/\s+/g, ' ');
  const needle = excerpt ? excerpt.replace(/\s+/g, ' ').trim() : '';

  useEffect(() => {
    markRef.current?.scrollIntoView({ block: 'center' });
  }, [text, excerpt]);

  let at = -1;
  for (const take of [64, 32, 20]) {
    const hit = needle.length >= 8 ? flat.indexOf(needle.slice(0, take)) : -1;
    if (hit >= 0) {
      at = hit;
      break;
    }
  }
  if (at < 0 && needle) at = flat.indexOf(needle);
  if (at < 0) return <pre className="doc-text">{text}</pre>;

  const len = Math.min(needle.length || 1, flat.length - at);
  const map = (flatIndex: number) => {
    let f = 0;
    for (let i = 0; i < text.length; i++) {
      if (/\s/.test(text[i]) && i > 0 && /\s/.test(text[i - 1])) continue;
      if (f === flatIndex) return i;
      f++;
    }
    return text.length;
  };
  const start = map(at);
  const end = map(at + len);

  return (
    <pre className="doc-text">
      {text.slice(0, start)}
      <mark ref={markRef}>{text.slice(start, end)}</mark>
      {text.slice(end)}
    </pre>
  );
}
