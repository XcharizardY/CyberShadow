// Keyboard-first command palette for switching workspace destinations and actions.
import { useEffect, useMemo, useRef, useState } from 'react';
import { Icon, type IconName } from '../icons';

type Command = { id: string; label: string; hint: string; icon: IconName; run: () => void };

export function CommandPalette({ commands, onClose }: { commands: Command[]; onClose: () => void }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? commands.filter((item) => `${item.label} ${item.hint}`.toLowerCase().includes(q)) : commands;
  }, [commands, query]);

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    inputRef.current?.focus();
    return () => previous?.focus?.();
  }, []);

  useEffect(() => setActive(0), [query]);

  const select = (index: number) => {
    const command = filtered[index];
    if (!command) return;
    command.run();
    onClose();
  };

  return (
    <div className="palette-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="command-palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <label className="palette-search">
          <Icon name="Search" size={19} />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'ArrowDown') { event.preventDefault(); setActive((n) => Math.min(n + 1, filtered.length - 1)); }
              else if (event.key === 'ArrowUp') { event.preventDefault(); setActive((n) => Math.max(0, n - 1)); }
              else if (event.key === 'Enter') { event.preventDefault(); select(active); }
              else if (event.key === 'Escape') { event.preventDefault(); onClose(); }
            }}
            placeholder="Search views and commands"
            aria-label="Search views and commands"
            aria-controls="palette-results"
            aria-activedescendant={filtered[active] ? `palette-${filtered[active].id}` : undefined}
            role="combobox"
            aria-expanded="true"
            aria-autocomplete="list"
          />
          <kbd>ESC</kbd>
        </label>
        <div className="palette-caption">WORKSPACE</div>
        <div className="palette-results" id="palette-results" role="listbox" aria-label="Commands">
          {filtered.map((item, index) => (
            <button
              id={`palette-${item.id}`}
              key={item.id}
              type="button"
              role="option"
              aria-selected={index === active}
              className={'palette-option' + (index === active ? ' is-active' : '')}
              onMouseEnter={() => setActive(index)}
              onClick={() => select(index)}
            >
              <Icon name={item.icon} size={16} />
              <span>{item.label}</span>
              <small>{item.hint}</small>
            </button>
          ))}
          {!filtered.length && <p className="palette-empty">No matching commands</p>}
        </div>
        <footer className="palette-footer"><span><kbd>↑</kbd> <kbd>↓</kbd> to navigate</span><span><kbd>↵</kbd> to open</span></footer>
      </section>
    </div>
  );
}
