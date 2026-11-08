/** Small formatting helpers shared by the firewall workspace screens. */

export function when(value?: string | null) {
  if (!value) return '—';
  const date = new Date(value);
  return isNaN(date.getTime())
    ? '—'
    : date.toLocaleString([], {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
}

export function clock(value?: string | null) {
  if (!value) return '';
  const date = new Date(value);
  return isNaN(date.getTime())
    ? ''
    : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export function sizeLabel(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.ceil(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function importStatusTone(status: string) {
  if (status === 'completed') return 'tag-ok';
  if (status === 'partial') return 'tag-warn';
  return 'tag-bad';
}

export function severityTone(severity: string) {
  if (severity === 'high') return 'tag-bad';
  if (severity === 'medium') return 'tag-warn';
  if (severity === 'low') return 'tag-ok';
  return 'tag-muted';
}
