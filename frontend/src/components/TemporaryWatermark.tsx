// Visible temporary-access identity mark displayed over protected content.
export function TemporaryWatermark({ username }: { username: string }) {
  const label = `CONFIDENTIAL · TEMPORARY ACCESS · ${username || 'TEMPORARY USER'}`;
  return (
    <div className="temporary-watermark" aria-hidden="true">
      {Array.from({ length: 15 }, (_, index) => <span key={index}>{label}</span>)}
    </div>
  );
}
