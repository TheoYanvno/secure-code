import { useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';

const ORDER = ['critical', 'high', 'medium', 'low'];

function App() {
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');
  const [sev, setSev] = useState('all');
  const [q, setQ] = useState('');
  const [open, setOpen] = useState(null);
  const read = (file) => file?.text().then((t) => { const r = JSON.parse(t); if (!Array.isArray(r.findings)) throw new Error('not a SecureCode JSON report'); setReport(r); setError(''); })
    .catch((e) => setError(`That file couldn't be read: ${e.message}. Make one with: python -m securecode scan . --format json --out report.json`));
  const shown = useMemo(() => (report?.findings || []).filter((f) => (sev === 'all' || f.severity === sev) && (!q || `${f.file} ${f.name} ${f.rule} CWE-${f.cwe}`.toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.file.localeCompare(b.file) || a.line - b.line), [report, sev, q]);
  const byFile = useMemo(() => Object.entries((report?.findings || []).reduce((m, f) => ({ ...m, [f.file]: (m[f.file] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).slice(0, 8), [report]);

  if (!report) return (
    <main className="wrap">
      <h1>🧪 SecureCode</h1>
      <p className="lead">Open a JSON report to see its findings, with why each one matters and how to fix it. The report stays in your browser.</p>
      <label className="drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); read(e.dataTransfer.files[0]); }}>
        <input type="file" accept=".json,application/json" onChange={(e) => read(e.target.files[0])} />
        <strong>Choose report.json</strong> or drop it here
      </label>
      {error && <p className="error">{error}</p>}
      <pre className="hint">python -m securecode scan . --format json --out report.json</pre>
    </main>
  );
  const s = report.summary;
  return (
    <main className="wrap">
      <header className="top"><h1>🧪 SecureCode</h1><button onClick={() => setReport(null)}>Open another report</button></header>
      <p className="lead">{report.target} · {s.total} findings</p>
      <div className="tiles">{ORDER.map((k) => <button key={k} className={`tile ${k} ${sev === k ? 'on' : ''}`} onClick={() => setSev(sev === k ? 'all' : k)}><b>{s[k] || 0}</b><span>{k}</span></button>)}</div>
      <div className="cols">
        <section>
          <div className="bar"><input type="search" placeholder="Search file, rule or CWE" value={q} onChange={(e) => setQ(e.target.value)} /><span>{shown.length} shown</span></div>
          {shown.length === 0 && <p className="lead">Nothing matches. 🎉</p>}
          <ul className="findings">
            {shown.map((f, i) => (
              <li key={i} className={f.severity}>
                <button className="row" onClick={() => setOpen(open === i ? null : i)} aria-expanded={open === i}>
                  <span className={`sev ${f.severity}`}>{f.severity}</span><strong>{f.name}</strong><code>{f.file}:{f.line}</code>
                </button>
                {open === i && (
                  <div className="detail">
                    <pre>{f.code}</pre>
                    <p><b>Why it matters:</b> {f.why}</p>
                    <p><b>How to fix it:</b> {f.fix}</p>
                    <p className="meta">{f.rule} · <a href={`https://cwe.mitre.org/data/definitions/${f.cwe}.html`} target="_blank" rel="noopener">CWE-{f.cwe}</a>{f.detail ? ` · ${f.detail}` : ''}</p>
                  </div>
                )}
              </li>
            ))}
          </ul>
        </section>
        <aside><h2>Files with the most findings</h2><ol>{byFile.map(([f, n]) => <li key={f}><code>{f}</code> <b>{n}</b></li>)}</ol></aside>
      </div>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
