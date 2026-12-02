import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { createRoot } from 'react-dom/client';
import cytoscape from 'cytoscape';
import './style.css';

type Project = { id: string; name: string };
type Component = { ref: string; name: string; version: string | null; purl: string | null; dependency_depth: number | null; dependency_path: string[] };
type Finding = {
  id: string; rank: number; component: Component; advisory_id: string; severity: string;
  priority_score: number; urgent: boolean; known_exploited: boolean | null; recommended_action: string;
  reachability: { status: string; symbol_evidence?: { file: string; line: number; symbol: string }[] };
  explanation: Record<string, number>; explanation_base_value: number | null;
  fixed_versions: string[];
  evidence: { provider: string; id?: string; ids?: string[]; source?: string; url?: string;
    updated_at?: string; snapshot_downloaded_at?: string; snapshot_imported_at?: string; snapshot_collected_at?: string }[];
  package_health: Record<string, unknown>;
};
type GraphData = { nodes: { id: string; name: string; root: boolean }[]; edges: { source: string; target: string }[] };
type Scan = {
  scan_id: string; project: string; ranking_method: string; sources: Record<string, unknown>;
  summary: { total_components: number; total_findings: number; urgent_findings: number; components_with_osv_coverage: number };
  components: Component[]; graph: GraphData; investigation_queue: Finding[];
};
type Evaluation = { scan_groups: number; metrics: Record<string, Record<string, number>> };
type ScanJob = { id: string; status: 'queued' | 'running' | 'completed' | 'failed'; scan_id: string | null; error: string | null };
const views = ['Investigation queue', 'SBOM inventory', 'Dependency graph', 'Model evaluation'] as const;

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch('/api/v1' + path, init);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === 'string' ? body.detail : `Request failed (${response.status})`);
  }
  return response.json();
}
const post = (body: unknown): RequestInit => ({
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
});

function Evidence({ item }: { item: Finding['evidence'][number] }) {
  const source = [item.url, item.source].find(value => value?.startsWith('https://'));
  const observedAt = item.updated_at ?? item.snapshot_downloaded_at ?? item.snapshot_imported_at ?? item.snapshot_collected_at;
  return <li>
    {source ? <a href={source} target="_blank" rel="noreferrer">{item.provider}</a> : item.provider}
    {item.id ? ` · ${item.id}` : item.ids?.length ? ` · ${item.ids.join(', ')}` : null}
    {observedAt && ` · ${observedAt.slice(0, 10)}`}
  </li>;
}

function Graph({ graph, findings }: { graph: GraphData; findings: Finding[] }) {
  const container = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!container.current) return;
    const vulnerable = new Set(findings.map(finding => finding.component.ref));
    const chart = cytoscape({
      container: container.current,
      elements: [
        ...graph.nodes.map(node => ({ data: { id: node.id, label: node.name }, classes: vulnerable.has(node.id) ? 'finding' : node.root ? 'root' : '' })),
        ...graph.edges.map(edge => ({ data: edge })),
      ],
      layout: { name: 'breadthfirst', directed: true, padding: 30 },
      style: [
        { selector: 'node', style: { label: 'data(label)', 'background-color': '#148382', 'font-size': 10 } },
        { selector: 'node.finding', style: { 'background-color': '#b83e43' } },
        { selector: 'node.root', style: { 'background-color': '#162c42' } },
        { selector: 'edge', style: { width: 1, 'line-color': '#8096a7', 'target-arrow-color': '#8096a7', 'target-arrow-shape': 'triangle', 'curve-style': 'bezier' } },
      ],
    });
    return () => chart.destroy();
  }, [graph, findings]);
  return <div className="graph" ref={container} role="img" aria-label="Dependency graph. Red nodes have advisory findings." />;
}

function App() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [project, setProject] = useState('');
  const [newName, setNewName] = useState('');
  const [file, setFile] = useState<File>();
  const [ranker, setRanker] = useState('baseline');
  const [scan, setScan] = useState<Scan>();
  const [selected, setSelected] = useState('');
  const [severity, setSeverity] = useState('');
  const [view, setView] = useState<(typeof views)[number]>(views[0]);
  const [evaluation, setEvaluation] = useState<Evaluation>();
  const [evaluationMessage, setEvaluationMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [scanProgress, setScanProgress] = useState('');
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');
  useEffect(() => { api<Project[]>('/projects').then(setProjects).catch(error => setError(error.message)); }, []);
  useEffect(() => {
    if (view !== 'Model evaluation') return;
    setEvaluationMessage('Loading model evaluation…');
    api<Evaluation>('/models/evaluation').then(result => {
      setEvaluation(result);
      setEvaluationMessage('');
    }).catch(error => setEvaluationMessage(error.message));
  }, [view]);

  function show(result?: Scan) {
    setScan(result);
    setSeverity('');
    setSelected(result?.investigation_queue[0]?.id ?? '');
    setFeedback('');
  }
  async function run(task: () => Promise<void>) {
    setBusy(true);
    setError('');
    try { await task(); }
    catch (error) { setError(error instanceof Error ? error.message : String(error)); }
    finally { setBusy(false); }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) return;
    void run(async () => {
      let id = project;
      if (!id) {
        const created = await api<Project>('/projects', post({ name: newName }));
        setProjects(current => [...current, created]);
        setProject(created.id);
        id = created.id;
      }
      const body = new FormData();
      body.append('file', file);
      const upload = await api<{ id: string }>(`/projects/${id}/sbom`, { method: 'POST', body });
      let job = await api<ScanJob>(`/projects/${id}/jobs`, post({ sbom_id: upload.id, ranker }));
      try {
        while (job.status === 'queued' || job.status === 'running') {
          setScanProgress(job.status === 'queued' ? 'Scan queued. Keep the local worker running.' : 'Analyzing the SBOM offline…');
          await new Promise(resolve => window.setTimeout(resolve, 1000));
          job = await api<ScanJob>(`/jobs/${job.id}`);
        }
        if (!job.scan_id) throw new Error(job.error ?? 'Scan job failed.');
        show(await api<Scan>(`/scans/${job.scan_id}`));
        setView(views[0]);
      } finally {
        setScanProgress('');
      }
    });
  }
  function chooseProject(id: string) {
    setProject(id);
    show();
    if (!id) return;
    void run(async () => {
      const history = await api<{ id: string }[]>(`/projects/${id}/scans`);
      if (history.length) show(await api<Scan>(`/scans/${history[0].id}`));
    });
  }

  const queue = scan?.investigation_queue.filter(finding => !severity || finding.severity === severity) ?? [];
  const finding = queue.find(item => item.id === selected) ?? queue[0];
  return <>
    <aside><strong>SBOM Sentinel</strong><p>Know what to fix first.</p>
      <nav aria-label="Dashboard">{views.map(tab => <button key={tab} aria-current={tab === view ? 'page' : undefined}
        onClick={() => setView(tab)}>{tab}</button>)}</nav>
    </aside>
    <main>
      <header><div><p className="context">{scan?.project ?? 'Local workspace'}</p><h1>{view}</h1></div>
        {scan && <div className="exports">
          <a className="secondary" href={`/api/v1/scans/${scan.scan_id}/reports`}>Export JSON</a>
          <a className="secondary" href={`/api/v1/scans/${scan.scan_id}/reports?format=csv`}>Export CSV</a>
          <a className="secondary" href={`/api/v1/scans/${scan.scan_id}/reports?format=html`}>Export HTML</a>
          {scan.investigation_queue.some(item => item.component.purl) &&
            <a className="secondary" href={`/api/v1/scans/${scan.scan_id}/reports?format=vex`}>Export OpenVEX</a>}
          <a className="secondary" href={`/api/v1/scans/${scan.scan_id}/labels`}>Export reviewed labels</a>
        </div>}
      </header>
      <form className="panel controls" onSubmit={submit}>
        <label>Project<select disabled={busy} value={project} onChange={event => chooseProject(event.target.value)}>
          <option value="">New project</option>{projects.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}
        </select></label>
        {!project && <label>Project name<input required maxLength={120} value={newName}
          onChange={event => setNewName(event.target.value)} placeholder="checkout-api" /></label>}
        <label>SBOM file<input required type="file" accept=".json,application/json" onChange={event => setFile(event.target.files?.[0])} /></label>
        <label>Ranker<select value={ranker} onChange={event => setRanker(event.target.value)}>
          <option value="baseline">Weighted baseline</option><option value="cvss">CVSS</option>
          <option value="rank_sum">Maintenance rank sum</option><option value="ml">XGBoost</option>
        </select></label>
        <button className="primary" disabled={busy}>{busy ? 'Working…' : 'Run offline scan'}</button>
      </form>
      {error && <p role="alert" className="error">{error}</p>}
      {scanProgress && <p role="status">{scanProgress}</p>}
      {scan && <>
        <section className="stats" aria-label="Scan summary">
          {[['Components', scan.summary.total_components], ['Findings', scan.summary.total_findings],
            ['Urgent', scan.summary.urgent_findings], ['OSV snapshot coverage', scan.summary.components_with_osv_coverage]]
            .map(([label, value]) => <div className="panel" key={label}><span>{label}</span><strong>{value}</strong></div>)}
        </section>
        <p className="context">Ranker · {scan.ranking_method} &nbsp; | &nbsp; Local snapshots · {Object.keys(scan.sources).join(', ') || 'none loaded'}</p>
      </>}
      {view === 'Model evaluation' ? <section className="panel">
        {evaluationMessage && <p role="status">{evaluationMessage}</p>}
        {evaluation && <div className="table"><p>Reviewed scan groups · {evaluation.scan_groups}</p><table>
          <thead><tr><th>Method</th>{Object.keys(Object.values(evaluation.metrics)[0] ?? {}).map(metric => <th key={metric}>{metric}</th>)}</tr></thead>
          <tbody>{Object.entries(evaluation.metrics).map(([name, metrics]) => <tr key={name}><td>{name}</td>
            {Object.keys(Object.values(evaluation.metrics)[0] ?? {}).map(metric => <td key={metric}>{metrics[metric]?.toFixed(3) ?? '—'}</td>)}
          </tr>)}</tbody></table></div>}
      </section> : !scan ? <section className="panel empty">Upload a CycloneDX or SPDX JSON file to run your first scan.</section> :
        view === 'Dependency graph' ? <section className="panel"><p>Red nodes have advisory findings. Scroll to zoom and drag to pan.</p><Graph graph={scan.graph} findings={scan.investigation_queue} /></section> :
        view === 'SBOM inventory' ? <section className="panel table"><table><thead><tr><th>Package</th><th>Version</th><th>Depth</th><th>Package URL</th></tr></thead>
          <tbody>{scan.components.map(component => <tr key={component.ref}><td>{component.name}</td><td>{component.version ?? 'Unknown'}</td>
            <td>{component.dependency_depth ?? 'Unknown'}</td><td>{component.purl ?? 'Unknown'}</td></tr>)}</tbody></table></section> :
        <div className="queue">
          <section className="panel">
            <label>Severity<select value={severity} onChange={event => { setSeverity(event.target.value); setFeedback(''); }}>
              <option value="">All severities</option>
              {[...new Set(scan.investigation_queue.map(item => item.severity))].sort().map(value => <option key={value}>{value}</option>)}
            </select></label>
            {queue.length ? <ul className="findings">{queue.map(item => <li key={item.id}><button aria-pressed={item.id === finding?.id}
              onClick={() => { setSelected(item.id); setFeedback(''); }}>
              <span className="rank">{item.rank}</span><span><strong>{item.component.name}</strong><small>{item.advisory_id} · {item.recommended_action}</small></span>
              <span className="score"><strong>{item.priority_score}</strong><small>{item.severity}</small></span>
            </button></li>)}</ul> : <p>No advisory matches in this view. Check snapshot coverage above.</p>}
          </section>
          {finding && <section className="panel detail" key={finding.id}>
            <p className="context">Finding #{finding.rank}</p><h2>{finding.component.name}</h2>
            <p>{finding.advisory_id} · {finding.component.version ?? 'Unknown version'}</p>
            <h3>Why it ranks here</h3>
            <dl>{finding.explanation_base_value !== null && <div><dt>Model base value</dt><dd>{finding.explanation_base_value.toFixed(3)}</dd></div>}
              {Object.entries(finding.explanation).map(([label, score]) => <div key={label}><dt>{label}</dt><dd>{score.toFixed(3)}</dd></div>)}</dl>
            <h3>Dependency path</h3><p>{finding.component.dependency_path.join(' → ') || 'Unknown'}</p>
            <h3>Reachability</h3><p>{finding.reachability.status.replaceAll('_', ' ')}</p>
            {finding.reachability.symbol_evidence?.length ? <ul>
              {finding.reachability.symbol_evidence.map(site =>
                <li key={`${site.file}:${site.line}:${site.symbol}`}>{site.symbol} · {site.file}:{site.line}</li>)}
            </ul> : null}
            <h3>Package health</h3><dl>{Object.entries(finding.package_health).map(([key, value]) =>
              <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{String(value ?? 'Unknown')}</dd></div>)}</dl>
            {Object.keys(finding.package_health).length === 0 && <p>Unknown</p>}
            <h3>Evidence</h3><ul>{finding.evidence.map((item, index) =>
              <Evidence item={item} key={index} />
            )}</ul>
            <h3>Recommended action</h3><p>{finding.recommended_action}</p>
            {finding.fixed_versions.length > 0 && <p>Reported fixed versions · {finding.fixed_versions.join(', ')}</p>}
            <h3>Human review</h3>
            <form onSubmit={event => {
              event.preventDefault();
              const fields = new FormData(event.currentTarget);
              void run(async () => {
                await api(`/findings/${finding.id}/feedback`, post({ priority: Number(fields.get('priority')), note: fields.get('note') }));
                setFeedback('Review saved.');
              });
            }}>
              <label>Priority<select name="priority"><option value="3">3 · Immediate</option><option value="2">2 · High</option>
                <option value="1">1 · Normal</option><option value="0">0 · Monitor</option></select></label>
              <label>Review note<textarea name="note" required maxLength={2000} /></label>
              <button className="primary" disabled={busy}>Save review</button>{feedback && <p role="status">{feedback}</p>}
            </form>
          </section>}
        </div>}
    </main>
  </>;
}

createRoot(document.getElementById('root')!).render(<App />);
