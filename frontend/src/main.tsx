import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { createRoot } from 'react-dom/client';
import cytoscape from 'cytoscape';
import './style.css';
import { readProjectFolder } from './projectFiles';

type Project = { id: string; name: string };
type Component = { ref: string; name: string; version: string | null; purl: string | null; dependency_depth: number | null; dependency_path: string[]; dependency_locations?: string[] };
type Finding = {
  id: string; rank: number; component: Component; advisory_id: string; severity: string;
  priority_score: number; urgent: boolean; known_exploited: boolean | null; recommended_action: string;
  reachability: { status: string; symbol_evidence?: { file: string; line: number; symbol: string }[] };
  explanation: Record<string, number>; explanation_base_value: number | null;
  finding_type?: string; reason?: string; fixed_versions: string[]; aliases?: string[];
  evidence: { provider: string; summary?: string; id?: string; ids?: string[]; source?: string; url?: string;
    updated_at?: string; snapshot_downloaded_at?: string; snapshot_imported_at?: string; snapshot_collected_at?: string }[];
  package_health: Record<string, unknown>;
};
type GraphData = { nodes: { id: string; name: string; root: boolean }[]; edges: { source: string; target: string }[] };
type Scan = {
  coverage_status?: 'complete_for_inventory' | 'partial' | 'no_coverage';
  scan_id: string; project: string; ranking_method: string; sources: Record<string, unknown>;
  summary: { total_components: number; total_findings: number; urgent_findings: number; components_with_osv_coverage: number };
  source_scan?: {files_scanned: number; parse_errors: string[]};
  components: Component[]; graph: GraphData; investigation_queue: Finding[];
};
type MethodScore = { score?: number; reason?: string; explanation?: Record<string, number>; base_value?: number | null };
type Comparison = { findings: Record<string, Record<string, MethodScore>>; demo_model: boolean; model_error?: string };
type Evaluation = { label_source?: string; scan_groups: number; metrics: Record<string, Record<string, number>> };
type ScanJob = { id: string; status: 'queued' | 'running' | 'completed' | 'failed'; scan_id: string | null; error: string | null };
const views = ['Projects', 'Overview', 'SBOM inventory', 'Dependency graph', 'Vulnerabilities', 'Investigation queue', 'Reports', 'Settings', 'Model evaluation'] as const;
type View = typeof views[number];
const tabs: View[] = ['Overview', 'Dependency graph', 'Vulnerabilities', 'Investigation queue', 'Settings'];

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch('/api/v1' + path, init);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === 'string' ? body.detail : `Request failed (${response.status})`);
  }
  return response.status === 204 ? undefined as T : response.json();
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
  const [query, setQuery] = useState('');
  const [visibleCount, setVisibleCount] = useState(0);
  const [selectedNode, setSelectedNode] = useState('');

  useEffect(() => {
    if (!container.current) return;
    const vulnerable = new Set(findings.map(finding => finding.component.ref));
    const search = query.trim().toLowerCase();
    const ordered = [...graph.nodes].sort((a, b) =>
      Number(vulnerable.has(b.id)) - Number(vulnerable.has(a.id)) || Number(b.root) - Number(a.root));
    const limit = 80;
    const ids = new Set((search ? ordered.filter(node => node.name.toLowerCase().includes(search)) : ordered)
      .slice(0, limit).map(node => node.id));
    if (search && ids.size) {
      const matches = new Set(ids);
      for (const {source, target} of graph.edges) {
        if (ids.size >= limit) break;
        if (matches.has(source) || matches.has(target)) {
          ids.add(source);
          ids.add(target);
        }
      }
    }
    const nodes = ordered.filter(node => ids.has(node.id));
    const edges = graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target));
    setVisibleCount(nodes.length);
    setSelectedNode('');
    if (!nodes.length) return;
    const chart = cytoscape({
      container: container.current,
      elements: [
        ...nodes.map(node => ({ data: { id: `node:${node.id}`, label: node.name },
          classes: vulnerable.has(node.id) ? 'finding' : node.root ? 'root' : '' })),
        ...edges.map(({source, target}, index) => ({ data: {
          id: `edge:${index}`, source: `node:${source}`, target: `node:${target}`,
        } })),
      ],
      layout: nodes.length <= 25 && edges.length
        ? { name: 'breadthfirst', directed: true, padding: 25 }
        : { name: 'grid', padding: 25 },
      style: [
        { selector: 'node', style: { label: 'data(label)', 'background-color': '#148382',
          'font-size': 12, 'text-max-width': '85px', 'text-wrap': 'ellipsis', 'text-margin-y': -4 } },
        { selector: 'node.finding', style: { 'background-color': '#b83e43' } },
        { selector: 'node.root', style: { 'background-color': '#162c42' } },
        { selector: 'edge', style: { width: 1, 'line-color': '#8096a7', 'target-arrow-color': '#8096a7',
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier' } },
      ],
    });
    chart.on('tap', 'node', event => setSelectedNode(event.target.data('label')));
    const observer = new ResizeObserver(() => {
      chart.resize();
    });
    observer.observe(container.current);
    return () => { observer.disconnect(); chart.destroy(); };
  }, [graph, findings, query]);

  if (!graph.nodes.length || (graph.nodes.every(node => node.root) && !graph.edges.length)) {
    return <p>No dependency inventory was captured. Rescan with a supported lockfile, pinned requirements, or an SBOM.</p>;
  }
  return <>
    <p>{graph.nodes.length} nodes · {graph.edges.length} recorded links. Red nodes have advisory findings.</p>
    <label>Find a package in the graph<input type="search" value={query} onChange={event => setQuery(event.target.value)} /></label>
    <p role="status" className="muted">{query.trim() && !visibleCount ? 'No matching packages.' :
      `Showing ${visibleCount} of ${graph.nodes.length} nodes. Scroll to zoom and drag to pan.`}</p>
    {!graph.edges.length && <p>Components are shown without links because the scan recorded no dependency relationships.</p>}
    {selectedNode && <p>Selected package · <strong>{selectedNode}</strong></p>}
    <div className="graph-shell" style={{ visibility: visibleCount ? undefined : 'hidden' }}>
      <div className="graph" ref={container} role="img" aria-label="Dependency graph. Red nodes have advisory findings." />
    </div>
  </>;
}

const iconPaths: Record<string, string> = {
  shield: 'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z M8 12l3 3 5-6',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10H3Z',
  risk: 'M12 3 2 21h20L12 3Z M12 9v5 M12 17h.01',
  file: 'M6 3h8l4 4v14H6Z M14 3v5h4 M9 12h6 M9 16h6',
  bug: 'M9 9a3 3 0 0 1 6 0v6a3 3 0 0 1-6 0V9Z M12 10v7 M4 9l5 2 M4 15l5-1 M20 9l-5 2 M20 15l-5-1 M8 4l2 3 M16 4l-2 3',
  search: 'M21 21l-5-5 M18 11a7 7 0 1 1-14 0 7 7 0 0 1 14 0Z',
  report: 'M4 20V11h4v9 M10 20V7h4v13 M16 20V3h4v17 M3 20h18',
  settings: 'M12 8v8 M8 12h8 M4 8l4-4h8l4 4v8l-4 4H8l-4-4Z',
  plus: 'M12 5v14 M5 12h14',
  close: 'M6 6l12 12 M18 6 6 18',
  network: 'M10 3h4v4h-4Z M3 17h4v4H3Z M10 17h4v4h-4Z M17 17h4v4h-4Z M12 7v10 M5 17v-5h14v5',
  arrow: 'M4 12h15 M13 6l6 6-6 6',
};
function Icon({ name }: { name: string }) {
  return <svg aria-hidden="true" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round"><path d={iconPaths[name]} /></svg>;
}
const sidebar: { label: string; view: View; icon: string }[] = [
  {label: 'Projects', view: 'Projects', icon: 'folder'}, {label: 'Dependency risk', view: 'Overview', icon: 'risk'},
  {label: 'SBOM', view: 'SBOM inventory', icon: 'file'}, {label: 'Vulnerabilities', view: 'Vulnerabilities', icon: 'bug'},
  {label: 'Investigations', view: 'Investigation queue', icon: 'search'}, {label: 'Reports', view: 'Reports', icon: 'report'},
  {label: 'Settings', view: 'Settings', icon: 'settings'},
];
const rankers: Record<string, string> = { baseline: 'Weighted baseline', cvss: 'CVSS', rank_sum: 'Maintenance rank sum', ml: 'XGBoost' };
const reachability: Record<string, string> = {
  verified_reachable: 'Verified reachable', potentially_reachable: 'Potentially reachable',
  not_detected: 'Not detected within scope', unknown: 'Reachability unknown',
};
const labelCase = (value: string) => value.charAt(0).toUpperCase() + value.slice(1).toLowerCase();
const demoComponents: Component[] = ['demo-client', 'demo-utils', 'demo-parser'].map((name, index) => ({
  ref: name, name, version: ['2.4.0', '0.8.2', '1.2.3'][index], purl: `pkg:npm/${name}`,
  dependency_depth: index === 2 ? 2 : 1,
  dependency_path: index === 2 ? ['checkout-api', 'demo-client', name] : ['checkout-api', name],
}));
const demo: Scan = {
  scan_id: 'example', project: 'checkout-api', ranking_method: 'baseline', sources: {},
  summary: { total_components: 3, total_findings: 3, urgent_findings: 1, components_with_osv_coverage: 0 },
  components: demoComponents,
  graph: { nodes: [{ id: 'checkout-api', name: 'checkout-api', root: true }, ...demoComponents.map(c => ({id: c.ref, name: c.name, root: false}))],
    edges: demoComponents.map(c => ({source: c.dependency_path.at(-2)!, target: c.ref})) },
  investigation_queue: [2, 1, 0].map((index, position) => ({
    id: `example-${position}`, rank: position + 1, component: demoComponents[index], advisory_id: `DEMO-00${position + 1}`,
    severity: position === 2 ? 'MEDIUM' : 'HIGH', priority_score: [78, 27, 15][position], urgent: position === 0,
    known_exploited: position === 0, recommended_action: ['Investigate now', 'Verify exposure', 'Review'][position],
    reachability: {status: position === 0 ? 'verified_reachable' : 'unknown'}, fixed_versions: position === 0 ? ['1.2.4'] : [],
    explanation: { 'CVSS severity': [22, 22, 10][position], 'CISA KEV': position === 0 ? 20 : 0,
      'Reachability': position === 0 ? 20 : 0, 'Dependency exposure': position === 0 ? 2.5 : 5, 'EPSS probability': position === 0 ? 13.5 : 0 },
    explanation_base_value: null, evidence: [], package_health: {},
  })),
};
function includesQuery(values: (string | null | undefined)[], query: string) {
  return query.toLowerCase().trim().split(/\s+/).every(word => values.some(value => value?.toLowerCase().includes(word)));
}
function Severity({ value }: { value: string }) {
  return <span className={`badge severity-${value.toLowerCase()}`}>{labelCase(value)} severity</span>;
}
function FindingDetail({ finding, scores, example, close, save, busy, feedback }: {
  finding: Finding; scores?: Record<string, MethodScore>; example: boolean; close: () => void; save: (event: FormEvent<HTMLFormElement>) => void;
  busy: boolean; feedback: string;
}) {
  const review = useRef<HTMLTextAreaElement>(null);
  const { component, reachability: reach } = finding;
  const drivers = Object.entries(finding.explanation).filter(([, value]) => value !== 0)
    .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  return <aside id="finding-details" className="detail" aria-label="Finding details" tabIndex={-1}>
    <header className="detail-header">
      <div><p className="eyebrow">Finding #{finding.rank}</p><h2>{component.name}</h2></div>
      <button className="icon-button" aria-label="Close finding details" onClick={close}><Icon name="close" /></button>
    </header>
    <div className="badges"><Severity value={finding.severity} /><span className="badge">{finding.advisory_id}</span>
      <span className="badge">{component.dependency_depth == null ? 'Unknown dependency depth' : component.dependency_depth === 0 ? 'Application root' :
        component.dependency_depth === 1 ? 'Direct dependency' : 'Transitive dependency'}</span></div>
    {!example && <section><h3>Human review</h3>
      <form onSubmit={save}>
        <fieldset className="review-priority" disabled={busy}>
          <legend>Choose a review priority</legend>
          {['Monitor', 'Normal', 'High', 'Immediate'].map((label, priority) =>
            <label className="review-choice" key={label}>
              <input type="radio" name="priority" value={priority} required />
              <span>{priority} · {label}</span>
            </label>
          )}
        </fieldset>
        <label>Review note<textarea ref={review} name="note" rows={3} required maxLength={2000} /></label>
        <button className="primary" disabled={busy}>Save review</button>
        {feedback && <p role="status">{feedback}</p>}
      </form></section>}
    <section>
      <h3>{finding.rank === 1 ? 'Why this ranks first' : 'Why this ranks here'}</h3>
      {finding.reason && <p>{finding.reason}</p>}
      <p>{finding.known_exploited ? 'Known exploitation takes precedence in the investigation queue. ' : ''}
        {drivers.length ? `Largest score contributions: ${drivers.slice(0, 3).map(([name]) => name).join(', ')}.` : 'This finding has limited scoring evidence.'}</p>
      <details><summary>Score breakdown <strong>{finding.priority_score.toFixed(1)}</strong></summary>
        <dl>{finding.explanation_base_value != null && <div><dt>Model base value</dt><dd>{finding.explanation_base_value.toFixed(3)}</dd></div>}
          {Object.entries(finding.explanation).map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value.toFixed(2)}</dd></div>)}</dl>
      </details>
      {scores && <div className="method-breakdown">{Object.entries(rankers).map(([id, name]) => {
        const result = scores[id];
        return <details key={id}>
          <summary>{name} · {result?.score?.toFixed(2) ?? 'Unavailable'}</summary>
          {result?.reason && <p>{result.reason}</p>}
          <dl>{result?.base_value != null && <div><dt>Model base value</dt><dd>{result.base_value.toFixed(3)}</dd></div>}
            {Object.entries(result?.explanation ?? {}).filter(([, value]) => value !== 0)
              .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]))
              .map(([feature, value]) => <div key={feature}><dt>{feature}</dt><dd>{value.toFixed(3)}</dd></div>)}
          </dl>
        </details>;
      })}</div>}
    </section>
    <section>
      <h3>{finding.known_exploited ? 'Known exploitation evidence' : 'Advisory evidence'}</h3>
      {finding.evidence.find(item => item.summary)?.summary && <p>{finding.evidence.find(item => item.summary)?.summary}</p>}
      {finding.aliases?.length ? <p>Advisory IDs · {finding.aliases.join(', ')}</p> : null}
      {example ? <p>{finding.known_exploited ? 'This example illustrates how a known-exploitation signal appears.' : 'Illustrative advisory used in the example workspace.'}</p> :
        finding.evidence.length ? <ul className="evidence-list">{finding.evidence.map((item, i) => <Evidence item={item} key={i} />)}</ul> :
          <p>Source records are unavailable for this finding.</p>}
      {!example && finding.known_exploited == null && <p className="muted">Known exploitation status is unknown.</p>}
    </section>
    <section>
      <h3>File locations in your project</h3>
      {component.dependency_locations?.length ? <ul className="evidence-list">
        {component.dependency_locations.map(location => <li key={location}><code>{location}</code></li>)}
      </ul> : <p className="muted">No dependency file location was recorded for this finding.</p>}
      {reach.symbol_evidence?.length ? <><h4>Affected-symbol call sites</h4><ul className="evidence-list">
        {reach.symbol_evidence.map((site, i) =>
          <li key={i}><code>{site.file}:{site.line}</code> · {site.symbol}</li>)}
      </ul></> : <p className="muted">A dependency declaration identifies the affected version. Source call sites require separate evidence.</p>}
    </section>
    <section>
      <h3>Dependency path</h3>
      {component.dependency_path.length ? <ol className="path">{component.dependency_path.map((name, i) =>
        <li key={i} style={{paddingInlineStart: Math.min(i, 4) * 12}}>{i ? '↳ ' : ''}{name}{i === component.dependency_path.length - 1 && component.version ? ` · v${component.version}` : ''}</li>)}</ol> :
        <p>No path from a declared application root.</p>}
      <p className="muted">{reachability[reach.status] ?? labelCase(reach.status)}</p>
    </section>
    <section>
      <h3>Recommended action</h3><p>{finding.finding_type === 'source' ?
        'Inspect the highlighted line and trace where its input comes from.' :
        'Review how the application uses this dependency and check applicable fixes.'}</p>
      {finding.fixed_versions.length > 0 && <p>Reported fixed versions · {finding.fixed_versions.join(', ')}</p>}
      {!example && <button className="primary" onClick={() => review.current?.focus()}>{finding.recommended_action}</button>}
    </section>
    {Object.entries(finding.package_health).some(([, value]) => value != null && typeof value !== 'object') && <section>
      <h3>Package health</h3><dl>{Object.entries(finding.package_health).filter(([, value]) => value != null && typeof value !== 'object')
        .map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{String(value)}</dd></div>)}</dl>
    </section>}

  </aside>;
}

function ProjectHistoryRow({ item, open, busy, reveal, select, remove }: {
  item: Project; open: boolean; busy: boolean; reveal: (open: boolean) => void;
  select: () => void; remove: () => void;
}) {
  const width = 84;
  const [offset, setOffset] = useState<number>();
  const press = useRef<{id: number; x: number; y: number; swiping: boolean} | undefined>(undefined);
  const suppressClick = useRef(false);
  const projectButton = useRef<HTMLButtonElement>(null);
  const deleteButton = useRef<HTMLButtonElement>(null);

  return <div className="project-history-line"><div className="project-history-item">
    <button ref={deleteButton} className="project-delete" disabled={busy || !open} tabIndex={open ? 0 : -1}
      aria-hidden={!open} aria-label={`Delete project ${item.name}`} onClick={remove}
      onKeyDown={event => {
        if (event.key === 'Escape' || event.key === 'ArrowRight') {
          event.preventDefault();
          reveal(false);
          projectButton.current?.focus();
        }
      }}>Delete</button>
    <button ref={projectButton} className="project-row" disabled={busy}
      aria-describedby="history-swipe-help"
      style={{transform: `translateX(${offset ?? (open ? -width : 0)}px)`, transition: offset === undefined ? undefined : 'none'}}
      onPointerDown={event => {
        if (!event.isPrimary || event.button !== 0) return;
        press.current = {id: event.pointerId, x: event.clientX, y: event.clientY, swiping: false};
        suppressClick.current = false;
      }}
      onPointerMove={event => {
        const start = press.current;
        if (!start || start.id !== event.pointerId) return;
        const dx = event.clientX - start.x;
        const dy = event.clientY - start.y;
        if (!start.swiping && Math.abs(dy) > 10 && Math.abs(dy) > Math.abs(dx)) {
          press.current = undefined;
          return;
        }
        if (!start.swiping && Math.abs(dx) > 8 && Math.abs(dx) > Math.abs(dy)) {
          start.swiping = true;
          suppressClick.current = true;
          event.currentTarget.setPointerCapture(event.pointerId);
        }
        if (start.swiping) setOffset(Math.max(-width, Math.min(0, (open ? -width : 0) + dx)));
      }}
      onPointerUp={event => {
        const start = press.current;
        press.current = undefined;
        setOffset(undefined);
        if (start?.swiping) {
          const dx = event.clientX - start.x;
          if (dx < -34) reveal(true);
          else if (dx > 34) reveal(false);
        }
      }}
      onPointerCancel={() => { press.current = undefined; setOffset(undefined); }}
      onClick={event => {
        if (event.detail && suppressClick.current) return;
        if (open) reveal(false);
        else select();
      }}
      onKeyDown={event => {
        if (event.key === 'ArrowLeft' || event.key === 'ArrowRight' || event.key === 'Escape') {
          event.preventDefault();
          reveal(event.key === 'ArrowLeft');
          if (event.key === 'ArrowLeft') {
            window.requestAnimationFrame(() => deleteButton.current?.focus());
          }
        }
      }}>
      <Icon name="folder" /><span>{item.name}</span><Icon name="arrow" />
    </button>
  </div><button className="text-button project-actions" disabled={busy}
    aria-label={`Actions for ${item.name}`} aria-expanded={open} onClick={() => reveal(!open)}>Actions</button></div>;
}

function App() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [revealedProject, setRevealedProject] = useState('');
  const [project, setProject] = useState('');
  const [file, setFile] = useState<File>();
  const [folder, setFolder] = useState<Awaited<ReturnType<typeof readProjectFolder>>>([]);
  const [readingFolder, setReadingFolder] = useState(false);
  const [comparison, setComparison] = useState<{ scanId: string; data: Comparison }>();
  const [comparisonError, setComparisonError] = useState('');
  const [scan, setScan] = useState<Scan>();
  const [example, setExample] = useState(false);
  const [selected, setSelected] = useState('');
  const [detailOpen, setDetailOpen] = useState(true);
  const [severity, setSeverity] = useState('');
  const [urgentOnly, setUrgentOnly] = useState(false);
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const [view, setView] = useState<View>('Investigation queue');
  const [uploadOpen, setUploadOpen] = useState(false);
  const [evaluation, setEvaluation] = useState<Evaluation>();
  const [evaluationMessage, setEvaluationMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [scanProgress, setScanProgress] = useState('');
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  useEffect(() => {
    let disposed = false;
    async function load() {
      try {
        const items = await api<Project[]>('/projects');
        if (disposed) return;
        setProjects(items);
        if (!items.length) {
          setExample(true);
          return;
        }
        const current = items.find(item => item.id === window.localStorage.getItem('sentinel.project')) ?? items[0];
        setProject(current.id);
        const history = await api<{id: string}[]>(`/projects/${current.id}/scans`);
        if (history.length) {
          const result = await api<Scan>(`/scans/${history[0].id}`);
          if (!disposed) show(result);
        }
      } catch (failure) {
        if (!disposed) setError(failure instanceof Error ? failure.message : String(failure));
      }
    }
    void load();
    return () => { disposed = true; };
  }, []);
  useEffect(() => {
    if (view !== 'Model evaluation') return;
    setEvaluationMessage('Loading model evaluation…');
    api<Evaluation>('/models/evaluation').then(result => {
      setEvaluation(result);
      setEvaluationMessage('');
    }).catch(failure => setEvaluationMessage(failure.message));
  }, [view]);

  const scanId = example ? undefined : scan?.scan_id;
  useEffect(() => {
    setComparisonError('');
    if (!scanId) return;
    const controller = new AbortController();
    api<Comparison>(`/scans/${scanId}/ranking-comparison`, { signal: controller.signal })
      .then(data => setComparison({ scanId, data }))
      .catch(failure => { if (!controller.signal.aborted) setComparisonError(failure.message); });
    return () => controller.abort();
  }, [scanId]);
  const scores = comparison?.scanId === scanId ? comparison?.data : undefined;

  function show(result?: Scan) {
    setScan(result);
    setSeverity('');
    setUrgentOnly(false);
    setQuery('');
    setPage(0);
    setSelected(result?.investigation_queue[0]?.id ?? '');
    setDetailOpen(true);
    setFeedback('');
  }
  async function run(task: () => Promise<void>) {
    setBusy(true);
    setError('');
    try { await task(); }
    catch (failure) { setError(failure instanceof Error ? failure.message : String(failure)); }
    finally { setBusy(false); }
  }
  function activateProject(id: string) {
    setProject(id);
    setExample(false);
    if (id) window.localStorage.setItem('sentinel.project', id);
    else window.localStorage.removeItem('sentinel.project');
  }
  function removeProject(item: Project) {
    if (!window.confirm(`Delete "${item.name}" and its saved uploads, scans, findings, and reviews from Sentinel?`)) return;
    void run(async () => {
      await api<void>(`/projects/${item.id}`, { method: 'DELETE' });
      setRevealedProject('');
      setProjects(current => current.filter(project => project.id !== item.id));
      if (project === item.id) {
        activateProject('');
        show();
      }
    });
  }
  function chooseProject(id: string, goToQueue = false) {
    activateProject(id);
    show();
    if (goToQueue) setView('Investigation queue');
    if (!id) return;
    void run(async () => {
      const history = await api<{ id: string }[]>(`/projects/${id}/scans`);
      if (history.length) show(await api<Scan>(`/scans/${history[0].id}`));
    });
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file && !folder.length) return;
    void run(async () => {
      const body = new FormData();
      if (file) body.append('file', file);
      folder.forEach(item => body.append('files', item.file, item.path));
      const uploaded = await api<{project: Project; job: ScanJob}>('/project-scans', { method: 'POST', body });
      setProjects(current => [...current, uploaded.project]);
      activateProject(uploaded.project.id);
      show();
      let job = uploaded.job;
      try {
        while (job.status === 'queued' || job.status === 'running') {
          setScanProgress(job.status === 'queued' ? 'Scan queued. Keep the local worker running.' : 'Analyzing the SBOM offline…');
          await new Promise(resolve => window.setTimeout(resolve, 1000));
          job = await api<ScanJob>(`/jobs/${job.id}`);
        }
        if (!job.scan_id) throw new Error(job.error ?? 'Scan job failed.');
        setExample(false);
        show(await api<Scan>(`/scans/${job.scan_id}`));
        setView('Investigation queue');
        setUploadOpen(false);
        setFile(undefined);
        setFolder([]);
      } finally {
        setScanProgress('');
      }
    });
  }
  function openExample() {
    setExample(true);
    setSelected(demo.investigation_queue[0].id);
    setDetailOpen(true);
    setQuery('');
    setSeverity('');
    setUrgentOnly(false);
    setPage(0);
    setView('Investigation queue');
  }
  function newScan() {
    if (example) activateProject(project);
    setUploadOpen(true);
  }
  function navigate(next: View) {
    setRevealedProject('');
    setQuery('');
    setSeverity('');
    setUrgentOnly(false);
    setFeedback('');
    setPage(0);
    setView(next);
  }

  const active = example ? demo : scan;
  const queueView = view === 'Investigation queue' || view === 'Vulnerabilities';
  const queue = active?.investigation_queue.filter(item => (!severity || item.severity === severity) &&
    (!urgentOnly || item.urgent) &&
    includesQuery([item.component.name, item.component.version, item.component.purl, item.advisory_id, ...(item.component.dependency_locations ?? []), ...(item.aliases ?? [])], query)) ?? [];
  const pageSize = 10;
  const visible = queue.slice(page * pageSize, (page + 1) * pageSize);
  const finding = detailOpen && queueView ? visible.find(item => item.id === selected) ?? visible[0] : undefined;
  const projectName = active?.project ?? projects.find(item => item.id === project)?.name ?? 'Local workspace';
  const riskSection = ['Overview', 'Dependency graph', 'Investigation queue'].includes(view);
  const reportBase = scan && `/api/v1/scans/${scan.scan_id}/reports`;

  function openFinding(id: string) {
    setSelected(id);
    setDetailOpen(true);
    setFeedback('');
    window.requestAnimationFrame(() => {
      const detail = document.getElementById('finding-details');
      detail?.focus({ preventScroll: true });
      if (window.matchMedia('(max-width: 1040px)').matches) detail?.scrollIntoView({ block: 'start' });
    });
  }

  function saveReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!finding || example) return;
    const fields = new FormData(event.currentTarget);
    const priority = fields.get('priority');
    if (priority === null) return;
    void run(async () => {
      await api(`/findings/${finding.id}/feedback`, post({ priority: Number(priority), note: fields.get('note') }));
      setFeedback('Review saved.');
    });
  }

  return <div className="workspace">
    <aside className="sidebar">
      <button className="brand" onClick={() => navigate('Projects')} aria-label="SBOM Sentinel projects">
        <Icon name="shield" /><span>SBOM <b>Sentinel</b></span>
      </button>
      <nav aria-label="Workspace">
        {sidebar.map(item => <button key={item.label} onClick={() => navigate(item.view)}
          aria-current={(item.label === 'Dependency risk' ? riskSection :
            item.view !== 'Investigation queue' && item.view === view) ? 'page' : undefined}>
          <Icon name={item.icon} />{item.label}</button>)}
      </nav>
      <div className="sidebar-footer"><span />Local workspace</div>
    </aside>
    <div className="application">
      <header className="topbar">
        <div className="breadcrumbs"><button onClick={() => navigate('Projects')}>Projects</button>
          <span aria-hidden="true">›</span><span>{projectName}</span><span aria-hidden="true">›</span>
          <strong>{riskSection ? 'Dependency risk' : view}</strong>
        </div>
        <form className="search" role="search" onSubmit={event => {
          event.preventDefault();
          if (!queueView && view !== 'SBOM inventory') setView('Investigation queue');
        }}>
          <Icon name="search" /><input type="search" aria-label="Search dependencies or advisories" placeholder="Search dependencies, CVEs…"
            value={query} onChange={event => {
              setQuery(event.target.value); setPage(0); setFeedback('');
              if (!queueView && view !== 'SBOM inventory') setView('Investigation queue');
            }} />
        </form>
        <div className="scan-actions">
          <button className="secondary new-scan" onClick={() => uploadOpen ? setUploadOpen(false) : newScan()}
            aria-expanded={uploadOpen} disabled={busy}><Icon name="plus" />New scan</button>
          {uploadOpen && <form className="panel upload-project" onSubmit={submit}>
            <label className="upload-drop" onDragOver={event => event.preventDefault()} onDrop={event => {
              event.preventDefault();
              if (busy || readingFolder) return;
              const {items, files} = event.dataTransfer;
              if (items.length > 1 || files.length > 1) {
                setError('Drop one folder, ZIP, or file at a time.');
                return;
              }
              const entry = items[0]?.webkitGetAsEntry?.();
              if (entry?.isDirectory) {
                setFile(undefined);
                setFolder([]);
                setError('');
                setReadingFolder(true);
                void readProjectFolder(entry).then(found => {
                  setFolder(found);
                  if (!found.length) setError('No supported files found in this folder.');
                }).catch(failure => setError(failure instanceof Error ? failure.message : 'Could not read this folder. Try a ZIP.'))
                  .finally(() => setReadingFolder(false));
              } else if (files[0]?.size || (files[0] && entry?.isFile)) {
                setError('');
                setFolder([]);
                setFile(files[0]);
              } else {
                setError('Could not read the drop. If your browser does not support folders, ZIP the folder and choose it here.');
              }
            }}>
              <span>Project upload</span>
              <input type="file" aria-label="Project upload" disabled={busy || readingFolder}
                accept=".zip,.json,.txt,.yaml,.py,.js,.jsx,.mjs,.cjs"
                onChange={event => {
                  const chosen = event.target.files?.[0];
                  if (!chosen) return;
                  setError(''); setFolder([]); setFile(chosen);
                }} />
              <span className="muted">Drop a folder, ZIP, or file here. Click to choose a ZIP or file.</span>
            </label>
            {readingFolder && <p role="status">Reading folder…</p>}
            {file && <p><strong>Selected:</strong> {file.name}</p>}
            {folder.length > 0 && <p><strong>Selected:</strong> {folder.length} supported files</p>}
            <button className="primary" disabled={busy || readingFolder || (!file && !folder.length)}>Scan project</button>
          </form>}
        </div>
      </header>
      {(scanProgress || error) && <div className="notice-area">
        {error && <p role="alert" className="error">{error}</p>}
        {scanProgress && <p role="status" className="muted">{scanProgress}</p>}
      </div>}
      <div className={`content-grid ${finding ? 'has-detail' : ''}`}>
        <main>
          <header className="project-heading"><p className="eyebrow">Project</p>
            <div><h1>{projectName}</h1>{example && <span className="badge example-badge">Illustrative example</span>}</div>
          </header>
          <nav className="tabs" aria-label="Project views">{tabs.map(tab => <button key={tab} onClick={() => navigate(tab)}
            aria-current={tab === view ? 'page' : undefined}>{tab === 'Dependency graph' ? 'Dependencies' : tab}</button>)}</nav>
          <div className="content">
            <div className="view-heading"><h2>{view}</h2>
              {queueView && <p>Prioritized dependencies based on vulnerability severity, exploitation evidence, and application context.</p>}
              {example && <p className="example-note">Fictional findings · Run an offline scan to see results for your SBOM.</p>}
            </div>
            {view === 'Projects' ? <section className="panel project-list">
              {projects.length ? <>
                <p id="history-swipe-help" className="muted">Click Actions or swipe a project left to reveal Delete.</p>
                {projects.map(item => <ProjectHistoryRow key={item.id} item={item} open={revealedProject === item.id}
                  busy={busy} reveal={open => setRevealedProject(open ? item.id : '')}
                  select={() => { setRevealedProject(''); chooseProject(item.id, true); }}
                  remove={() => removeProject(item)} />)}
              </> :
                <p className="muted">Your saved projects will appear here after your first upload.</p>}
              <div className="actions"><button className="primary" onClick={newScan}>New scan</button>
                <button className="secondary" onClick={openExample}>Open example</button></div>
            </section> : view === 'Settings' ? <section className="panel">
              <h3>Ranking comparison</h3>
              <p>Every scan compares Weighted baseline, CVSS, Maintenance rank sum, and XGBoost. The investigation queue uses weighted priority and known exploitation to order findings.</p>
              <p className="muted">Scans use intelligence snapshots stored on this machine.</p>
              <button className="secondary" onClick={() => navigate('Model evaluation')}>Model evaluation</button>
            </section> : view === 'Model evaluation' ? <section className="panel">
              {evaluationMessage && <p role="status">{evaluationMessage}</p>}
              {!evaluation && <p>To generate the local demonstration, install the ML requirements and run <code>python -m sbom_sentinel.demo_model</code> from the repository root, then reopen this page.</p>}
              {evaluation && <div className="table"><p>{evaluation.label_source === 'synthetic_demo' ? 'Synthetic demo · workflow check only' : 'Human-reviewed evaluation'} · {evaluation.scan_groups} scan groups</p><table>
                <thead><tr><th>Method</th>{Object.keys(Object.values(evaluation.metrics)[0] ?? {}).map(metric => <th key={metric}>{metric}</th>)}</tr></thead>
                <tbody>{Object.entries(evaluation.metrics).map(([name, metrics]) => <tr key={name}><td>{rankers[name] ?? name}</td>
                  {Object.keys(Object.values(evaluation.metrics)[0] ?? {}).map(metric => <td key={metric}>{metrics[metric]?.toFixed(3) ?? '—'}</td>)}</tr>)}</tbody>
              </table></div>}
            </section> : !active ? <section className="panel empty">
              <p>Choose a project ZIP or dependency file to find and rank vulnerabilities.</p>
              <div className="actions"><button className="primary" onClick={newScan}>Upload project</button>
                <button className="secondary" onClick={openExample}>Open example</button></div>
            </section> : view === 'Overview' ? <section>
              <div className="stats">{([['Components', active.summary.total_components], ['Findings', active.summary.total_findings],
                ['Urgent', active.summary.urgent_findings], ['OSV snapshot coverage', active.summary.components_with_osv_coverage]] as const)
                .map(([label, value]) => <div className="panel" key={label}><span>{label}</span><strong>{example && label === 'OSV snapshot coverage' ? '—' : value}</strong></div>)}</div>
              <section className="panel"><h3>Analysis context</h3><p>Saved queue order · {rankers[active.ranking_method] ?? active.ranking_method}</p>
                {active.coverage_status && <p>Coverage · {{complete_for_inventory: 'All inventory entries covered',
                  partial: 'Partial coverage', no_coverage: 'No scannable inventory or source'}[active.coverage_status]}</p>}
                <p>Local snapshots · {Object.keys(active.sources).join(', ') || (example ? 'Illustrative example' : 'None loaded')}</p>
                {active.source_scan && <><p>Source files scanned · {active.source_scan.files_scanned}</p>
                  {active.source_scan.parse_errors.length > 0 && <p>Could not parse · {active.source_scan.parse_errors.join(', ')}</p>}</>}
                <button className="secondary" onClick={() => navigate('Investigation queue')}>Open investigation queue</button></section>
            </section> : view === 'Reports' ? <section className="panel">
              <h3>Investigation exports</h3>
              {example || !reportBase ? <p>Run a real scan to generate downloadable reports.</p> : <div className="actions">
                <a className="secondary" href={reportBase}>Export JSON</a>
                <a className="secondary" href={`${reportBase}?format=csv`}>Export CSV</a>
                <a className="secondary" href={`${reportBase}?format=html`}>Export HTML</a>
                {scan.investigation_queue.some(item => item.component.purl) && <a className="secondary" href={`${reportBase}?format=vex`}>Export OpenVEX</a>}
                <a className="secondary" href={`/api/v1/scans/${scan.scan_id}/labels`}>Export reviewed labels</a>
              </div>}
            </section> : view === 'Dependency graph' ? <section className="panel">
              <Graph key={active.scan_id} graph={active.graph} findings={active.investigation_queue} />
            </section> : view === 'SBOM inventory' ? <section className="table framed"><table><thead><tr>
              <th>Package</th><th>Version</th><th>Depth</th><th>Package URL</th></tr></thead>
              <tbody>{active.components.filter(c => includesQuery([c.name, c.version, c.purl], query)).map(c => <tr key={c.ref}>
                <td>{c.name}</td><td>{c.version ?? 'Unknown'}</td><td>{c.dependency_depth ?? 'Unknown'}</td><td>{c.purl ?? 'Unknown'}</td>
              </tr>)}</tbody></table></section> :
            <section aria-label="Investigation findings">
              <div className="filters">
                <label>Severity<select value={severity} onChange={event => { setSeverity(event.target.value); setPage(0); setFeedback(''); }}>
                  <option value="">All severities</option>{[...new Set(active.investigation_queue.map(item => item.severity))].sort().map(value =>
                    <option key={value} value={value}>{labelCase(value)}</option>)}
                </select></label>
                <label className="check"><input type="checkbox" checked={urgentOnly} onChange={event => {
                  setUrgentOnly(event.target.checked); setPage(0); setFeedback('');
                }} />Urgent only</label>
                <span className="muted result-count">{queue.length} {queue.length === 1 ? 'finding' : 'findings'}</span>
              </div>
              {comparisonError && <p role="alert">Could not load ranking comparison. {comparisonError}</p>}
              {scores?.demo_model && <p className="muted">XGBoost uses a synthetic demo model. Its output is for workflow testing.</p>}
              {scores?.model_error && <p className="muted">XGBoost unavailable · {scores.model_error}</p>}
              <div className="table framed"><table className="findings">
                <thead><tr><th>Priority</th><th>Package</th><th>Evidence</th>{Object.entries(rankers).map(([id, label]) => <th key={id}>{label}</th>)}<th>Action</th></tr></thead>
                <tbody>{visible.map(item => <tr key={item.id} className={item.id === finding?.id ? 'selected' : ''}>
                  <td><button type="button" className="finding-link rank-link" aria-label={`Open priority ${item.rank}`}
                    aria-pressed={item.id === finding?.id} onClick={() => openFinding(item.id)}>{item.rank}</button></td>
                  <td><button type="button" className="finding-link" aria-label={`Open finding ${item.rank} for ${item.component.name}`}
                    aria-pressed={item.id === finding?.id} onClick={() => openFinding(item.id)}>{item.component.name}</button><small>{item.advisory_id}{item.component.version && ` · v${item.component.version}`}</small></td>
                  <td>{item.known_exploited ? 'Known exploitation' : `${labelCase(item.severity)} severity`}
                    <small>{item.finding_type === 'source' ? 'Static source finding' : reachability[item.reachability.status] ?? labelCase(item.reachability.status)}</small>
                    {(item.reason || item.evidence.find(record => record.summary)?.summary) && <small>{item.reason || item.evidence.find(record => record.summary)?.summary}</small>}
                    {item.fixed_versions.length > 0 && <small>Reported fixes · {item.fixed_versions.join(', ')}</small>}
                  </td>
                  {Object.keys(rankers).map(method => {
                    const score = scores?.findings[item.id]?.[method];
                    return <td key={method}>{score?.score?.toFixed(2) ?? (example && method === 'baseline'
                      ? item.priority_score.toFixed(2) : '—')}{score?.reason && <small>{score.reason}</small>}</td>;
                  })}
                  <td><button className={item.urgent ? 'primary' : 'secondary'} aria-pressed={item.id === finding?.id}
                    onClick={() => openFinding(item.id)}>{item.recommended_action}</button></td>
                </tr>)}
                  {!queue.length && <tr><td colSpan={8}>{active.investigation_queue.length ? <>
                    <p>No findings match the current filters.</p>
                    <button className="secondary" onClick={() => {
                      setQuery(''); setSeverity(''); setUrgentOnly(false); setPage(0);
                    }}>Clear filters</button>
                  </> : <div className="queue-empty">
                    <strong>Scan complete · 0 findings</strong>
                    <p>{active.source_scan?.files_scanned ?? 0} source files checked · {active.summary.components_with_osv_coverage} of {active.summary.total_components} dependencies covered by advisory snapshots.</p>
                    {active.source_scan?.parse_errors.length ? <p>{active.source_scan.parse_errors.length} source files could not be parsed.</p> : null}
                    {active.summary.total_components === 0 ? <p>Include a lockfile, pinned requirements, or an SBOM to check dependency vulnerabilities.</p> : null}
                    <button className="secondary" onClick={() => navigate('Overview')}>View scan coverage</button>
                  </div>}</td></tr>}
                </tbody>
              </table></div>
              {queue.length > pageSize && <div className="pagination">
                <button className="secondary" disabled={page === 0} onClick={() => { setPage(page - 1); setFeedback(''); }}>Previous</button>
                <span>{page + 1} / {Math.ceil(queue.length / pageSize)}</span>
                <button className="secondary" disabled={(page + 1) * pageSize >= queue.length}
                  onClick={() => { setPage(page + 1); setFeedback(''); }}>Next</button></div>}
              {!example && <button className="text-button" onClick={() => navigate('Reports')}>Reports and exports <Icon name="arrow" /></button>}
            </section>}
          </div>
        </main>
        {finding && <FindingDetail key={finding.id} finding={finding} scores={scores?.findings[finding.id]} example={example} feedback={feedback}
          close={() => setDetailOpen(false)} save={saveReview} busy={busy} />}
      </div>
    </div>
  </div>;
}

createRoot(document.getElementById('root')!).render(<App />);
