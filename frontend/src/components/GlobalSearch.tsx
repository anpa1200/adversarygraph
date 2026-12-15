import { createPortal } from 'react-dom';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { aptApi, attackApi } from '@/api/client';
import { loadReportIndex, type ReportReference } from '@/config/intelligence';
import { useAppStore } from '@/store';
import { safeHref } from '@/utils/url';

export function GlobalSearch() {
  const { domain, version } = useAppStore();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [reports, setReports] = useState<ReportReference[]>([]);
  const input = useRef<HTMLInputElement>(null);
  const { data: groups = [] } = useQuery({ queryKey: ['global-groups', domain, version], queryFn: () => aptApi.groups({ domain, version: version ?? undefined }), enabled: open });
  const { data: techniques = [] } = useQuery({ queryKey: ['global-techniques', domain, version], queryFn: () => attackApi.techniques({ domain, version: version ?? undefined }), enabled: open });

  useEffect(() => { loadReportIndex().then(index => {
    const seen = new Set<string>(); setReports(Object.values(index.byTechnique).flat().filter(report => !seen.has(report.url) && seen.add(report.url)));
  }).catch(() => {}); }, []);
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setOpen(value => !value); }
      if (event.key === 'Escape') setOpen(false);
    };
    const openSearch = () => setOpen(true);
    window.addEventListener('keydown', handler);
    window.addEventListener('adversarygraph:open-search', openSearch);
    return () => {
      window.removeEventListener('keydown', handler);
      window.removeEventListener('adversarygraph:open-search', openSearch);
    };
  }, []);
  useEffect(() => { if (open) setTimeout(() => input.current?.focus(), 0); }, [open]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return { groups: [], techniques: [], reports: [] };
    return {
      groups: groups.filter(item => item.attack_id.toLowerCase().includes(q) || item.name.toLowerCase().includes(q) || item.aliases.some(alias => alias.toLowerCase().includes(q))).slice(0, 7),
      techniques: techniques.filter(item => item.attack_id.toLowerCase().includes(q) || item.name.toLowerCase().includes(q)).slice(0, 8),
      reports: reports.filter(item => item.title.toLowerCase().includes(q) || item.publisher.toLowerCase().includes(q) || item.context.toLowerCase().includes(q)).slice(0, 7),
    };
  }, [groups, query, reports, techniques]);

  return <>
    <button
      onClick={() => setOpen(true)}
      className="flex w-full min-w-0 items-center justify-between gap-2 rounded border border-gray-700 bg-gray-800/60 px-3 py-2 text-xs text-gray-400 hover:text-white"
      title="Search intelligence"
    >
      <span className="min-w-0 truncate">Search intelligence</span>
      <kbd className="shrink-0 font-sans text-[10px] text-gray-600">Ctrl K</kbd>
    </button>
    {open && createPortal(<div className="fixed inset-0 z-[80] bg-black/70 p-4 sm:p-8" onClick={() => setOpen(false)}>
      <div className="mx-auto max-h-[calc(100vh-2rem)] max-w-3xl overflow-hidden rounded-lg border border-gray-700 bg-gray-900 shadow-2xl sm:max-h-[calc(100vh-4rem)]" onClick={event => event.stopPropagation()}>
        <input ref={input} value={query} onChange={event => setQuery(event.target.value)} placeholder="Search actor, alias, TTP, report, publisher, or evidence..."
          className="w-full bg-gray-950 border-b border-gray-700 px-5 py-4 text-base text-white outline-none focus:border-mitre-accent" />
        <div className="max-h-[calc(100vh-8rem)] overflow-y-auto p-4 space-y-5 sm:max-h-[70vh]">
          <Results title="Threat actors">{results.groups.map(item => <button key={item.attack_id} onClick={() => { navigate(`/apt?group=${item.attack_id}`); setOpen(false); }} className="result"><b>{item.name}</b><small>{item.attack_id} · {item.aliases.slice(0, 3).join(', ')}</small></button>)}</Results>
          <Results title="Techniques">{results.techniques.map(item => <button key={item.attack_id} onClick={() => { navigate(`/navigator?technique=${item.attack_id}`); setOpen(false); }} className="result"><b>{item.name}</b><small>{item.attack_id} · {item.tactics.join(', ')}</small></button>)}</Results>
          <Results title="CTI / IR reports">{results.reports.map(item => <a key={item.url} href={safeHref(item.url)} target="_blank" rel="noreferrer" className="result"><b>{item.title}</b><small>{item.publisher} · {item.match_basis}</small></a>)}</Results>
          {!query && <p className="text-sm text-gray-500">Search across live ATT&amp;CK data and the shared 1200km CTI/IR report index.</p>}
        </div>
      </div>
    </div>, document.body)}
  </>;
}

function Results({ title, children }: { title: string; children: React.ReactNode }) {
  return <section><h2 className="text-[10px] uppercase tracking-wide text-gray-500 mb-1">{title}</h2><div className="space-y-1">{children}</div></section>;
}
