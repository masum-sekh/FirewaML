import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowRight, FileSearch, Search, Shield, ShieldAlert, Sliders } from 'lucide-react';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/src/components/ui/primitives';
import { useAuditEvents, usePolicySnapshot, useThreatIntelligence } from '@/src/hooks/useGatewayQueries';
import { NAV_ITEMS } from '@/src/components/layout/navigation';

interface GlobalSearchModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

interface SearchHit {
  id: string;
  group: 'Pages' | 'Audit Logs' | 'Threat Findings' | 'Policy Rules';
  title: string;
  subtitle: string;
  route: string;
  focusId?: string;
}

export function GlobalSearchModal({ open, onOpenChange }: GlobalSearchModalProps) {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const { data: events = [] } = useAuditEvents();
  const { data: threats } = useThreatIntelligence();
  const { data: policies } = usePolicySnapshot();

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (!open) setQuery('');
  }, [open]);

  const results = useMemo<SearchHit[]>(() => {
    const q = query.trim().toLowerCase();
    const all: SearchHit[] = [];

    for (const nav of NAV_ITEMS) {
      all.push({
        id: `nav_${nav.path}`,
        group: 'Pages',
        title: nav.label,
        subtitle: nav.description,
        route: nav.path,
      });
    }

    for (const evt of events) {
      all.push({
        id: `evt_${evt.event_id}`,
        group: 'Audit Logs',
        title: `${evt.request_id} · ${evt.origin}`,
        subtitle: evt.reason,
        route: '/audit-logs',
        focusId: evt.event_id,
      });
    }

    for (const thr of threats?.findings ?? []) {
      all.push({
        id: `thr_${thr.id}`,
        group: 'Threat Findings',
        title: thr.title,
        subtitle: `${thr.category} · Rule ${thr.ruleId}`,
        route: '/threats',
        focusId: thr.id,
      });
    }

    for (const rule of policies?.rules ?? []) {
      all.push({
        id: `pol_${rule.id}`,
        group: 'Policy Rules',
        title: `${rule.id} · ${rule.name}`,
        subtitle: rule.description,
        route: '/policies',
        focusId: rule.id,
      });
    }

    if (!q) {
      return [
        ...all.filter((item) => item.group === 'Pages').slice(0, 5),
        ...all.filter((item) => item.group === 'Audit Logs').slice(0, 3),
        ...all.filter((item) => item.group === 'Threat Findings').slice(0, 2),
      ];
    }

    return all
      .filter((item) => `${item.title} ${item.subtitle} ${item.group}`.toLowerCase().includes(q))
      .slice(0, 14);
  }, [query, events, threats, policies]);

  const grouped = useMemo(() => {
    const map = new Map<SearchHit['group'], SearchHit[]>();
    for (const hit of results) {
      const existing = map.get(hit.group) ?? [];
      existing.push(hit);
      map.set(hit.group, existing);
    }
    return Array.from(map.entries());
  }, [results]);

  const handleSelect = (hit: SearchHit) => {
    onOpenChange(false);
    navigate(hit.route, {
      state: hit.focusId ? { focusId: hit.focusId } : undefined,
    });
  };

  const GroupIcon = (group: SearchHit['group']) => {
    switch (group) {
      case 'Audit Logs':
        return FileSearch;
      case 'Threat Findings':
        return ShieldAlert;
      case 'Policy Rules':
        return Sliders;
      default:
        return Shield;
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent hideClose className="max-w-xl p-0 gap-0 overflow-hidden">
        <DialogTitle className="sr-only">Global FirewaML Search</DialogTitle>
        <DialogDescription className="sr-only">
          Search across pages, audit logs, threat intelligence findings, and policy rules.
        </DialogDescription>
        <div className="flex items-center gap-3 border-b border-border px-4 py-3">
          <Search className="h-4 w-4 text-muted-foreground shrink-0" aria-hidden="true" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search pages, audit logs, threat findings, or policy IDs..."
            className="flex-1 bg-transparent text-sm text-foreground placeholder:text-muted-foreground focus:outline-none"
          />
          <kbd className="rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
            ESC
          </kbd>
        </div>

        <div className="max-h-105 overflow-y-auto p-2">
          {grouped.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-muted-foreground">
              No matching routes, logs, threats, or policies for "{query}".
            </div>
          ) : (
            grouped.map(([group, hits]) => {
              const Icon = GroupIcon(group);
              return (
                <div key={group} className="mb-2 last:mb-0">
                  <p className="px-3 py-1.5 text-[11px] font-medium text-muted-foreground">
                    {group}
                  </p>
                  <div className="space-y-0.5">
                    {hits.map((hit) => (
                      <button
                        key={hit.id}
                        type="button"
                        onClick={() => handleSelect(hit)}
                        className="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left transition-colors hover:bg-muted/75 focus-visible:bg-muted focus-visible:outline-none cursor-pointer"
                      >
                        <div className="flex items-start gap-2.5 min-w-0">
                          <Icon className="h-4 w-4 text-primary shrink-0 mt-0.5" aria-hidden="true" />
                          <div className="min-w-0">
                            <p className="text-sm font-medium text-foreground truncate">{hit.title}</p>
                            <p className="text-xs text-muted-foreground truncate">{hit.subtitle}</p>
                          </div>
                        </div>
                        <ArrowRight className="h-3.5 w-3.5 text-muted-foreground shrink-0" aria-hidden="true" />
                      </button>
                    ))}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
