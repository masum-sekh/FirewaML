import React, { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { usePreferences } from '@/src/contexts/PreferencesContext';
import { cn } from '@/src/lib/utils';

export interface DataTableColumn<T> {
  id: string;
  header: string;
  align?: 'left' | 'right';
  sortable?: boolean;
  sortValue?: (row: T) => string | number;
  cell: (row: T) => React.ReactNode;
  className?: string;
}

interface DataTableProps<T> {
  data: T[];
  columns: DataTableColumn<T>[];
  getRowId: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedRowId?: string | null;
  pageSize?: number;
  initialSort?: { columnId: string; direction: 'asc' | 'desc' };
  emptyState?: React.ReactNode;
  className?: string;
}

export function DataTable<T>({
  data,
  columns,
  getRowId,
  onRowClick,
  selectedRowId,
  pageSize = 8,
  initialSort,
  emptyState,
  className,
}: DataTableProps<T>) {
  const { preferences } = usePreferences();
  const [sortState, setSortState] = useState<{ columnId: string; direction: 'asc' | 'desc' } | null>(
    initialSort ?? null
  );
  const [page, setPage] = useState(1);

  const sortedData = useMemo(() => {
    if (!sortState) return data;
    const col = columns.find((c) => c.id === sortState.columnId);
    if (!col || !col.sortValue) return data;
    const copy = [...data];
    copy.sort((a, b) => {
      const av = col.sortValue!(a);
      const bv = col.sortValue!(b);
      if (av === bv) return 0;
      const cmp = av < bv ? -1 : 1;
      return sortState.direction === 'asc' ? cmp : -cmp;
    });
    return copy;
  }, [data, columns, sortState]);

  const totalPages = Math.max(1, Math.ceil(sortedData.length / pageSize));
  const safePage = Math.min(page, totalPages);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return sortedData.slice(start, start + pageSize);
  }, [sortedData, safePage, pageSize]);

  const toggleSort = (columnId: string) => {
    setPage(1);
    setSortState((prev) => {
      if (!prev || prev.columnId !== columnId) {
        return { columnId, direction: 'desc' };
      }
      if (prev.direction === 'desc') {
        return { columnId, direction: 'asc' };
      }
      return null;
    });
  };

  if (data.length === 0 && emptyState) {
    return <>{emptyState}</>;
  }

  const rowPadding = preferences.tableDensity === 'compact' ? 'py-2.5' : 'py-3.5';

  return (
    <div className={cn('neu-raised rounded-2xl overflow-hidden', className)}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-border bg-background/60 text-xs font-medium text-muted-foreground">
              {columns.map((column) => {
                const isSorted = sortState?.columnId === column.id;
                const SortIcon = !isSorted
                  ? ArrowUpDown
                  : sortState.direction === 'asc'
                    ? ArrowUp
                    : ArrowDown;

                return (
                  <th
                    key={column.id}
                    scope="col"
                    className={cn(
                      'px-4 py-3 font-medium whitespace-nowrap',
                      column.align === 'right' && 'text-right',
                      column.className
                    )}
                  >
                    {column.sortable && column.sortValue ? (
                      <button
                        type="button"
                        onClick={() => toggleSort(column.id)}
                        className={cn(
                          'inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors cursor-pointer',
                          column.align === 'right' && 'flex-row-reverse'
                        )}
                      >
                        <span>{column.header}</span>
                        <SortIcon
                          className={cn('h-3.5 w-3.5', isSorted && 'text-accent-text')}
                          aria-hidden="true"
                        />
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {pagedRows.map((row) => {
              const id = getRowId(row);
              const isSelected = selectedRowId === id;
              return (
                <tr
                  key={id}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  onKeyDown={
                    onRowClick
                      ? (e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            onRowClick(row);
                          }
                        }
                      : undefined
                  }
                  tabIndex={onRowClick ? 0 : undefined}
                  className={cn(
                    'transition-colors',
                    onRowClick && 'cursor-pointer hover:bg-accent/45 focus-visible:bg-accent/55 focus-visible:outline-none',
                    isSelected && 'bg-accent/65'
                  )}
                >
                  {columns.map((column) => (
                    <td
                      key={column.id}
                      className={cn(
                        'px-4 text-sm text-foreground align-middle',
                        rowPadding,
                        column.align === 'right' && 'text-right tabular-nums',
                        column.className
                      )}
                    >
                      {column.cell(row)}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {sortedData.length > pageSize && (
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between border-t border-border px-4 py-3 text-xs text-muted-foreground">
          <span className="tabular-nums">
            Showing {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, sortedData.length)} of{' '}
            {sortedData.length} records
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={safePage <= 1}
              aria-label="Previous page"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Previous
            </Button>
            <span className="font-mono text-xs tabular-nums px-1 text-foreground">
              {safePage} / {totalPages}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={safePage >= totalPages}
              aria-label="Next page"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
