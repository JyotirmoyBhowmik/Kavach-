import { useState } from 'react';
import { Columns3 } from 'lucide-react';
import type { OptionalColumnDef } from '../lib/columnVisibility';
import type { TableDensity } from '../lib/tableDensity';

interface TableViewControlsProps {
  density: TableDensity;
  onDensityChange: (next: TableDensity) => void;
  columns: readonly OptionalColumnDef[];
  hiddenColumns: readonly string[];
  onToggleColumn: (columnId: string) => void;
  onResetColumns: () => void;
}

export function TableViewControls({
  density,
  onDensityChange,
  columns,
  hiddenColumns,
  onToggleColumn,
  onResetColumns,
}: TableViewControlsProps) {
  const [open, setOpen] = useState(false);

  return (
    <div className="relative flex flex-wrap items-center gap-2">
      <div
        role="group"
        aria-label="Table density"
        className="inline-flex rounded-md border border-slate-300 bg-slate-50 p-0.5"
      >
        {(['comfortable', 'compact'] as const).map((mode) => (
          <button
            key={mode}
            type="button"
            aria-pressed={density === mode}
            onClick={() => {
              onDensityChange(mode);
            }}
            className={`rounded px-2 py-0.5 text-[11px] font-medium capitalize ${
              density === mode ? 'bg-slate-900 text-white' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {mode}
          </button>
        ))}
      </div>

      <button
        type="button"
        aria-expanded={open}
        onClick={() => {
          setOpen((prev) => !prev);
        }}
        className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
      >
        <Columns3 className="h-3.5 w-3.5" aria-hidden="true" />
        <span>
          Columns{hiddenColumns.length > 0 ? ` (${String(hiddenColumns.length)} hidden)` : ''}
        </span>
      </button>

      {open && (
        <div
          role="group"
          aria-label="Toggle optional columns"
          className="absolute right-0 top-full z-20 mt-1 w-48 rounded-lg border border-slate-200 bg-white p-2 text-xs shadow-lg"
        >
          <div className="space-y-1">
            {columns.map((col) => {
              const visible = !hiddenColumns.includes(col.id);
              return (
                <label
                  key={col.id}
                  className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-slate-700 hover:bg-slate-50"
                >
                  <input
                    type="checkbox"
                    checked={visible}
                    onChange={() => {
                      onToggleColumn(col.id);
                    }}
                    className="h-3.5 w-3.5 rounded border-slate-300"
                  />
                  <span>{col.label}</span>
                </label>
              );
            })}
          </div>
          {hiddenColumns.length > 0 && (
            <button
              type="button"
              onClick={onResetColumns}
              className="mt-2 w-full rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
            >
              Reset Columns
            </button>
          )}
        </div>
      )}
    </div>
  );
}
