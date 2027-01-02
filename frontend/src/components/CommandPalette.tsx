import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Clock, CornerDownLeft, Pin, Search, X, type LucideIcon } from 'lucide-react';
import {
  buildPaletteItems,
  filterPaletteItems,
  orderPaletteItems,
  type CommandPalettePrefs,
} from '../lib/commandPalette';
import type { ResolvedNavGroup } from '../lib/navLayout';
import type { AppRouteId } from '../types/api';

interface CommandPaletteProps {
  groups: readonly ResolvedNavGroup[];
  routeIcons: Record<AppRouteId, LucideIcon>;
  isOpen: boolean;
  prefs: CommandPalettePrefs;
  onTogglePin: (routeId: AppRouteId) => void;
  onClose: () => void;
  onSelectRoute: (routeId: AppRouteId) => void;
}

export function CommandPalette({
  groups,
  routeIcons,
  isOpen,
  prefs,
  onTogglePin,
  onClose,
  onSelectRoute,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const allItems = useMemo(() => buildPaletteItems(groups), [groups]);
  const filtered = useMemo(() => {
    const matched = filterPaletteItems(allItems, query);
    return query.trim() ? matched : orderPaletteItems(matched, prefs);
  }, [allItems, query, prefs]);

  useEffect(() => {
    if (!isOpen) return;
    setQuery('');
    setActiveIndex(0);
    const id = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 0);
    return () => {
      window.clearTimeout(id);
    };
  }, [isOpen]);

  useEffect(() => {
    setActiveIndex((prev) => {
      if (filtered.length === 0) return 0;
      return Math.min(prev, filtered.length - 1);
    });
  }, [filtered.length]);

  if (!isOpen) return null;

  const selectItem = (routeId: AppRouteId) => {
    onSelectRoute(routeId);
    onClose();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((prev) => (prev + 1) % filtered.length);
      }
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((prev) => (prev - 1 + filtered.length) % filtered.length);
      }
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      const target = filtered[activeIndex];
      if (target) {
        selectItem(target.id);
      }
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-900/50 px-4 pt-20"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={onClose}
      onKeyDown={handleKeyDown}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl"
        onClick={(event) => {
          event.stopPropagation();
        }}
      >
        <div className="flex items-center gap-2.5 border-b border-slate-200 px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
            placeholder="Jump to a page or feature..."
            aria-label="Search pages and features"
            className="w-full bg-transparent text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div
          role="listbox"
          aria-label="Matching pages"
          className="max-h-80 overflow-y-auto p-2"
        >
          {filtered.length === 0 ? (
            <p className="px-3 py-6 text-center text-xs text-slate-500">
              No matching pages for &ldquo;{query.trim()}&rdquo;.
            </p>
          ) : (
            filtered.map((item, idx) => {
              const Icon = routeIcons[item.id];
              const isActive = idx === activeIndex;
              const isPinned = prefs.pinnedIds.includes(item.id);
              const isRecent = !isPinned && prefs.recentIds.includes(item.id);
              return (
                <div
                  key={item.id}
                  onMouseEnter={() => {
                    setActiveIndex(idx);
                  }}
                  className={`flex items-center gap-1 rounded-lg px-2 py-1 transition-colors ${
                    isActive
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >
                  <button
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    onClick={() => {
                      selectItem(item.id);
                    }}
                    className="flex flex-1 items-center justify-between gap-3 px-1.5 py-1.5 text-left text-sm min-w-0"
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`h-4 w-4 shrink-0 ${isActive ? 'text-slate-200' : 'text-slate-400'}`}
                        aria-hidden="true"
                      />
                      <span className="truncate font-medium">{item.label}</span>
                      {isPinned && (
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                            isActive
                              ? 'bg-slate-700 text-amber-300'
                              : 'bg-amber-50 text-amber-700'
                          }`}
                        >
                          Pinned
                        </span>
                      )}
                      {isRecent && (
                        <span
                          className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                            isActive
                              ? 'bg-slate-700 text-slate-200'
                              : 'bg-slate-100 text-slate-600'
                          }`}
                        >
                          <Clock className="h-2.5 w-2.5" aria-hidden="true" />
                          <span>Recent</span>
                        </span>
                      )}
                    </span>
                    <span className="flex items-center gap-2 shrink-0">
                      <span
                        className={`text-[11px] ${isActive ? 'text-slate-300' : 'text-slate-400'}`}
                      >
                        {item.groupLabel}
                      </span>
                      {isActive && (
                        <CornerDownLeft className="h-3.5 w-3.5 text-slate-300" aria-hidden="true" />
                      )}
                    </span>
                  </button>
                  <button
                    type="button"
                    aria-label={isPinned ? `Unpin ${item.label}` : `Pin ${item.label}`}
                    onClick={() => {
                      onTogglePin(item.id);
                    }}
                    className={`rounded p-1.5 transition-colors ${
                      isPinned
                        ? isActive
                          ? 'text-amber-300 hover:bg-slate-800'
                          : 'text-amber-600 hover:bg-amber-50'
                        : isActive
                          ? 'text-slate-400 hover:bg-slate-800 hover:text-white'
                          : 'text-slate-300 hover:bg-slate-200 hover:text-slate-700'
                    }`}
                  >
                    <Pin className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-100 bg-slate-50 px-4 py-2 text-[11px] text-slate-500">
          <span>Use ↑/↓ to navigate, Enter to jump</span>
          <span className="font-mono">Esc to close</span>
        </div>
      </div>
    </div>
  );
}
