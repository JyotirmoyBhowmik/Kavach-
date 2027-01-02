import type { ResolvedNavGroup } from './navLayout';
import type { AppRouteId } from '../types/api';

export interface CommandPaletteItem {
  id: AppRouteId;
  label: string;
  groupLabel: string;
  searchText: string;
}

export interface CommandPalettePrefs {
  pinnedIds: AppRouteId[];
  recentIds: AppRouteId[];
}

export const COMMAND_PALETTE_STORAGE_KEY = 'kavach.commandPalette.prefs.v1';
const MAX_RECENT_ITEMS = 5;

export function buildPaletteItems(groups: readonly ResolvedNavGroup[]): CommandPaletteItem[] {
  const seen = new Set<AppRouteId>();
  const items: CommandPaletteItem[] = [];
  for (const group of groups) {
    for (const item of group.items) {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      items.push({
        id: item.id,
        label: item.label,
        groupLabel: group.label,
        searchText: `${item.label} ${group.label} ${item.id}`.toLowerCase(),
      });
    }
  }
  return items;
}

export function filterPaletteItems(
  items: readonly CommandPaletteItem[],
  query: string,
): CommandPaletteItem[] {
  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return [...items];
  const tokens = trimmed.split(/\s+/);
  return items.filter((item) => tokens.every((token) => item.searchText.includes(token)));
}

export function recordRecentRoute(
  prefs: CommandPalettePrefs,
  routeId: AppRouteId,
): CommandPalettePrefs {
  const nextRecent = [routeId, ...prefs.recentIds.filter((id) => id !== routeId)].slice(
    0,
    MAX_RECENT_ITEMS,
  );
  return { ...prefs, recentIds: nextRecent };
}

export function togglePinnedRoute(
  prefs: CommandPalettePrefs,
  routeId: AppRouteId,
): CommandPalettePrefs {
  const exists = prefs.pinnedIds.includes(routeId);
  const pinnedIds = exists
    ? prefs.pinnedIds.filter((id) => id !== routeId)
    : [...prefs.pinnedIds, routeId];
  return { ...prefs, pinnedIds };
}

export function orderPaletteItems(
  items: readonly CommandPaletteItem[],
  prefs: CommandPalettePrefs,
): CommandPaletteItem[] {
  const byId = new Map(items.map((item) => [item.id, item]));
  const result: CommandPaletteItem[] = [];
  const placed = new Set<AppRouteId>();

  for (const id of prefs.pinnedIds) {
    const item = byId.get(id);
    if (item && !placed.has(id)) {
      result.push(item);
      placed.add(id);
    }
  }
  for (const id of prefs.recentIds) {
    const item = byId.get(id);
    if (item && !placed.has(id)) {
      result.push(item);
      placed.add(id);
    }
  }
  for (const item of items) {
    if (!placed.has(item.id)) {
      result.push(item);
      placed.add(item.id);
    }
  }
  return result;
}

export function loadPalettePrefs(): CommandPalettePrefs {
  try {
    const raw = window.localStorage.getItem(COMMAND_PALETTE_STORAGE_KEY);
    if (!raw) return { pinnedIds: [], recentIds: [] };
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) {
      return { pinnedIds: [], recentIds: [] };
    }
    const obj = parsed as Partial<CommandPalettePrefs>;
    return {
      pinnedIds: Array.isArray(obj.pinnedIds) ? obj.pinnedIds : [],
      recentIds: Array.isArray(obj.recentIds) ? obj.recentIds : [],
    };
  } catch {
    return { pinnedIds: [], recentIds: [] };
  }
}

export function savePalettePrefs(prefs: CommandPalettePrefs): void {
  try {
    window.localStorage.setItem(COMMAND_PALETTE_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}
