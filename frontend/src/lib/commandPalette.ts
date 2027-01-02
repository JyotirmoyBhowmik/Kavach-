import type { ResolvedNavGroup } from './navLayout';
import type { AppRouteId } from '../types/api';

export interface CommandPaletteItem {
  id: AppRouteId;
  label: string;
  groupLabel: string;
  searchText: string;
}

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
