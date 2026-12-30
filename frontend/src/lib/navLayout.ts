import type { RoutePolicy } from './authDomain';
import type { AppRouteId } from '../types/api';

export type NavGroupId = 'command' | 'exposure' | 'collection' | 'governance';

export interface NavGroupDefinition {
  id: NavGroupId;
  label: string;
  defaultRouteIds: readonly AppRouteId[];
}

export const NAV_GROUP_DEFINITIONS: readonly NavGroupDefinition[] = [
  {
    id: 'command',
    label: 'Command & Overview',
    defaultRouteIds: [
      'platform-console',
      'onboarding',
      'executive',
      'analyst-dashboard',
      'overview',
    ],
  },
  {
    id: 'exposure',
    label: 'Vulnerability & Exposure',
    defaultRouteIds: [
      'assets',
      'exposure',
      'exposure-graph',
      'scans',
      'findings',
      'fix-first',
      'vulnerabilities',
      'assessments',
      'accuracy',
    ],
  },
  {
    id: 'collection',
    label: 'Collection & Agents',
    defaultRouteIds: ['agents', 'agentless', 'collectors', 'connectors', 'integrations'],
  },
  {
    id: 'governance',
    label: 'Identity & Governance',
    defaultRouteIds: [
      'users-teams',
      'compliance',
      'access-control',
      'audit-logs',
      'mfa-security',
      'developer-portal',
      'assistant',
      'architecture',
    ],
  },
];

export interface NavLayoutPreferences {
  groupOrder: NavGroupId[];
  itemOrder: Partial<Record<NavGroupId, AppRouteId[]>>;
  collapsedGroups: NavGroupId[];
}

export interface ResolvedNavGroup {
  id: NavGroupId;
  label: string;
  items: RoutePolicy[];
  collapsed: boolean;
}

const VALID_GROUP_IDS = new Set<NavGroupId>(NAV_GROUP_DEFINITIONS.map((g) => g.id));

const ROUTE_TO_GROUP: ReadonlyMap<AppRouteId, NavGroupId> = new Map(
  NAV_GROUP_DEFINITIONS.flatMap((group) =>
    group.defaultRouteIds.map((routeId) => [routeId, group.id] as const),
  ),
);

export function createDefaultNavPreferences(): NavLayoutPreferences {
  return {
    groupOrder: NAV_GROUP_DEFINITIONS.map((g) => g.id),
    itemOrder: {},
    collapsedGroups: [],
  };
}

export function getNavLayoutStorageKey(userId: string): string {
  return `kavach.nav.layout.v1.${userId || 'default'}`;
}

export function isNavLayoutCustomized(prefs: NavLayoutPreferences): boolean {
  const defaultGroupOrder = NAV_GROUP_DEFINITIONS.map((g) => g.id);
  if (prefs.groupOrder.length !== defaultGroupOrder.length) return true;
  if (prefs.groupOrder.some((id, idx) => id !== defaultGroupOrder[idx])) return true;
  if (Object.values(prefs.itemOrder).some((arr) => arr.length > 0)) return true;
  if (prefs.collapsedGroups.length > 0) return true;
  return false;
}

export function moveItemInArray<T>(
  list: readonly T[],
  index: number,
  direction: 'up' | 'down',
): T[] {
  const targetIndex = direction === 'up' ? index - 1 : index + 1;
  if (index < 0 || index >= list.length || targetIndex < 0 || targetIndex >= list.length) {
    return [...list];
  }
  const next = [...list];
  const moved = next[index];
  const displaced = next[targetIndex];
  if (moved === undefined || displaced === undefined) return next;
  next[index] = displaced;
  next[targetIndex] = moved;
  return next;
}

export function reorderById<T extends string>(list: readonly T[], sourceId: T, targetId: T): T[] {
  if (sourceId === targetId) return [...list];
  const from = list.indexOf(sourceId);
  const to = list.indexOf(targetId);
  if (from === -1 || to === -1) return [...list];
  const next = [...list];
  const [moved] = next.splice(from, 1);
  if (moved === undefined) return [...list];
  next.splice(to, 0, moved);
  return next;
}

function sanitizePreferences(raw: unknown): NavLayoutPreferences {
  const defaults = createDefaultNavPreferences();
  if (!raw || typeof raw !== 'object') return defaults;
  const candidate = raw as Partial<NavLayoutPreferences>;

  const seenGroups = new Set<NavGroupId>();
  const groupOrder: NavGroupId[] = [];
  if (Array.isArray(candidate.groupOrder)) {
    for (const id of candidate.groupOrder) {
      if (VALID_GROUP_IDS.has(id) && !seenGroups.has(id)) {
        seenGroups.add(id);
        groupOrder.push(id);
      }
    }
  }
  for (const def of NAV_GROUP_DEFINITIONS) {
    if (!seenGroups.has(def.id)) {
      groupOrder.push(def.id);
    }
  }

  const itemOrder: Partial<Record<NavGroupId, AppRouteId[]>> = {};
  if (candidate.itemOrder && typeof candidate.itemOrder === 'object') {
    for (const def of NAV_GROUP_DEFINITIONS) {
      const saved = candidate.itemOrder[def.id];
      if (!Array.isArray(saved)) continue;
      const validIds = new Set<AppRouteId>(def.defaultRouteIds);
      const seenItems = new Set<AppRouteId>();
      const cleaned: AppRouteId[] = [];
      for (const routeId of saved) {
        if (validIds.has(routeId) && !seenItems.has(routeId)) {
          seenItems.add(routeId);
          cleaned.push(routeId);
        }
      }
      if (cleaned.length > 0) {
        itemOrder[def.id] = cleaned;
      }
    }
  }

  const collapsedGroups = Array.isArray(candidate.collapsedGroups)
    ? candidate.collapsedGroups.filter((id): id is NavGroupId => VALID_GROUP_IDS.has(id))
    : [];

  return { groupOrder, itemOrder, collapsedGroups: [...new Set(collapsedGroups)] };
}

export function loadNavPreferences(storageKey: string): NavLayoutPreferences {
  try {
    if (typeof window === 'undefined') {
      return createDefaultNavPreferences();
    }
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return createDefaultNavPreferences();
    return sanitizePreferences(JSON.parse(raw));
  } catch {
    return createDefaultNavPreferences();
  }
}

export function saveNavPreferences(storageKey: string, prefs: NavLayoutPreferences): void {
  try {
    if (typeof window === 'undefined') return;
    window.localStorage.setItem(storageKey, JSON.stringify(prefs));
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

export function clearNavPreferences(storageKey: string): void {
  try {
    if (typeof window === 'undefined') return;
    window.localStorage.removeItem(storageKey);
  } catch {
    // Ignore storage errors.
  }
}

export function buildNavLayout(
  navItems: readonly RoutePolicy[],
  prefs: NavLayoutPreferences,
): ResolvedNavGroup[] {
  const byId = new Map<AppRouteId, RoutePolicy>(navItems.map((item) => [item.id, item]));
  const normalizedPrefs = sanitizePreferences(prefs);
  const collapsedSet = new Set<NavGroupId>(normalizedPrefs.collapsedGroups);
  const defById = new Map<NavGroupId, NavGroupDefinition>(
    NAV_GROUP_DEFINITIONS.map((def) => [def.id, def]),
  );

  // Track any role-allowed route not explicitly mapped in NAV_GROUP_DEFINITIONS.
  const extras = navItems.filter((item) => !ROUTE_TO_GROUP.has(item.id));

  const groups: ResolvedNavGroup[] = [];
  for (const groupId of normalizedPrefs.groupOrder) {
    const def = defById.get(groupId);
    if (!def) continue;
    const preferredOrder = normalizedPrefs.itemOrder[groupId] ?? [];
    const orderedRouteIds: AppRouteId[] = [];
    const seen = new Set<AppRouteId>();

    for (const id of preferredOrder) {
      if (!seen.has(id) && byId.has(id)) {
        seen.add(id);
        orderedRouteIds.push(id);
      }
    }
    for (const id of def.defaultRouteIds) {
      if (!seen.has(id) && byId.has(id)) {
        seen.add(id);
        orderedRouteIds.push(id);
      }
    }

    const items: RoutePolicy[] = [];
    for (const id of orderedRouteIds) {
      const route = byId.get(id);
      if (route) items.push(route);
    }

    if (groupId === 'governance' && extras.length > 0) {
      items.push(...extras);
    }

    if (items.length > 0) {
      groups.push({
        id: groupId,
        label: def.label,
        items,
        collapsed: collapsedSet.has(groupId),
      });
    }
  }

  return groups;
}
