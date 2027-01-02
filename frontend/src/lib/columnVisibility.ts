export interface OptionalColumnDef {
  id: string;
  label: string;
}

export function loadHiddenColumns(storageKey: string): string[] {
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === 'string');
  } catch {
    return [];
  }
}

export function saveHiddenColumns(storageKey: string, hiddenIds: readonly string[]): void {
  try {
    window.localStorage.setItem(storageKey, JSON.stringify(hiddenIds));
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

export function toggleHiddenColumn(hiddenIds: readonly string[], columnId: string): string[] {
  return hiddenIds.includes(columnId)
    ? hiddenIds.filter((id) => id !== columnId)
    : [...hiddenIds, columnId];
}
