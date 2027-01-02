export type TableDensity = 'comfortable' | 'compact';

export const TABLE_DENSITY_STORAGE_KEY = 'kavach.tableDensity.v1';

export function loadTableDensity(): TableDensity {
  try {
    const raw = window.localStorage.getItem(TABLE_DENSITY_STORAGE_KEY);
    return raw === 'compact' ? 'compact' : 'comfortable';
  } catch {
    return 'comfortable';
  }
}

export function saveTableDensity(density: TableDensity): void {
  try {
    window.localStorage.setItem(TABLE_DENSITY_STORAGE_KEY, density);
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

export function densityCellClass(density: TableDensity): string {
  return density === 'compact' ? 'px-3 py-1.5' : 'px-4 py-3';
}
