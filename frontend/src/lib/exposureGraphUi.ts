export const MIN_GRAPH_ZOOM = 0.5;
export const MAX_GRAPH_ZOOM = 2.5;
export const GRAPH_ZOOM_STEP = 0.25;

export interface ExposurePathFilterable {
  chain: readonly string[];
  sources: string;
  confidence: 'high' | 'medium' | 'low';
  toxicReason: string | null;
}

export function clampGraphZoom(zoom: number): number {
  const clamped = Math.min(MAX_GRAPH_ZOOM, Math.max(MIN_GRAPH_ZOOM, zoom));
  return Number(clamped.toFixed(2));
}

export function filterExposurePaths<T extends ExposurePathFilterable>(
  rows: readonly T[],
  confFilter: 'all' | 'high' | 'medium' | 'low',
  searchQuery: string,
): T[] {
  const trimmed = searchQuery.trim().toLowerCase();
  const tokens = trimmed ? trimmed.split(/\s+/) : [];

  return rows.filter((row) => {
    if (confFilter !== 'all' && row.confidence !== confFilter) {
      return false;
    }
    if (tokens.length === 0) {
      return true;
    }
    const haystack = `${row.chain.join(' ')} ${row.sources} ${row.toxicReason ?? ''}`.toLowerCase();
    return tokens.every((token) => haystack.includes(token));
  });
}
