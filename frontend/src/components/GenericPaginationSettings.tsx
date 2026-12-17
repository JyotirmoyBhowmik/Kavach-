import { GENERIC_PAGINATION_STYLES } from '../lib/connectorDomain';
import { asStringValue } from '../lib/connectorFormHelpers';
import type { GenericPaginationStyle } from '../types/api';

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

const INPUT_CLASS =
  'mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none';
const SELECT_CLASS =
  'mt-1 block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none';

interface GenericPaginationSettingsProps {
  pagStyle: GenericPaginationStyle;
  pagCfg: Record<string, unknown>;
  onUpdateConfig: (mutator: (draft: Record<string, unknown>) => Record<string, unknown>) => void;
}

export function GenericPaginationSettings({
  pagStyle,
  pagCfg,
  onUpdateConfig,
}: GenericPaginationSettingsProps) {
  return (
    <div className="space-y-3 rounded-md border border-slate-200 bg-white p-3.5">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label
            htmlFor="generic-pagination-style"
            className="block text-xs font-medium text-slate-700"
          >
            Pagination Style
          </label>
          <select
            id="generic-pagination-style"
            value={pagStyle}
            onChange={(e) => {
              const style = e.target.value as GenericPaginationStyle;
              onUpdateConfig((d) => {
                if (style === 'cursor') {
                  return {
                    ...d,
                    pagination: {
                      style: 'cursor',
                      cursor_param: 'cursor',
                      cursor_path: '$.meta.next_cursor',
                      page_size_param: 'limit',
                      page_size: 100,
                    },
                  };
                }
                if (style === 'page_number') {
                  return {
                    ...d,
                    pagination: {
                      style: 'page_number',
                      page_param: 'page',
                      page_size_param: 'per_page',
                      page_size: 100,
                    },
                  };
                }
                if (style === 'offset') {
                  return {
                    ...d,
                    pagination: {
                      style: 'offset',
                      offset_param: 'offset',
                      limit_param: 'limit',
                      page_size: 100,
                    },
                  };
                }
                if (style === 'next_url') {
                  return {
                    ...d,
                    pagination: { style: 'next_url', next_url_path: '$.links.next' },
                  };
                }
                return { ...d, pagination: { style } };
              });
            }}
            className={SELECT_CLASS}
          >
            {GENERIC_PAGINATION_STYLES.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        {pagStyle === 'cursor' && (
          <div>
            <label
              htmlFor="generic-cursor-path"
              className="block text-xs font-medium text-slate-700"
            >
              Next Cursor JSONPath
            </label>
            <input
              id="generic-cursor-path"
              type="text"
              value={asStringValue(pagCfg.cursor_path)}
              onChange={(e) => {
                onUpdateConfig((d) => ({
                  ...d,
                  pagination: {
                    ...asRecord(d.pagination),
                    style: 'cursor',
                    cursor_path: e.target.value,
                  },
                }));
              }}
              placeholder="$.meta.next_cursor"
              className={INPUT_CLASS}
            />
          </div>
        )}

        {pagStyle === 'next_url' && (
          <div>
            <label
              htmlFor="generic-next-url-path"
              className="block text-xs font-medium text-slate-700"
            >
              Next URL JSONPath (Re-verified Against Allowlist)
            </label>
            <input
              id="generic-next-url-path"
              type="text"
              value={asStringValue(pagCfg.next_url_path)}
              onChange={(e) => {
                onUpdateConfig((d) => ({
                  ...d,
                  pagination: {
                    ...asRecord(d.pagination),
                    style: 'next_url',
                    next_url_path: e.target.value,
                  },
                }));
              }}
              placeholder="$.links.next"
              className={INPUT_CLASS}
            />
          </div>
        )}
      </div>
    </div>
  );
}
