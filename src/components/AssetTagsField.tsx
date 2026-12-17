import { Save } from 'lucide-react';
import { parseTagsText } from '../lib/assetDomain';

const INPUT_VALID = 'border-slate-300 focus:border-slate-900 focus:ring-slate-200';
const INPUT_ERROR = 'border-red-400 focus:border-red-500 focus:ring-red-200';

interface AssetTagsAndFooterProps {
  mode: 'create' | 'edit';
  tagsText: string;
  tagsError: string | null;
  parsedTagsPreview: ReturnType<typeof parseTagsText>;
  submitting: boolean;
  onChangeTagsText: (value: string) => void;
  onCancel: () => void;
}

export function AssetTagsAndFooter({
  mode,
  tagsText,
  tagsError,
  parsedTagsPreview,
  submitting,
  onChangeTagsText,
  onCancel,
}: AssetTagsAndFooterProps) {
  const tagKeys = Object.keys(parsedTagsPreview.tags);
  return (
    <>
      <div>
        <label htmlFor="asset-tags" className="block text-sm font-medium text-slate-800">
          Tags (JSONB Metadata)
        </label>
        <textarea
          id="asset-tags"
          name="tags"
          rows={3}
          value={tagsText}
          onChange={(e) => {
            onChangeTagsText(e.target.value);
          }}
          aria-invalid={Boolean(tagsError)}
          placeholder="tier=edge; region=ap-south-1; compliance=pci-dss"
          className={`mt-1.5 block w-full rounded-md border px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:outline-none focus:ring-2 ${tagsError ? INPUT_ERROR : INPUT_VALID}`}
        />
        {tagsError ? (
          <p id="asset-tags-error" role="alert" className="mt-1.5 text-xs text-red-700">
            {tagsError}
          </p>
        ) : (
          <p className="mt-1.5 text-xs text-slate-500">
            Enter <span className="font-mono">key=value</span> pairs or JSON. Parsed keys:{' '}
            <span className="font-mono text-slate-700">
              {parsedTagsPreview.error
                ? 'invalid syntax'
                : tagKeys.length === 0
                  ? 'none'
                  : tagKeys.join(', ')}
            </span>
            .
          </p>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 pt-5">
        <button
          type="button"
          onClick={onCancel}
          className="inline-flex min-h-10 shrink-0 items-center justify-center whitespace-nowrap rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={submitting}
          className="inline-flex min-h-10 shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
        >
          <Save className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            {submitting ? 'Saving...' : mode === 'create' ? 'Create Asset' : 'Save Changes'}
          </span>
        </button>
      </div>
    </>
  );
}
