import { canMutateAssetForTeam, canMutateAssets } from '../lib/assetDomain';
import type {
  AssetFormValues,
  AssetRecord,
  CsvImportResult,
  TeamRecord,
  UserSummary,
} from '../types/api';
import { AssetCsvImportWizard } from './AssetCsvImportWizard';
import { AssetDetailView } from './AssetDetailView';
import { AssetForm } from './AssetForm';
import { IdentityResolutionPanel } from './IdentityResolutionPanel';

export type AssetSubView = 'list' | 'detail' | 'create' | 'edit' | 'import' | 'identity';

interface AssetSectionSubViewsProps {
  subView: AssetSubView;
  user: UserSummary;
  teams: readonly TeamRecord[];
  assets: readonly AssetRecord[];
  selectedAsset: AssetRecord | null;
  teamMap: Map<string, TeamRecord>;
  statusBanner: string | null;
  onDismissBanner: () => void;
  onSetSubView: (view: AssetSubView) => void;
  onCreateSubmit: (values: AssetFormValues) => Promise<void>;
  onEditSubmit: (values: AssetFormValues) => Promise<void>;
  onSoftDelete: (assetId: string) => Promise<void>;
  onImportCsv: (csvText: string, file?: File) => Promise<CsvImportResult>;
  onImportComplete: (result: CsvImportResult) => void;
}

export function AssetSectionSubViews({
  subView,
  user,
  teams,
  assets,
  selectedAsset,
  teamMap,
  statusBanner,
  onDismissBanner,
  onSetSubView,
  onCreateSubmit,
  onEditSubmit,
  onSoftDelete,
  onImportCsv,
  onImportComplete,
}: AssetSectionSubViewsProps) {
  const allowMutate = canMutateAssets(user.role);

  if (subView === 'create' && allowMutate) {
    return (
      <AssetForm
        mode="create"
        caller={user}
        teams={teams}
        existingAssets={assets}
        onCancel={() => {
          onSetSubView('list');
        }}
        onSubmit={onCreateSubmit}
      />
    );
  }

  if (
    subView === 'edit' &&
    selectedAsset &&
    canMutateAssetForTeam(user, selectedAsset.owner_team_id)
  ) {
    return (
      <AssetForm
        mode="edit"
        caller={user}
        teams={teams}
        existingAssets={assets}
        initialAsset={selectedAsset}
        onCancel={() => {
          onSetSubView('detail');
        }}
        onSubmit={onEditSubmit}
      />
    );
  }

  if (subView === 'import' && allowMutate) {
    return (
      <AssetCsvImportWizard
        caller={user}
        teams={teams}
        existingAssets={assets}
        onCancel={() => {
          onSetSubView('list');
        }}
        onImport={onImportCsv}
        onComplete={onImportComplete}
      />
    );
  }

  if (subView === 'detail' && selectedAsset) {
    return (
      <div className="space-y-4">
        {statusBanner && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
          >
            <span>{statusBanner}</span>
            <button
              type="button"
              onClick={onDismissBanner}
              className="text-xs font-medium text-emerald-800 underline"
            >
              Dismiss
            </button>
          </div>
        )}
        <AssetDetailView
          asset={selectedAsset}
          caller={user}
          team={teamMap.get(selectedAsset.owner_team_id)}
          onBack={() => {
            onSetSubView('list');
          }}
          onEdit={() => {
            onSetSubView('edit');
          }}
          onSoftDelete={onSoftDelete}
        />
      </div>
    );
  }

  if (subView === 'identity') {
    return (
      <section aria-labelledby="identity-resolution-heading" className="space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1
              id="identity-resolution-heading"
              className="text-2xl font-bold tracking-tight text-slate-900"
            >
              Identity Resolution &amp; Deduplication
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Review low-confidence asset matches, merge or split hosts with audit history, and
              configure source priority.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              onSetSubView('list');
            }}
            className="inline-flex min-h-10 items-center rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
          >
            Back to Inventory
          </button>
        </div>
        <IdentityResolutionPanel />
      </section>
    );
  }

  return null;
}
