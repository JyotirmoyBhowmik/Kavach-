import { useMemo, useState, type FormEvent } from 'react';
import { ArrowLeft, Save } from 'lucide-react';
import {
  ASSET_ENVIRONMENTS,
  ASSET_TYPES,
  CRITICALITY_LABELS,
  canMutateAssetForTeam,
  formatTagsText,
  parseTagsText,
  validateAssetForm,
  type AssetFormErrors,
} from '../lib/assetDomain';
import type {
  AssetEnvironment,
  AssetFormValues,
  AssetRecord,
  AssetType,
  TeamRecord,
  UserSummary,
} from '../types/api';

interface AssetFormProps {
  mode: 'create' | 'edit';
  caller: UserSummary;
  teams: readonly TeamRecord[];
  existingAssets: readonly AssetRecord[];
  initialAsset?: AssetRecord | null;
  onCancel: () => void;
  onSubmit: (values: AssetFormValues) => Promise<void>;
}

export function AssetForm({
  mode,
  caller,
  teams,
  existingAssets,
  initialAsset,
  onCancel,
  onSubmit,
}: AssetFormProps) {
  const permittedTeams = useMemo(
    () => teams.filter((team) => canMutateAssetForTeam(caller, team.id)),
    [caller, teams],
  );

  const [name, setName] = useState(initialAsset?.name ?? '');
  const [type, setType] = useState<AssetType>(initialAsset?.type ?? 'host');
  const [hostname, setHostname] = useState(initialAsset?.hostname ?? '');
  const [ip, setIp] = useState(initialAsset?.ip ?? '');
  const [environment, setEnvironment] = useState<AssetEnvironment>(
    initialAsset?.environment ?? 'prod',
  );
  const [criticality, setCriticality] = useState<number>(initialAsset?.criticality ?? 3);
  const [internetExposed, setInternetExposed] = useState<boolean>(
    initialAsset?.internet_exposed ?? false,
  );
  const [ownerTeamId, setOwnerTeamId] = useState<string>(
    initialAsset?.owner_team_id ?? permittedTeams[0]?.id ?? '',
  );
  const [tagsText, setTagsText] = useState<string>(
    initialAsset ? formatTagsText(initialAsset.tags) : '',
  );

  const [fieldErrors, setFieldErrors] = useState<AssetFormErrors>({});
  const [tagsError, setTagsError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const parsedTagsPreview = useMemo(() => parseTagsText(tagsText), [tagsText]);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitError(null);

    const parsedTags = parseTagsText(tagsText);
    if (parsedTags.error) {
      setTagsError(parsedTags.error);
    } else {
      setTagsError(null);
    }

    const values: AssetFormValues = {
      name,
      type,
      hostname,
      ip,
      environment,
      criticality,
      internet_exposed: internetExposed,
      owner_team_id: ownerTeamId,
      tags: parsedTags.tags,
    };

    const errors = validateAssetForm(values, existingAssets, initialAsset?.id ?? null);
    setFieldErrors(errors);

    if (parsedTags.error || Object.keys(errors).length > 0) {
      return;
    }

    setSubmitting(true);
    try {
      await onSubmit(values);
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : 'Unable to save asset.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section aria-labelledby="asset-form-heading" className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex min-h-9 items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
          >
            <ArrowLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Back to Assets</span>
          </button>
          <h1
            id="asset-form-heading"
            className="mt-2 text-2xl font-bold tracking-tight text-slate-900"
          >
            {mode === 'create' ? 'Register Asset' : `Edit ${initialAsset?.name ?? 'Asset'}`}
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            {mode === 'create'
              ? 'Add a host, application, container, or cloud resource to your organization inventory.'
              : 'Update asset attributes, criticality, exposure, or ownership. All changes are audit-logged.'}
          </p>
        </div>
      </div>

      <form
        onSubmit={(event) => void handleSubmit(event)}
        noValidate
        className="rounded-lg border border-slate-200 bg-white p-6 space-y-6"
      >
        {submitError && (
          <div
            role="alert"
            className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
          >
            {submitError}
          </div>
        )}

        <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
          <div>
            <label htmlFor="asset-name" className="block text-sm font-medium text-slate-800">
              Asset Name <span className="text-red-700" aria-hidden="true">*</span>
            </label>
            <input
              id="asset-name"
              name="name"
              type="text"
              required
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (fieldErrors.name) setFieldErrors((prev) => ({ ...prev, name: undefined }));
              }}
              aria-invalid={Boolean(fieldErrors.name)}
              aria-describedby={fieldErrors.name ? 'asset-name-error' : 'asset-name-hint'}
              placeholder="e.g., edge-waf-02"
              className={`mt-1.5 block w-full min-h-10 rounded-md border px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 ${
                fieldErrors.name
                  ? 'border-red-400 focus:border-red-500 focus:ring-red-200'
                  : 'border-slate-300 focus:border-slate-900 focus:ring-slate-200'
              }`}
            />
            {fieldErrors.name ? (
              <p id="asset-name-error" role="alert" className="mt-1.5 text-xs text-red-700">
                {fieldErrors.name}
              </p>
            ) : (
              <p id="asset-name-hint" className="mt-1.5 text-xs text-slate-500">
                Unique active identifier within the organization (2–160 characters).
              </p>
            )}
          </div>

          <div>
            <label htmlFor="asset-type" className="block text-sm font-medium text-slate-800">
              Asset Type <span className="text-red-700" aria-hidden="true">*</span>
            </label>
            <select
              id="asset-type"
              name="type"
              value={type}
              onChange={(e) => setType(e.target.value as AssetType)}
              aria-invalid={Boolean(fieldErrors.type)}
              className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              {ASSET_TYPES.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
            {fieldErrors.type && (
              <p role="alert" className="mt-1.5 text-xs text-red-700">
                {fieldErrors.type}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="asset-hostname" className="block text-sm font-medium text-slate-800">
              Hostname
            </label>
            <input
              id="asset-hostname"
              name="hostname"
              type="text"
              value={hostname}
              onChange={(e) => {
                setHostname(e.target.value);
                if (fieldErrors.hostname) {
                  setFieldErrors((prev) => ({ ...prev, hostname: undefined }));
                }
              }}
              aria-invalid={Boolean(fieldErrors.hostname)}
              aria-describedby={fieldErrors.hostname ? 'asset-hostname-error' : undefined}
              placeholder="e.g., waf-02.example.internal"
              className={`mt-1.5 block w-full min-h-10 rounded-md border px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:outline-none focus:ring-2 ${
                fieldErrors.hostname
                  ? 'border-red-400 focus:border-red-500 focus:ring-red-200'
                  : 'border-slate-300 focus:border-slate-900 focus:ring-slate-200'
              }`}
            />
            {fieldErrors.hostname && (
              <p id="asset-hostname-error" role="alert" className="mt-1.5 text-xs text-red-700">
                {fieldErrors.hostname}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="asset-ip" className="block text-sm font-medium text-slate-800">
              IP Address (IPv4 / IPv6)
            </label>
            <input
              id="asset-ip"
              name="ip"
              type="text"
              value={ip}
              onChange={(e) => {
                setIp(e.target.value);
                if (fieldErrors.ip) setFieldErrors((prev) => ({ ...prev, ip: undefined }));
              }}
              aria-invalid={Boolean(fieldErrors.ip)}
              aria-describedby={fieldErrors.ip ? 'asset-ip-error' : undefined}
              placeholder="e.g., 203.0.113.52 or 10.24.6.18"
              className={`mt-1.5 block w-full min-h-10 rounded-md border px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:outline-none focus:ring-2 ${
                fieldErrors.ip
                  ? 'border-red-400 focus:border-red-500 focus:ring-red-200'
                  : 'border-slate-300 focus:border-slate-900 focus:ring-slate-200'
              }`}
            />
            {fieldErrors.ip && (
              <p id="asset-ip-error" role="alert" className="mt-1.5 text-xs text-red-700">
                {fieldErrors.ip}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="asset-environment" className="block text-sm font-medium text-slate-800">
              Environment <span className="text-red-700" aria-hidden="true">*</span>
            </label>
            <select
              id="asset-environment"
              name="environment"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as AssetEnvironment)}
              className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              {ASSET_ENVIRONMENTS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="asset-criticality" className="block text-sm font-medium text-slate-800">
              Business Criticality (1–5) <span className="text-red-700" aria-hidden="true">*</span>
            </label>
            <select
              id="asset-criticality"
              name="criticality"
              value={criticality}
              onChange={(e) => setCriticality(Number(e.target.value))}
              aria-invalid={Boolean(fieldErrors.criticality)}
              className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              {[1, 2, 3, 4, 5].map((level) => (
                <option key={level} value={level}>
                  {CRITICALITY_LABELS[level]}
                </option>
              ))}
            </select>
            {fieldErrors.criticality && (
              <p role="alert" className="mt-1.5 text-xs text-red-700">
                {fieldErrors.criticality}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="asset-owner-team" className="block text-sm font-medium text-slate-800">
              Owner Team <span className="text-red-700" aria-hidden="true">*</span>
            </label>
            <select
              id="asset-owner-team"
              name="owner_team_id"
              value={ownerTeamId}
              onChange={(e) => {
                setOwnerTeamId(e.target.value);
                if (fieldErrors.owner_team_id) {
                  setFieldErrors((prev) => ({ ...prev, owner_team_id: undefined }));
                }
              }}
              aria-invalid={Boolean(fieldErrors.owner_team_id)}
              aria-describedby={
                fieldErrors.owner_team_id ? 'asset-team-error' : 'asset-team-hint'
              }
              className="mt-1.5 block w-full min-h-10 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-200"
            >
              <option value="">Select owner team...</option>
              {permittedTeams.map((team) => (
                <option key={team.id} value={team.id}>
                  {team.name} ({team.slug})
                </option>
              ))}
            </select>
            {fieldErrors.owner_team_id ? (
              <p id="asset-team-error" role="alert" className="mt-1.5 text-xs text-red-700">
                {fieldErrors.owner_team_id}
              </p>
            ) : (
              <p id="asset-team-hint" className="mt-1.5 text-xs text-slate-500">
                {caller.role === 'admin'
                  ? 'Administrators can assign assets to any organization team.'
                  : 'Analysts can assign assets only to teams they belong to.'}
              </p>
            )}
          </div>

          <div className="flex items-start gap-3 pt-2 md:pt-7">
            <input
              id="asset-internet-exposed"
              name="internet_exposed"
              type="checkbox"
              checked={internetExposed}
              onChange={(e) => setInternetExposed(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
            />
            <div>
              <label
                htmlFor="asset-internet-exposed"
                className="block text-sm font-medium text-slate-800"
              >
                Internet Exposed
              </label>
              <p className="text-xs text-slate-500">
                Check if this asset accepts direct inbound traffic from the public internet.
              </p>
            </div>
          </div>
        </div>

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
              setTagsText(e.target.value);
              if (tagsError) setTagsError(null);
            }}
            aria-invalid={Boolean(tagsError)}
            aria-describedby={tagsError ? 'asset-tags-error' : 'asset-tags-hint'}
            placeholder="tier=edge; region=ap-south-1; compliance=pci-dss"
            className={`mt-1.5 block w-full rounded-md border px-3 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:outline-none focus:ring-2 ${
              tagsError
                ? 'border-red-400 focus:border-red-500 focus:ring-red-200'
                : 'border-slate-300 focus:border-slate-900 focus:ring-slate-200'
            }`}
          />
          {tagsError ? (
            <p id="asset-tags-error" role="alert" className="mt-1.5 text-xs text-red-700">
              {tagsError}
            </p>
          ) : (
            <p id="asset-tags-hint" className="mt-1.5 text-xs text-slate-500">
              Enter <span className="font-mono">key=value</span> pairs separated by semicolons or
              new lines, or a JSON object. Parsed keys:{' '}
              <span className="font-mono text-slate-700">
                {parsedTagsPreview.error
                  ? 'invalid syntax'
                  : Object.keys(parsedTagsPreview.tags).length === 0
                    ? 'none'
                    : Object.keys(parsedTagsPreview.tags).join(', ')}
              </span>
              .
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-slate-200 pt-5">
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex min-h-10 items-center justify-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-10 items-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0"
          >
            <Save className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              {submitting
                ? 'Saving...'
                : mode === 'create'
                  ? 'Create Asset'
                  : 'Save Changes'}
            </span>
          </button>
        </div>
      </form>
    </section>
  );
}
