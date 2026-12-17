import { useState } from 'react';
import { Eye, Play } from 'lucide-react';
import {
  GENERIC_CANONICAL_FIELDS,
  GENERIC_SAMPLE_CSV_PAYLOAD,
  GENERIC_SAMPLE_JSON_PAYLOAD,
  validateSafeJsonPathClient,
} from '../lib/connectorDomain';
import { asStringValue } from '../lib/connectorFormHelpers';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type { GenericMappingPreviewResponse } from '../types/api';

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

interface GenericMappingPreviewPanelProps {
  mappingCfg: Record<string, unknown>;
  csvDelimiter: string;
  sampleFormat: 'json' | 'csv';
  sampleText: string;
  previewResult: GenericMappingPreviewResponse | null;
  previewError: string | null;
  hasTestRun: boolean;
  onChangeSampleFormat: (fmt: 'json' | 'csv') => void;
  onChangeSampleText: (text: string) => void;
  onSetPreviewResult: (result: GenericMappingPreviewResponse | null) => void;
  onSetPreviewError: (msg: string | null) => void;
  onUpdateConfig: (mutator: (draft: Record<string, unknown>) => Record<string, unknown>) => void;
  onPreviewMapping: (input: {
    mapping: Record<string, unknown>;
    sample_payload: unknown;
    payload_format: 'json' | 'csv';
    csv_delimiter?: string;
  }) => Promise<GenericMappingPreviewResponse>;
  onTestRunConnector?: () => Promise<void>;
}

export function GenericMappingPreviewPanel({
  mappingCfg,
  csvDelimiter,
  sampleFormat,
  sampleText,
  previewResult,
  previewError,
  hasTestRun,
  onChangeSampleFormat,
  onChangeSampleText,
  onSetPreviewResult,
  onSetPreviewError,
  onUpdateConfig,
  onPreviewMapping,
  onTestRunConnector,
}: GenericMappingPreviewPanelProps) {
  const [previewLoading, setPreviewLoading] = useState(false);
  const [testingRun, setTestingRun] = useState(false);

  const fieldMapping = asRecord(mappingCfg.field_mapping);
  const recordsPathVal = asStringValue(mappingCfg.records_path, '$');
  const recordsPathErr = validateSafeJsonPathClient(recordsPathVal);

  const handleRunPreview = async () => {
    setPreviewLoading(true);
    onSetPreviewError(null);
    try {
      let samplePayload: unknown = sampleText;
      if (sampleFormat === 'json') {
        samplePayload = JSON.parse(sampleText);
      }
      const result = await onPreviewMapping({
        mapping: mappingCfg,
        sample_payload: samplePayload,
        payload_format: sampleFormat,
        csv_delimiter: csvDelimiter || ',',
      });
      onSetPreviewResult(result);
    } catch (err) {
      onSetPreviewResult(null);
      onSetPreviewError(extractApiErrorMessage(err));
    } finally {
      setPreviewLoading(false);
    }
  };

  return (
    <>
      <div className="space-y-3 rounded-md border border-slate-200 bg-white p-3.5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Safe JSONPath Field Mapping (No Code Execution)
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            Supports root <code className="font-mono">$</code>, dot keys, quoted brackets, integer
            indexes, and <code className="font-mono">[*]</code>. Scripts, filters, and recursive
            descent are blocked.
          </p>
        </div>

        <div>
          <label
            htmlFor="generic-records-path"
            className="block text-xs font-medium text-slate-700"
          >
            Records Array JSONPath (use <code className="font-mono">$</code> for CSV or root array)
          </label>
          <input
            id="generic-records-path"
            type="text"
            value={recordsPathVal}
            onChange={(e) => {
              onUpdateConfig((d) => ({
                ...d,
                mapping: { ...asRecord(d.mapping), records_path: e.target.value },
              }));
            }}
            placeholder="$.items[*]"
            className="mt-1 block w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
          />
          {recordsPathErr && <p className="mt-1 text-xs text-rose-700">{recordsPathErr}</p>}
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {GENERIC_CANONICAL_FIELDS.map((field) => {
            const val = asStringValue(fieldMapping[field.key]);
            const err = val.trim() ? validateSafeJsonPathClient(val) : null;
            return (
              <div key={field.key}>
                <label
                  htmlFor={`generic-map-${field.key}`}
                  className="block text-[11px] font-medium text-slate-700"
                >
                  {field.label}
                </label>
                <input
                  id={`generic-map-${field.key}`}
                  type="text"
                  value={val}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    onUpdateConfig((d) => {
                      const prevMap = asRecord(d.mapping);
                      const rawFields = asRecord(prevMap.field_mapping);
                      const prevFields = nextVal.trim()
                        ? { ...rawFields, [field.key]: nextVal }
                        : Object.fromEntries(
                            Object.entries(rawFields).filter(([k]) => k !== field.key),
                          );
                      return {
                        ...d,
                        mapping: { ...prevMap, field_mapping: prevFields },
                      };
                    });
                  }}
                  placeholder={field.placeholder}
                  className="mt-0.5 block w-full rounded border border-slate-300 px-2.5 py-1 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                />
                {err && <p className="mt-0.5 text-[11px] text-rose-700">{err}</p>}
              </div>
            );
          })}
        </div>
      </div>

      <div className="space-y-3 rounded-md border border-slate-200 bg-white p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-slate-700">
              Live Mapping Preview &amp; Test Run
            </p>
            <p className="text-[11px] text-slate-500">
              Paste sample JSON or CSV data to verify canonical normalization before saving.
            </p>
          </div>
          <div className="flex items-center gap-1 rounded border border-slate-200 bg-slate-50 p-0.5">
            {(['json', 'csv'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => {
                  onChangeSampleFormat(fmt);
                  onChangeSampleText(
                    fmt === 'csv' ? GENERIC_SAMPLE_CSV_PAYLOAD : GENERIC_SAMPLE_JSON_PAYLOAD,
                  );
                  onSetPreviewResult(null);
                  onSetPreviewError(null);
                }}
                className={`rounded px-2 py-0.5 text-[11px] font-medium uppercase ${
                  sampleFormat === fmt
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {fmt}
              </button>
            ))}
          </div>
        </div>

        <textarea
          aria-label="Sample vendor payload"
          rows={5}
          value={sampleText}
          onChange={(e) => {
            onChangeSampleText(e.target.value);
          }}
          className="block w-full rounded-md border border-slate-300 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100 focus:border-slate-700 focus:outline-none"
        />

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={previewLoading}
            onClick={() => void handleRunPreview()}
            className="inline-flex min-h-8 items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{previewLoading ? 'Evaluating...' : 'Preview Mapping'}</span>
          </button>

          {hasTestRun && onTestRunConnector && (
            <button
              type="button"
              disabled={testingRun}
              onClick={() => {
                setTestingRun(true);
                onSetPreviewError(null);
                void onTestRunConnector()
                  .catch((err: unknown) => {
                    onSetPreviewError(extractApiErrorMessage(err));
                  })
                  .finally(() => {
                    setTestingRun(false);
                  });
              }}
              className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{testingRun ? 'Running test...' : 'Test Run'}</span>
            </button>
          )}
        </div>

        {previewError && (
          <p
            role="alert"
            className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
          >
            {previewError}
          </p>
        )}

        {previewResult && (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <span>
                Extracted{' '}
                <strong className="text-slate-900">{previewResult.total_extracted}</strong>{' '}
                record(s):{' '}
                <strong className="text-emerald-700">{previewResult.preview_count}</strong>{' '}
                normalized, <strong className="text-rose-700">{previewResult.failed_count}</strong>{' '}
                failed.
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                sha256: {previewResult.payload_sha256.slice(0, 14)}…
              </span>
            </div>

            {previewResult.errors.length > 0 && (
              <ul className="list-disc rounded border border-amber-200 bg-amber-50 px-3 py-2 pl-6 text-[11px] text-amber-900">
                {previewResult.errors.map((err, idx) => (
                  <li key={idx}>{err}</li>
                ))}
              </ul>
            )}

            {previewResult.findings.length > 0 && (
              <div className="overflow-x-auto rounded border border-slate-200">
                <table className="min-w-full divide-y divide-slate-200 text-left text-[11px]">
                  <thead className="bg-slate-50 font-semibold text-slate-700">
                    <tr>
                      <th className="px-2.5 py-1.5">Finding ID</th>
                      <th className="px-2.5 py-1.5">Title</th>
                      <th className="px-2.5 py-1.5">Sev / State</th>
                      <th className="px-2.5 py-1.5">CVE</th>
                      <th className="px-2.5 py-1.5">Asset</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 bg-white">
                    {previewResult.findings.map((finding, idx) => (
                      <tr key={`${finding.source_finding_id}-${String(idx)}`}>
                        <td className="px-2.5 py-1.5 font-mono text-slate-700">
                          {finding.source_finding_id}
                        </td>
                        <td className="px-2.5 py-1.5 text-slate-900">{finding.title}</td>
                        <td className="px-2.5 py-1.5 font-mono text-slate-700">
                          {finding.severity} / {finding.state}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono text-slate-600">
                          {finding.cve_id ?? '—'}
                        </td>
                        <td className="px-2.5 py-1.5 text-slate-700">
                          {finding.asset_name}
                          {finding.ip ? ` (${finding.ip})` : ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </>
  );
}
