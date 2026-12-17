import { useRef, useState, type ChangeEvent } from 'react';
import { Download, FileJson, Save, Upload } from 'lucide-react';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  GenericConnectorMode,
  MappingTemplateExportPayload,
  MappingTemplateRecord,
} from '../types/api';

interface GenericTemplatesBarProps {
  mode: GenericConnectorMode;
  parsedConfig: Record<string, unknown>;
  mappingTemplates: readonly MappingTemplateRecord[];
  onApplyTemplate: (template: MappingTemplateRecord) => void;
  onSaveTemplate: (input: {
    name: string;
    description?: string | null;
    mode: GenericConnectorMode;
    vendor_hint?: string | null;
    definition: Record<string, unknown>;
  }) => Promise<MappingTemplateRecord>;
  onExportTemplate: (templateId: string) => Promise<MappingTemplateExportPayload>;
  onImportTemplate: (payload: Record<string, unknown>) => Promise<MappingTemplateRecord>;
}

export function GenericTemplatesBar({
  mode,
  parsedConfig,
  mappingTemplates,
  onApplyTemplate,
  onSaveTemplate,
  onExportTemplate,
  onImportTemplate,
}: GenericTemplatesBarProps) {
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>('');
  const [saveTemplateOpen, setSaveTemplateOpen] = useState(false);
  const [templateName, setTemplateName] = useState('');
  const [templateVendor, setTemplateVendor] = useState('');
  const [templateFeedback, setTemplateFeedback] = useState<{
    kind: 'success' | 'error';
    message: string;
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleSelect = (templateId: string) => {
    setSelectedTemplateId(templateId);
    const found = mappingTemplates.find((item) => item.id === templateId);
    if (!found) return;
    onApplyTemplate(found);
    setTemplateFeedback({
      kind: 'success',
      message: `Loaded template "${found.name}" into builder (credentials remain write-only).`,
    });
  };

  const handleSaveTemplateSubmit = async () => {
    const trimmed = templateName.trim();
    if (trimmed.length < 2) {
      setTemplateFeedback({
        kind: 'error',
        message: 'Template name must be at least 2 characters.',
      });
      return;
    }
    setTemplateFeedback(null);
    try {
      const cleanDef = { ...parsedConfig };
      delete cleanDef.credentials;
      const saved = await onSaveTemplate({
        name: trimmed,
        mode,
        vendor_hint: templateVendor.trim() || null,
        definition: cleanDef,
      });
      setSelectedTemplateId(saved.id);
      setTemplateName('');
      setTemplateVendor('');
      setSaveTemplateOpen(false);
      setTemplateFeedback({
        kind: 'success',
        message: `Saved mapping template "${saved.name}" for this tenant.`,
      });
    } catch (err) {
      setTemplateFeedback({ kind: 'error', message: extractApiErrorMessage(err) });
    }
  };

  const handleExportSelectedTemplate = async () => {
    if (!selectedTemplateId) return;
    setTemplateFeedback(null);
    try {
      const exported = await onExportTemplate(selectedTemplateId);
      const blob = new Blob([JSON.stringify(exported, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `${exported.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-template.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      setTemplateFeedback({
        kind: 'success',
        message: `Exported "${exported.name}" as credential-free JSON.`,
      });
    } catch (err) {
      setTemplateFeedback({ kind: 'error', message: extractApiErrorMessage(err) });
    }
  };

  const handleImportTemplateFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setTemplateFeedback(null);
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Template file must contain a JSON object.');
      }
      const imported = await onImportTemplate(parsed as Record<string, unknown>);
      setSelectedTemplateId(imported.id);
      onApplyTemplate(imported);
      setTemplateFeedback({
        kind: 'success',
        message: `Imported and applied template "${imported.name}".`,
      });
    } catch (err) {
      setTemplateFeedback({ kind: 'error', message: extractApiErrorMessage(err) });
    }
  };

  return (
    <div className="space-y-2.5 rounded-md border border-slate-200 bg-white p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-slate-700">
          <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Tenant Mapping Templates</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              setSaveTemplateOpen((prev) => !prev);
            }}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
          >
            <Save className="h-3 w-3" aria-hidden="true" />
            <span>Save as Template</span>
          </button>
          <button
            type="button"
            disabled={!selectedTemplateId}
            onClick={() => void handleExportSelectedTemplate()}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            <span>Export</span>
          </button>
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
          >
            <Upload className="h-3 w-3" aria-hidden="true" />
            <span>Import JSON</span>
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={(event) => void handleImportTemplateFile(event)}
            className="hidden"
          />
        </div>
      </div>

      <select
        aria-label="Load saved mapping template"
        value={selectedTemplateId}
        onChange={(event) => {
          handleSelect(event.target.value);
        }}
        className="block w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
      >
        <option value="">Load a saved tenant template...</option>
        {mappingTemplates.map((tpl) => (
          <option key={tpl.id} value={tpl.id}>
            {tpl.name} ({tpl.mode}
            {tpl.vendor_hint ? ` · ${tpl.vendor_hint}` : ''})
          </option>
        ))}
      </select>

      {saveTemplateOpen && (
        <div className="space-y-2 rounded border border-slate-200 bg-slate-50 p-2.5">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              type="text"
              value={templateName}
              onChange={(e) => {
                setTemplateName(e.target.value);
              }}
              placeholder="Template name (e.g. Wiz REST Pull)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            />
            <input
              type="text"
              value={templateVendor}
              onChange={(e) => {
                setTemplateVendor(e.target.value);
              }}
              placeholder="Vendor hint (optional)"
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setSaveTemplateOpen(false);
              }}
              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleSaveTemplateSubmit()}
              className="rounded bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
            >
              Save Template
            </button>
          </div>
        </div>
      )}

      {templateFeedback && (
        <p
          className={`text-xs ${templateFeedback.kind === 'error' ? 'text-rose-700' : 'text-emerald-700'}`}
        >
          {templateFeedback.message}
        </p>
      )}
    </div>
  );
}
