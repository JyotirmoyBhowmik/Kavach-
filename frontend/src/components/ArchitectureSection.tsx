import { useMemo, useState } from 'react';
import { ARCHITECTURE_ENTRIES, type ArchitectureEntry } from '../lib/kavachDomain';

type LayerFilter = 'all' | ArchitectureEntry['layer'];

const LAYER_LABELS: Record<LayerFilter, string> = {
  all: 'All Layers',
  backend: 'Backend (FastAPI)',
  frontend: 'Frontend (React)',
  infrastructure: 'Docker & Make',
  ci: 'Pre-commit & CI',
};

export function ArchitectureSection() {
  const [layer, setLayer] = useState<LayerFilter>('all');

  const entries = useMemo(
    () =>
      layer === 'all'
        ? ARCHITECTURE_ENTRIES
        : ARCHITECTURE_ENTRIES.filter((entry) => entry.layer === layer),
    [layer],
  );

  return (
    <div className="space-y-8">
      <section aria-labelledby="arch-heading" className="space-y-2">
        <h1 id="arch-heading" className="text-2xl font-semibold tracking-tight text-slate-900">
          Modular Monolith &amp; DevSecOps Blueprint
        </h1>
        <p className="text-sm text-slate-600 max-w-2xl">
          Module 1 establishes the full repository scaffold across{' '}
          <code className="font-mono text-slate-800">/backend</code>,{' '}
          <code className="font-mono text-slate-800">/frontend</code>, Alembic migrations, Docker
          Compose, pre-commit hooks, and automated CI security gates.
        </p>
      </section>

      <section aria-labelledby="scaffold-heading" className="rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 id="scaffold-heading" className="text-base font-semibold text-slate-900">
              Repository Modules &amp; Security Controls
            </h2>
            <span className="text-xs font-mono tabular-nums text-slate-600">
              {entries.length} components
            </span>
          </div>

          <div
            role="group"
            aria-label="Filter by architecture layer"
            className="flex flex-wrap items-center gap-1 rounded-md bg-slate-100 p-1 w-fit"
          >
            {(['all', 'backend', 'frontend', 'infrastructure', 'ci'] as const).map((key) => {
              const active = layer === key;
              return (
                <button
                  key={key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setLayer(key)}
                  className={`min-h-9 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {LAYER_LABELS[key]}
                </button>
              );
            })}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                <th scope="col" className="px-6 py-3">
                  Layer
                </th>
                <th scope="col" className="px-6 py-3">
                  Path
                </th>
                <th scope="col" className="px-6 py-3">
                  Responsibility
                </th>
                <th scope="col" className="px-6 py-3">
                  Enforced Controls
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {entries.map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-50 align-top">
                  <td className="px-6 py-3.5 text-xs font-medium text-slate-700 whitespace-nowrap">
                    {LAYER_LABELS[entry.layer]}
                  </td>
                  <td className="px-6 py-3.5 font-mono text-xs text-slate-900 whitespace-nowrap">
                    {entry.path}
                  </td>
                  <td className="px-6 py-3.5 text-slate-700 max-w-md">{entry.responsibility}</td>
                  <td className="px-6 py-3.5 text-slate-600 max-w-md">{entry.keyControls}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section aria-labelledby="commands-heading" className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
        <h2 id="commands-heading" className="text-base font-semibold text-slate-900">
          Standard Operator Commands
        </h2>
        <dl className="grid grid-cols-1 gap-4 md:grid-cols-2 text-sm">
          <div className="border-t border-slate-200 pt-3">
            <dt className="font-mono text-xs font-medium text-slate-900">make up</dt>
            <dd className="mt-1 text-slate-600">
              Builds and starts PostgreSQL, Redis, FastAPI, Celery worker, and React frontend.
            </dd>
          </div>
          <div className="border-t border-slate-200 pt-3">
            <dt className="font-mono text-xs font-medium text-slate-900">make migrate</dt>
            <dd className="mt-1 text-slate-600">
              Applies Alembic migrations (<code className="font-mono">alembic upgrade head</code>) inside the API container.
            </dd>
          </div>
          <div className="border-t border-slate-200 pt-3">
            <dt className="font-mono text-xs font-medium text-slate-900">make test</dt>
            <dd className="mt-1 text-slate-600">
              Runs the backend pytest suite and frontend strict TypeScript build checks.
            </dd>
          </div>
          <div className="border-t border-slate-200 pt-3">
            <dt className="font-mono text-xs font-medium text-slate-900">make audit</dt>
            <dd className="mt-1 text-slate-600">
              Runs <code className="font-mono">pip-audit</code> and{' '}
              <code className="font-mono">npm audit --audit-level=high</code> locally.
            </dd>
          </div>
        </dl>
      </section>
    </div>
  );
}
