import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, Layers, Menu, ShieldCheck, X } from 'lucide-react';
import { AccessControlSection } from './components/AccessControlSection';
import { ArchitectureSection } from './components/ArchitectureSection';
import { OverviewSection } from './components/OverviewSection';
import { getConfiguredApiBaseUrl, runSystemProbe } from './lib/apiClient';

type SectionId = 'overview' | 'access-control' | 'architecture';

interface NavItem {
  id: SectionId;
  label: string;
  breadcrumb: string;
  icon: typeof Activity;
}

const NAV_ITEMS: readonly NavItem[] = [
  {
    id: 'overview',
    label: 'Platform Overview',
    breadcrumb: 'Platform Overview',
    icon: Activity,
  },
  {
    id: 'access-control',
    label: 'Access Control',
    breadcrumb: 'Access Control',
    icon: ShieldCheck,
  },
  {
    id: 'architecture',
    label: 'Architecture',
    breadcrumb: 'Architecture',
    icon: Layers,
  },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<SectionId>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const configuredBaseUrl = getConfiguredApiBaseUrl();
  const [probeConfig, setProbeConfig] = useState<{ baseUrl: string; forceLive: boolean }>({
    baseUrl: configuredBaseUrl,
    forceLive: Boolean(configuredBaseUrl),
  });

  const probeQuery = useQuery({
    queryKey: ['system-probe', probeConfig.baseUrl, probeConfig.forceLive],
    queryFn: () => runSystemProbe(probeConfig),
    staleTime: 30_000,
    retry: false,
  });

  useEffect(() => {
    if (!mobileNavOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [mobileNavOpen]);

  const currentNav = NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0]!;

  const handleSelectSection = (id: SectionId) => {
    setActiveSection(id);
    setMobileNavOpen(false);
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-slate-900 focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-white"
      >
        Skip to main content
      </a>

      <div className="flex min-h-screen">
        {/* Desktop Sidebar */}
        <aside
          aria-label="Primary navigation"
          className="hidden lg:flex lg:w-64 lg:shrink-0 lg:flex-col border-r border-slate-200 bg-white"
        >
          <div className="flex h-16 items-center border-b border-slate-200 px-6">
            <a
              href="#overview"
              onClick={(event) => {
                event.preventDefault();
                handleSelectSection('overview');
              }}
              className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap"
            >
              Kavach
            </a>
          </div>
          <nav className="flex-1 space-y-1 p-4" aria-label="Workspace sections">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => handleSelectSection(item.id)}
                  className={`flex w-full min-h-10 items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
          <div className="border-t border-slate-200 px-6 py-4 text-xs text-slate-600">
            <p className="font-medium text-slate-900">Module 1 · Foundation</p>
            <p className="mt-0.5 font-mono">OpenAPI /api/v1</p>
          </div>
        </aside>

        {/* Mobile Drawer */}
        {mobileNavOpen && (
          <div className="fixed inset-0 z-40 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
            <div
              className="fixed inset-0 bg-slate-900/40"
              aria-hidden="true"
              onClick={() => setMobileNavOpen(false)}
            />
            <div className="relative z-10 flex w-64 max-w-[80vw] flex-col bg-white border-r border-slate-200">
              <div className="flex h-16 items-center justify-between border-b border-slate-200 px-5">
                <span className="text-lg font-bold tracking-tight text-slate-900">Kavach</span>
                <button
                  type="button"
                  onClick={() => setMobileNavOpen(false)}
                  aria-label="Close navigation menu"
                  className="inline-flex h-11 w-11 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                >
                  <X className="h-5 w-5" aria-hidden="true" />
                </button>
              </div>
              <nav className="flex-1 space-y-1 p-4" aria-label="Mobile workspace sections">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeSection === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={isActive ? 'page' : undefined}
                      onClick={() => handleSelectSection(item.id)}
                      className={`flex w-full min-h-11 items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                        isActive
                          ? 'bg-slate-900 text-white'
                          : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>
          </div>
        )}

        {/* Main Column */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:px-6 lg:px-8">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileNavOpen(true)}
                aria-label="Open navigation menu"
                aria-expanded={mobileNavOpen}
                className="inline-flex h-11 w-11 items-center justify-center rounded-md text-slate-700 hover:bg-slate-100 lg:hidden shrink-0"
              >
                <Menu className="h-5 w-5" aria-hidden="true" />
              </button>
              <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
                <span className="hidden sm:inline font-medium text-slate-500 whitespace-nowrap">
                  Kavach
                </span>
                <span aria-hidden="true" className="hidden sm:inline text-slate-400">
                  /
                </span>
                <span className="font-semibold text-slate-900 truncate">{currentNav.breadcrumb}</span>
              </nav>
            </div>

            <button
              type="button"
              onClick={() => {
                setActiveSection('overview');
                void probeQuery.refetch();
              }}
              className="min-h-10 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Run Readiness Probe
            </button>
          </header>

          <main id="main-content" className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
            <div className="mx-auto max-w-6xl">
              {activeSection === 'overview' && (
                <OverviewSection
                  snapshot={probeQuery.data}
                  isFetching={probeQuery.isFetching}
                  onRefreshProbe={() => {
                    void probeQuery.refetch();
                  }}
                  onProbeLiveOrigin={(normalizedOrigin) => {
                    setProbeConfig({ baseUrl: normalizedOrigin, forceLive: true });
                  }}
                  onResetPreview={() => {
                    setProbeConfig({ baseUrl: '', forceLive: false });
                  }}
                />
              )}
              {activeSection === 'access-control' && <AccessControlSection />}
              {activeSection === 'architecture' && <ArchitectureSection />}
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}
