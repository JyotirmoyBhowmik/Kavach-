import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  BarChart3,
  Bot,
  Building2,
  ClipboardList,
  Code2,
  FileCheck2,
  FileClock,
  Flame,
  GitFork,
  Globe,
  HardDrive,
  Keyboard,
  KeyRound,
  Laptop,
  Layers,
  LineChart,
  LogOut,
  Menu,
  Plug,
  Radar,
  Rocket,
  ScanSearch,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Target,
  Users,
  Webhook,
  X,
  type LucideIcon,
} from 'lucide-react';
import { AccessControlSection } from './components/AccessControlSection';
import { AccuracyScorecardSection } from './components/AccuracyScorecardSection';
import { AgentlessSection } from './components/AgentlessSection';
import { AgentsSection } from './components/AgentsSection';
import { ActingTenantBanner } from './components/ActingTenantBanner';
import { AnalystDashboardSection } from './components/AnalystDashboardSection';
import { ArchitectureSection } from './components/ArchitectureSection';
import { AssessmentsSection } from './components/AssessmentsSection';
import { AssistantSection } from './components/AssistantSection';
import { AssetsSection } from './components/AssetsSection';
import { AuditLogsSection } from './components/AuditLogsSection';
import { CollectorsSection } from './components/CollectorsSection';
import { CommandPalette } from './components/CommandPalette';
import { ComplianceSection } from './components/ComplianceSection';
import { ConnectorsSection } from './components/ConnectorsSection';
import { DeveloperPortalSection } from './components/DeveloperPortalSection';
import { ExecutiveDashboardSection } from './components/ExecutiveDashboardSection';
import { ExposureSection } from './components/ExposureSection';
import { ExposureGraphSection } from './components/ExposureGraphSection';
import { FindingsSection } from './components/FindingsSection';
import { FixFirstSection } from './components/FixFirstSection';
import { IntegrationsSection } from './components/IntegrationsSection';
import { KeyboardShortcutsModal } from './components/KeyboardShortcutsModal';
import { LoginPage } from './components/LoginPage';
import { MfaSetupSection } from './components/MfaSetupSection';
import { MfaVerifyStep } from './components/MfaVerifyStep';
import { OnboardingWizardSection } from './components/OnboardingWizardSection';
import { OverviewSection } from './components/OverviewSection';
import { PlatformConsoleSection } from './components/PlatformConsoleSection';
import { ProtectedRoute } from './components/ProtectedRoute';
import { ScansSection } from './components/ScansSection';
import { UsersTeamsSection } from './components/UsersTeamsSection';
import { VulnerabilitiesSection } from './components/VulnerabilitiesSection';
import { WorkspaceSidebarNav } from './components/WorkspaceSidebarNav';
import { useAuth } from './context/AuthContext';
import { getConfiguredApiBaseUrl } from './lib/apiOrigin';
import { runSystemProbe } from './lib/systemProbe';
import {
  getDefaultRouteForRole,
  getNavRoutesForRole,
  isRoleAllowedOnRoute,
} from './lib/authDomain';
import {
  loadPalettePrefs,
  recordRecentRoute,
  savePalettePrefs,
  togglePinnedRoute,
  type CommandPalettePrefs,
} from './lib/commandPalette';
import {
  buildNavLayout,
  clearNavPreferences,
  createDefaultNavPreferences,
  getNavLayoutStorageKey,
  loadNavPreferences,
  saveNavPreferences,
  type NavLayoutPreferences,
} from './lib/navLayout';
import type { AppRouteId } from './types/api';

const ROUTE_ICONS: Record<AppRouteId, LucideIcon> = {
  'platform-console': Building2,
  executive: BarChart3,
  'analyst-dashboard': LineChart,
  overview: Activity,
  onboarding: Rocket,
  assets: Server,
  scans: ScanSearch,
  findings: ClipboardList,
  vulnerabilities: ShieldAlert,
  assessments: FileCheck2,
  'fix-first': Flame,
  accuracy: Target,
  compliance: ShieldCheck,
  exposure: Globe,
  'exposure-graph': GitFork,
  connectors: Plug,
  collectors: HardDrive,
  agentless: Radar,
  agents: Laptop,
  integrations: Webhook,
  'users-teams': Users,
  'audit-logs': FileClock,
  'access-control': ShieldCheck,
  'mfa-security': KeyRound,
  'developer-portal': Code2,
  assistant: Bot,
  architecture: Layers,
};

export default function App() {
  const { user, actingSession, isAuthenticated, isBootstrapping, pendingMfa, logout } = useAuth();
  const isPlatformAdmin = Boolean(user?.is_platform_admin);
  const [activeSection, setActiveSection] = useState<AppRouteId>(() =>
    user ? getDefaultRouteForRole(user.role, Boolean(user.is_platform_admin)) : 'overview',
  );
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [palettePrefs, setPalettePrefs] = useState<CommandPalettePrefs>(() => loadPalettePrefs());
  const navStorageKey = getNavLayoutStorageKey(user?.id ?? 'default');
  const [navPreferences, setNavPreferences] = useState<NavLayoutPreferences>(() =>
    loadNavPreferences(navStorageKey),
  );

  useEffect(() => {
    setNavPreferences(loadNavPreferences(navStorageKey));
  }, [navStorageKey]);

  const configuredBaseUrl = getConfiguredApiBaseUrl();
  const [probeOrigin, setProbeOrigin] = useState<string>(configuredBaseUrl);

  const probeQuery = useQuery({
    queryKey: ['system-probe', probeOrigin],
    queryFn: () => runSystemProbe({ baseUrl: probeOrigin }),
    enabled: isAuthenticated && activeSection === 'overview',
    staleTime: 30_000,
    retry: false,
  });

  const [previousUserId, setPreviousUserId] = useState<string | null>(() => user?.id ?? null);

  // Synchronously align activeSection when the signed-in user identity changes so
  // switching accounts lands cleanly on the default route for that account.
  const userChanged = Boolean(user && user.id !== previousUserId);
  const resolvedSection: AppRouteId =
    user &&
    userChanged &&
    (isPlatformAdmin || !isRoleAllowedOnRoute(user.role, activeSection, isPlatformAdmin))
      ? getDefaultRouteForRole(user.role, isPlatformAdmin)
      : activeSection;

  useEffect(() => {
    if (!user) {
      setPreviousUserId(null);
      return;
    }
    if (user.id !== previousUserId) {
      setPreviousUserId(user.id);
      if (isPlatformAdmin || !isRoleAllowedOnRoute(user.role, activeSection, isPlatformAdmin)) {
        setActiveSection(getDefaultRouteForRole(user.role, isPlatformAdmin));
      }
    }
  }, [activeSection, isPlatformAdmin, previousUserId, user]);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [mobileNavOpen]);

  useEffect(() => {
    const handleGlobalShortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      const target = event.target as HTMLElement | null;
      const isTyping =
        target?.tagName === 'INPUT' ||
        target?.tagName === 'TEXTAREA' ||
        target?.tagName === 'SELECT' ||
        Boolean(target?.isContentEditable);
      if (event.key === '?' && !event.metaKey && !event.ctrlKey && !isTyping) {
        event.preventDefault();
        setShortcutsOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleGlobalShortcut);
    return () => {
      window.removeEventListener('keydown', handleGlobalShortcut);
    };
  }, []);

  if (isBootstrapping) {
    return (
      <div
        role="status"
        aria-live="polite"
        className="flex min-h-screen items-center justify-center bg-slate-50 text-sm text-slate-600"
      >
        Restoring Kavach session...
      </div>
    );
  }

  if (!isAuthenticated || !user) {
    return pendingMfa ? <MfaVerifyStep /> : <LoginPage />;
  }

  const navItems = getNavRoutesForRole(user.role, isPlatformAdmin);
  const navGroups = buildNavLayout(navItems, navPreferences);
  const currentNav = navItems.find((item) => item.id === resolvedSection) ??
    navItems[0] ?? { id: 'mfa-security' as const, label: 'MFA & Session', allowedRoles: [] };

  const handleSelectSection = (id: AppRouteId) => {
    setActiveSection(id);
    setMobileNavOpen(false);
    setPalettePrefs((prev) => {
      const next = recordRecentRoute(prev, id);
      savePalettePrefs(next);
      return next;
    });
  };

  const handleTogglePinRoute = (id: AppRouteId) => {
    setPalettePrefs((prev) => {
      const next = togglePinnedRoute(prev, id);
      savePalettePrefs(next);
      return next;
    });
  };

  const handleUpdateNavPreferences = (next: NavLayoutPreferences) => {
    setNavPreferences(next);
    saveNavPreferences(navStorageKey, next);
  };

  const handleResetNavPreferences = () => {
    const defaults = createDefaultNavPreferences();
    setNavPreferences(defaults);
    clearNavPreferences(navStorageKey);
  };

  const handleSignOut = async () => {
    setMobileNavOpen(false);
    await logout();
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
          className="hidden lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-64 lg:shrink-0 lg:flex-col border-r border-slate-200 bg-white"
        >
          <div className="flex h-16 shrink-0 items-center border-b border-slate-200 px-6">
            <a
              href={`#${getDefaultRouteForRole(user.role, isPlatformAdmin)}`}
              onClick={(event) => {
                event.preventDefault();
                handleSelectSection(getDefaultRouteForRole(user.role, isPlatformAdmin));
              }}
              className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap"
            >
              Kavach
            </a>
          </div>

          <WorkspaceSidebarNav
            groups={navGroups}
            activeRouteId={resolvedSection}
            routeIcons={ROUTE_ICONS}
            preferences={navPreferences}
            ariaLabel="Role-based workspace navigation"
            onSelectRoute={handleSelectSection}
            onChangePreferences={handleUpdateNavPreferences}
            onResetPreferences={handleResetNavPreferences}
          />

          <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-600">
            <p className="font-medium text-slate-900 truncate">{user.full_name}</p>
            <p className="mt-0.5 font-mono truncate">{user.email}</p>
            <p className="mt-1 font-mono text-slate-500">
              Role:{' '}
              <span className="font-semibold text-slate-800">
                {isPlatformAdmin ? 'platform_admin' : user.role}
              </span>
            </p>
          </div>
        </aside>

        {/* Mobile Drawer */}
        {mobileNavOpen && (
          <div
            className="fixed inset-0 z-40 flex lg:hidden"
            role="dialog"
            aria-modal="true"
            aria-label="Navigation menu"
          >
            <div
              className="fixed inset-0 bg-slate-900/40"
              aria-hidden="true"
              onClick={() => {
                setMobileNavOpen(false);
              }}
            />
            <div className="relative z-10 flex h-full w-64 max-w-[80vw] flex-col bg-white border-r border-slate-200">
              <div className="flex h-16 shrink-0 items-center justify-between border-b border-slate-200 px-5">
                <span className="text-lg font-bold tracking-tight text-slate-900">Kavach</span>
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                  }}
                  aria-label="Close navigation menu"
                  className="inline-flex h-11 w-11 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                >
                  <X className="h-5 w-5" aria-hidden="true" />
                </button>
              </div>
              <WorkspaceSidebarNav
                groups={navGroups}
                activeRouteId={resolvedSection}
                routeIcons={ROUTE_ICONS}
                preferences={navPreferences}
                ariaLabel="Mobile workspace navigation"
                minItemHeightClass="min-h-11"
                onSelectRoute={handleSelectSection}
                onChangePreferences={handleUpdateNavPreferences}
                onResetPreferences={handleResetNavPreferences}
              />
              <div className="border-t border-slate-200 px-5 py-4 text-xs text-slate-600">
                <p className="font-medium text-slate-900 truncate">{user.full_name}</p>
                <p className="mt-0.5 font-mono text-slate-500">
                  Role: {isPlatformAdmin ? 'platform_admin' : user.role}
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Main Column */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="print-hidden sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 sm:px-6 lg:px-8">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => {
                  setMobileNavOpen(true);
                }}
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
                <span className="font-semibold text-slate-900 truncate">{currentNav.label}</span>
              </nav>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => {
                  setPaletteOpen(true);
                }}
                aria-label="Open command palette"
                className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 whitespace-nowrap shrink-0"
              >
                <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="hidden sm:inline">Jump to...</span>
                <kbd className="hidden sm:inline rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                  ⌘K
                </kbd>
              </button>
              <button
                type="button"
                onClick={() => {
                  setShortcutsOpen(true);
                }}
                aria-label="Open keyboard shortcuts"
                className="hidden sm:inline-flex h-10 w-10 items-center justify-center rounded-md border border-slate-300 bg-white text-slate-600 transition-colors hover:bg-slate-50 hover:text-slate-900 shrink-0"
              >
                <Keyboard className="h-4 w-4" aria-hidden="true" />
              </button>
              <span className="hidden md:inline font-mono text-xs text-slate-600 whitespace-nowrap">
                {actingSession
                  ? `acting:${actingSession.target_tenant_slug}`
                  : isPlatformAdmin
                    ? 'platform_admin'
                    : user.role}{' '}
                · {user.email}
              </span>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="inline-flex min-h-10 items-center gap-2 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            </div>
          </header>

          <ActingTenantBanner
            onExited={() => {
              if (resolvedSection !== 'platform-console' && resolvedSection !== 'mfa-security') {
                handleSelectSection('platform-console');
              }
            }}
          />

          <main id="main-content" className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
            <div className="mx-auto max-w-6xl">
              <ProtectedRoute routeId={resolvedSection} onNavigateFallback={handleSelectSection}>
                {resolvedSection === 'platform-console' && (
                  <PlatformConsoleSection
                    onEnteredActingTenant={() => {
                      handleSelectSection('overview');
                    }}
                  />
                )}
                {resolvedSection === 'executive' && <ExecutiveDashboardSection />}
                {resolvedSection === 'onboarding' && <OnboardingWizardSection />}
                {resolvedSection === 'analyst-dashboard' && <AnalystDashboardSection />}
                {resolvedSection === 'overview' && (
                  <OverviewSection
                    snapshot={probeQuery.data}
                    isFetching={probeQuery.isFetching}
                    onRefreshProbe={() => {
                      void probeQuery.refetch();
                    }}
                    onProbeLiveOrigin={(normalizedOrigin) => {
                      setProbeOrigin(normalizedOrigin);
                    }}
                  />
                )}
                {resolvedSection === 'assets' && <AssetsSection />}
                {resolvedSection === 'scans' && <ScansSection />}
                {resolvedSection === 'findings' && <FindingsSection />}
                {resolvedSection === 'vulnerabilities' && <VulnerabilitiesSection />}
                {resolvedSection === 'assessments' && <AssessmentsSection />}
                {resolvedSection === 'fix-first' && <FixFirstSection />}
                {resolvedSection === 'accuracy' && <AccuracyScorecardSection />}
                {resolvedSection === 'compliance' && <ComplianceSection />}
                {resolvedSection === 'exposure' && <ExposureSection />}
                {resolvedSection === 'exposure-graph' && <ExposureGraphSection />}
                {resolvedSection === 'connectors' && <ConnectorsSection />}
                {resolvedSection === 'collectors' && <CollectorsSection />}
                {resolvedSection === 'agentless' && <AgentlessSection />}
                {resolvedSection === 'agents' && <AgentsSection />}
                {resolvedSection === 'integrations' && <IntegrationsSection />}
                {resolvedSection === 'users-teams' && <UsersTeamsSection />}
                {resolvedSection === 'audit-logs' && <AuditLogsSection />}
                {resolvedSection === 'access-control' && <AccessControlSection />}
                {resolvedSection === 'mfa-security' && <MfaSetupSection />}
                {resolvedSection === 'developer-portal' && <DeveloperPortalSection />}
                {resolvedSection === 'assistant' && <AssistantSection />}
                {resolvedSection === 'architecture' && <ArchitectureSection />}
              </ProtectedRoute>
            </div>
          </main>
        </div>
      </div>

      <CommandPalette
        groups={navGroups}
        routeIcons={ROUTE_ICONS}
        isOpen={paletteOpen}
        prefs={palettePrefs}
        onTogglePin={handleTogglePinRoute}
        onClose={() => {
          setPaletteOpen(false);
        }}
        onSelectRoute={handleSelectSection}
      />
      <KeyboardShortcutsModal
        isOpen={shortcutsOpen}
        onClose={() => {
          setShortcutsOpen(false);
        }}
      />
    </div>
  );
}
