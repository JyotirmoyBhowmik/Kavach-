import {
  AlertTriangle,
  Check,
  CheckCircle2,
  History,
  KeyRound,
  PauseCircle,
  Pencil,
  Play,
  ShieldCheck,
} from 'lucide-react';
import {
  formatConnectorAlertTypeLabel,
  formatConnectorStatusLabel,
  formatScheduleLabel,
} from '../lib/connectorDomain';
import type { ConnectorAlertRecord, ConnectorRecord, ConnectorStatus } from '../types/api';

interface ConnectorsTablePanelProps {
  connectors: ConnectorRecord[];
  connectorAlerts: ConnectorAlertRecord[];
  selectedConnectorId: string | null;
  busyConnectorId: string | null;
  loadingConnectors: boolean;
  isAdmin: boolean;
  teamNameById: Map<string, string>;
  stats: {
    total: number;
    activeCount: number;
    attentionCount: number;
    resumableCount: number;
  };
  onSelectConnector: (connectorId: string) => void;
  onAcknowledgeAlert: (alert: ConnectorAlertRecord) => Promise<void>;
  onRunNow: (connector: ConnectorRecord) => Promise<void>;
  onTestConnector: (connector: ConnectorRecord) => Promise<void>;
  onEditConnector: (connector: ConnectorRecord) => void;
  onRotateCredentials: (connector: ConnectorRecord) => void;
  onToggleStatus: (connector: ConnectorRecord) => Promise<void>;
  formatTimestamp: (iso: string | null) => string;
}

function statusTextClass(status: ConnectorStatus): string {
  switch (status) {
    case 'active':
      return 'text-emerald-700 font-medium';
    case 'error':
      return 'text-rose-700 font-medium';
    case 'disabled':
      return 'text-slate-500 font-medium';
  }
}

export function ConnectorsTablePanel({
  connectors,
  connectorAlerts,
  selectedConnectorId,
  busyConnectorId,
  loadingConnectors,
  isAdmin,
  teamNameById,
  stats,
  onSelectConnector,
  onAcknowledgeAlert,
  onRunNow,
  onTestConnector,
  onEditConnector,
  onRotateCredentials,
  onToggleStatus,
  formatTimestamp,
}: ConnectorsTablePanelProps) {
  return (
    <>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Configured Connectors
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-900">
            {stats.total}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Active</p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-emerald-700">
            {stats.activeCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Disabled / Error
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-slate-700">
            {stats.attentionCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white px-5 py-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Resumable Checkpoints
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold tabular-nums text-amber-700">
            {stats.resumableCount}
          </p>
        </div>
      </div>

      {connectorAlerts.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-amber-300 bg-amber-50/90 px-5 py-4 text-sm text-amber-950"
        >
          <div className="flex items-center gap-2 font-semibold text-amber-900">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" aria-hidden="true" />
            <span>
              {connectorAlerts.length} Scheduled Sync{' '}
              {connectorAlerts.length === 1 ? 'Alert' : 'Alerts'} Requiring Attention
            </span>
          </div>
          <ul className="mt-3 divide-y divide-amber-200/80">
            {connectorAlerts.map((alert) => (
              <li
                key={alert.id}
                className="flex flex-col gap-2 py-2.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <p className="font-medium text-amber-950">
                    {alert.connector_name ?? alert.connector_id.slice(0, 8)} ·{' '}
                    <span className="font-normal text-amber-800">
                      {formatConnectorAlertTypeLabel(alert.alert_type)} (
                      {alert.consecutive_failures}{' '}
                      {alert.consecutive_failures === 1 ? 'failure' : 'consecutive failures'})
                    </span>
                  </p>
                  <p className="mt-0.5 text-xs text-amber-900/90">{alert.message}</p>
                </div>
                {isAdmin && (
                  <button
                    type="button"
                    onClick={() => void onAcknowledgeAlert(alert)}
                    className="inline-flex min-h-8 shrink-0 items-center gap-1 rounded-md border border-amber-400 bg-white px-2.5 py-1 text-xs font-medium text-amber-900 hover:bg-amber-100"
                  >
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Acknowledge</span>
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Tenant Connectors</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Credentials are encrypted at rest and never exposed after save. Select a connector to
              inspect its sync history.
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500">
            {connectors.length} total
          </span>
        </div>

        {loadingConnectors && connectors.length === 0 ? (
          <div className="px-6 py-12 text-center text-sm text-slate-600">
            Loading configured connectors...
          </div>
        ) : connectors.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-slate-900">No connectors configured yet</p>
            <p className="mt-1 text-sm text-slate-600">
              Add a connector with read-only credentials to begin automated asset and finding syncs.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-600">
                <tr>
                  <th scope="col" className="px-5 py-3">
                    Connector
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Owner Group
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Status
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Schedule
                  </th>
                  <th scope="col" className="px-4 py-3">
                    Last Success
                  </th>
                  <th scope="col" className="px-5 py-3 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 bg-white">
                {connectors.map((connector) => {
                  const isSelected = connector.id === selectedConnectorId;
                  const isBusy = busyConnectorId === connector.id;
                  const groupLabel =
                    teamNameById.get(connector.owner_group_id) ??
                    connector.owner_group_id.slice(0, 8);
                  return (
                    <tr
                      key={connector.id}
                      className={isSelected ? 'bg-slate-50/90' : 'hover:bg-slate-50/60'}
                    >
                      <td className="min-w-[12rem] px-5 py-4 align-top">
                        <button
                          type="button"
                          onClick={() => {
                            onSelectConnector(connector.id);
                          }}
                          className="text-left focus:outline-none focus:underline"
                        >
                          <span className="block font-medium text-slate-900">{connector.name}</span>
                          <span className="mt-0.5 block font-mono text-xs text-slate-500">
                            {connector.type} · key:{connector.credentials_key_id}
                          </span>
                        </button>
                        {connector.last_error && (
                          <p className="mt-1 text-xs text-rose-700">{connector.last_error}</p>
                        )}
                        {(connector.consecutive_failures ?? 0) > 0 && (
                          <p className="mt-0.5 font-mono text-xs text-amber-800">
                            {connector.consecutive_failures} failed{' '}
                            {connector.consecutive_failures === 1 ? 'attempt' : 'attempts'}
                            {connector.next_retry_at
                              ? ` · next retry ${formatTimestamp(connector.next_retry_at)}`
                              : ''}
                          </p>
                        )}
                      </td>
                      <td className="px-4 py-4 align-top text-slate-700">{groupLabel}</td>
                      <td className="px-4 py-4 align-top">
                        <span className={`text-xs ${statusTextClass(connector.status)}`}>
                          {formatConnectorStatusLabel(connector.status)}
                        </span>
                      </td>
                      <td className="px-4 py-4 align-top text-slate-700 whitespace-nowrap">
                        {formatScheduleLabel(connector.schedule)}
                      </td>
                      <td className="px-4 py-4 align-top font-mono text-xs tabular-nums text-slate-600 whitespace-nowrap">
                        {formatTimestamp(connector.last_success_at)}
                      </td>
                      <td className="min-w-[13rem] px-5 py-4 align-top">
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              onSelectConnector(connector.id);
                            }}
                            className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                          >
                            <History className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>History</span>
                          </button>
                          {isAdmin && (
                            <>
                              <button
                                type="button"
                                disabled={isBusy || connector.status === 'disabled'}
                                onClick={() => void onRunNow(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md bg-slate-900 px-2 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                              >
                                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Run now</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void onTestConnector(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Test</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => {
                                  onEditConnector(connector);
                                }}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Edit</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => {
                                  onRotateCredentials(connector);
                                }}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Rotate Creds</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void onToggleStatus(connector)}
                                className="inline-flex min-h-8 items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                              >
                                {connector.status === 'disabled' ? (
                                  <>
                                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                                    <span>Enable</span>
                                  </>
                                ) : (
                                  <>
                                    <PauseCircle className="h-3.5 w-3.5" aria-hidden="true" />
                                    <span>Disable</span>
                                  </>
                                )}
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
