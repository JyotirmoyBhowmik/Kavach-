import { GENERIC_AUTH_TYPES, type ConnectorFormErrors } from '../lib/connectorDomain';
import { asStringValue } from '../lib/connectorFormHelpers';
import type {
  ConnectorFormValues,
  ConnectorRecord,
  GenericAuthType,
  GenericConnectorMode,
} from '../types/api';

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

interface GenericAuthSettingsProps {
  mode: GenericConnectorMode;
  parsedConfig: Record<string, unknown>;
  formValues: ConnectorFormValues;
  formErrors: ConnectorFormErrors;
  editingConnector: ConnectorRecord | null;
  onUpdateConfig: (mutator: (draft: Record<string, unknown>) => Record<string, unknown>) => void;
  onChangeFormValues: (updater: (prev: ConnectorFormValues) => ConnectorFormValues) => void;
}

export function GenericAuthSettings({
  mode,
  parsedConfig,
  formValues,
  formErrors,
  editingConnector,
  onUpdateConfig,
  onChangeFormValues,
}: GenericAuthSettingsProps) {
  const authCfg = asRecord(parsedConfig.auth);
  const rawAuthType = asStringValue(
    authCfg.type,
    mode === 'webhook' ? 'none' : 'api_key_header',
  ).toLowerCase();
  const authType: GenericAuthType =
    rawAuthType === 'none' ||
    rawAuthType === 'bearer' ||
    rawAuthType === 'basic' ||
    rawAuthType === 'oauth_client_credentials'
      ? rawAuthType
      : 'api_key_header';

  return (
    <div className="space-y-3 rounded-md border border-slate-200 bg-white p-3.5">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="generic-auth-type" className="block text-xs font-medium text-slate-700">
            Authentication Type
          </label>
          <select
            id="generic-auth-type"
            value={authType}
            onChange={(event) => {
              const nextAuth = event.target.value as GenericAuthType;
              onUpdateConfig((d) => ({
                ...d,
                auth:
                  nextAuth === 'api_key_header'
                    ? {
                        type: 'api_key_header',
                        header_name: asStringValue(authCfg.header_name, 'X-API-Key'),
                      }
                    : nextAuth === 'oauth_client_credentials'
                      ? {
                          type: 'oauth_client_credentials',
                          token_url: asStringValue(authCfg.token_url),
                          scope: asStringValue(authCfg.scope),
                        }
                      : { type: nextAuth },
              }));
            }}
            className={SELECT_CLASS}
          >
            {GENERIC_AUTH_TYPES.filter((opt) => mode === 'file_fetch' || opt.value !== 'none').map(
              (opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ),
            )}
          </select>
        </div>
        {authType === 'api_key_header' && (
          <div>
            <label
              htmlFor="generic-header-name"
              className="block text-xs font-medium text-slate-700"
            >
              Header Name
            </label>
            <input
              id="generic-header-name"
              type="text"
              value={asStringValue(authCfg.header_name, 'X-API-Key')}
              onChange={(e) => {
                onUpdateConfig((d) => ({
                  ...d,
                  auth: {
                    ...asRecord(d.auth),
                    type: 'api_key_header',
                    header_name: e.target.value,
                  },
                }));
              }}
              className={INPUT_CLASS}
            />
          </div>
        )}
      </div>

      {authType === 'api_key_header' && (
        <div>
          <label htmlFor="generic-api-key" className="block text-xs font-medium text-slate-700">
            API Key (Write-Only)
          </label>
          <input
            id="generic-api-key"
            type="password"
            autoComplete="new-password"
            value={formValues.generic_api_key}
            onChange={(e) => {
              onChangeFormValues((prev) => ({ ...prev, generic_api_key: e.target.value }));
            }}
            placeholder={
              editingConnector ? 'Leave blank to keep saved API key' : 'Read-only API key'
            }
            className={`${INPUT_CLASS} bg-white`}
          />
          {formErrors.generic_api_key && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.generic_api_key}</p>
          )}
        </div>
      )}

      {authType === 'bearer' && (
        <div>
          <label
            htmlFor="generic-bearer-token"
            className="block text-xs font-medium text-slate-700"
          >
            Bearer Token (Write-Only)
          </label>
          <input
            id="generic-bearer-token"
            type="password"
            autoComplete="new-password"
            value={formValues.generic_bearer_token}
            onChange={(e) => {
              onChangeFormValues((prev) => ({ ...prev, generic_bearer_token: e.target.value }));
            }}
            placeholder={
              editingConnector ? 'Leave blank to keep saved bearer token' : 'Read-only bearer token'
            }
            className={`${INPUT_CLASS} bg-white`}
          />
          {formErrors.generic_bearer_token && (
            <p className="mt-1 text-xs text-rose-700">{formErrors.generic_bearer_token}</p>
          )}
        </div>
      )}

      {authType === 'basic' && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label
              htmlFor="generic-basic-user"
              className="block text-xs font-medium text-slate-700"
            >
              Basic Username (Write-Only)
            </label>
            <input
              id="generic-basic-user"
              type="text"
              autoComplete="off"
              value={formValues.generic_basic_username}
              onChange={(e) => {
                onChangeFormValues((prev) => ({ ...prev, generic_basic_username: e.target.value }));
              }}
              placeholder={editingConnector ? 'Leave blank to keep saved' : 'ro-service-user'}
              className={`${INPUT_CLASS} bg-white`}
            />
            {formErrors.generic_basic_username && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.generic_basic_username}</p>
            )}
          </div>
          <div>
            <label
              htmlFor="generic-basic-pass"
              className="block text-xs font-medium text-slate-700"
            >
              Basic Password (Write-Only)
            </label>
            <input
              id="generic-basic-pass"
              type="password"
              autoComplete="new-password"
              value={formValues.generic_basic_password}
              onChange={(e) => {
                onChangeFormValues((prev) => ({ ...prev, generic_basic_password: e.target.value }));
              }}
              placeholder={editingConnector ? 'Leave blank to keep saved' : 'Read-only password'}
              className={`${INPUT_CLASS} bg-white`}
            />
            {formErrors.generic_basic_password && (
              <p className="mt-1 text-xs text-rose-700">{formErrors.generic_basic_password}</p>
            )}
          </div>
        </div>
      )}

      {authType === 'oauth_client_credentials' && (
        <div className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="generic-oauth-token-url"
                className="block text-xs font-medium text-slate-700"
              >
                OAuth Token URL (HTTPS, Allowlisted)
              </label>
              <input
                id="generic-oauth-token-url"
                type="url"
                value={asStringValue(authCfg.token_url)}
                onChange={(e) => {
                  onUpdateConfig((d) => ({
                    ...d,
                    auth: {
                      ...asRecord(d.auth),
                      type: 'oauth_client_credentials',
                      token_url: e.target.value,
                    },
                  }));
                }}
                placeholder="https://api.vendor.example.com/oauth2/token"
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label
                htmlFor="generic-oauth-scope"
                className="block text-xs font-medium text-slate-700"
              >
                Read-Only Scope (Optional)
              </label>
              <input
                id="generic-oauth-scope"
                type="text"
                value={asStringValue(authCfg.scope)}
                onChange={(e) => {
                  onUpdateConfig((d) => ({
                    ...d,
                    auth: {
                      ...asRecord(d.auth),
                      type: 'oauth_client_credentials',
                      scope: e.target.value,
                    },
                  }));
                }}
                placeholder="findings:read"
                className={INPUT_CLASS}
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="generic-oauth-client-id"
                className="block text-xs font-medium text-slate-700"
              >
                OAuth Client ID (Write-Only)
              </label>
              <input
                id="generic-oauth-client-id"
                type="text"
                autoComplete="off"
                value={formValues.generic_oauth_client_id}
                onChange={(e) => {
                  onChangeFormValues((prev) => ({
                    ...prev,
                    generic_oauth_client_id: e.target.value,
                  }));
                }}
                placeholder={editingConnector ? 'Leave blank to keep saved' : 'client_id'}
                className={`${INPUT_CLASS} bg-white`}
              />
              {formErrors.generic_oauth_client_id && (
                <p className="mt-1 text-xs text-rose-700">{formErrors.generic_oauth_client_id}</p>
              )}
            </div>
            <div>
              <label
                htmlFor="generic-oauth-client-secret"
                className="block text-xs font-medium text-slate-700"
              >
                OAuth Client Secret (Write-Only)
              </label>
              <input
                id="generic-oauth-client-secret"
                type="password"
                autoComplete="new-password"
                value={formValues.generic_oauth_client_secret}
                onChange={(e) => {
                  onChangeFormValues((prev) => ({
                    ...prev,
                    generic_oauth_client_secret: e.target.value,
                  }));
                }}
                placeholder={editingConnector ? 'Leave blank to keep saved' : 'client_secret'}
                className={`${INPUT_CLASS} bg-white`}
              />
              {formErrors.generic_oauth_client_secret && (
                <p className="mt-1 text-xs text-rose-700">
                  {formErrors.generic_oauth_client_secret}
                </p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
