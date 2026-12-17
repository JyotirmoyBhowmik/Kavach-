import { useEffect, useState } from 'react';
import { buildTicketingProviderDraft, validateTicketingForm } from '../lib/integrationDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  TicketingIntegration,
  TicketingIntegrationUpsert,
  TicketingProvider,
} from '../types/api';
import { TicketingProviderCard } from './TicketingProviderCard';

interface TicketingConfigTabProps {
  ticketingIntegrations: readonly TicketingIntegration[];
  canManage: boolean;
  isBusy: boolean;
  onSetBusy: (busy: boolean) => void;
  onStatus: (msg: string | null) => void;
  onError: (msg: string | null) => void;
  onCopy: (label: string, value: string) => void;
  onUpsert: (
    provider: TicketingProvider,
    payload: TicketingIntegrationUpsert,
  ) => Promise<TicketingIntegration>;
  onDelete: (provider: TicketingProvider) => Promise<void>;
}

export function TicketingConfigTab({
  ticketingIntegrations,
  canManage,
  isBusy,
  onSetBusy,
  onStatus,
  onError,
  onCopy,
  onUpsert,
  onDelete,
}: TicketingConfigTabProps) {
  const existingJira = ticketingIntegrations.find((item) => item.provider === 'jira');
  const existingServiceNow = ticketingIntegrations.find((item) => item.provider === 'servicenow');
  const [jiraDraft, setJiraDraft] = useState<TicketingIntegrationUpsert>(() =>
    buildTicketingProviderDraft('jira', existingJira),
  );
  const [snDraft, setSnDraft] = useState<TicketingIntegrationUpsert>(() =>
    buildTicketingProviderDraft('servicenow', existingServiceNow),
  );
  const [revealedWebhookSecret, setRevealedWebhookSecret] = useState<{
    provider: TicketingProvider;
    secret: string;
  } | null>(null);

  useEffect(() => {
    if (existingJira) setJiraDraft(buildTicketingProviderDraft('jira', existingJira));
  }, [existingJira]);

  useEffect(() => {
    if (existingServiceNow) {
      setSnDraft(buildTicketingProviderDraft('servicenow', existingServiceNow));
    }
  }, [existingServiceNow]);

  const handleSave = async (
    provider: TicketingProvider,
    draft: TicketingIntegrationUpsert,
    rotateSecret: boolean,
  ) => {
    onError(null);
    onStatus(null);
    const payload: TicketingIntegrationUpsert = {
      ...draft,
      api_token_or_password: draft.api_token_or_password?.trim() || null,
      auth_email_or_username: draft.auth_email_or_username?.trim() || null,
      webhook_secret: draft.webhook_secret?.trim() || null,
      rotate_webhook_secret: rotateSecret,
    };
    const err = validateTicketingForm(provider, payload);
    if (err) {
      onError(err);
      return;
    }
    onSetBusy(true);
    try {
      const saved = await onUpsert(provider, payload);
      if (saved.generated_webhook_secret_once) {
        setRevealedWebhookSecret({ provider, secret: saved.generated_webhook_secret_once });
      }
      onStatus(
        `${provider === 'jira' ? 'Jira' : 'ServiceNow'} configuration saved (credentials encrypted at rest).`,
      );
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  const handleRemove = async (provider: TicketingProvider) => {
    onError(null);
    onStatus(null);
    onSetBusy(true);
    try {
      await onDelete(provider);
      if (provider === 'jira') setJiraDraft(buildTicketingProviderDraft('jira'));
      else setSnDraft(buildTicketingProviderDraft('servicenow'));
      onStatus(`${provider === 'jira' ? 'Jira' : 'ServiceNow'} configuration removed.`);
    } catch (e) {
      onError(extractApiErrorMessage(e));
    } finally {
      onSetBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <TicketingProviderCard
        provider="jira"
        title="Jira Cloud / Data Center"
        existing={existingJira}
        draft={jiraDraft}
        canManage={canManage}
        isBusy={isBusy}
        projectLabel="Jira Project Key"
        emailLabel="Service Account Email"
        revealedSecret={
          revealedWebhookSecret?.provider === 'jira' ? revealedWebhookSecret.secret : null
        }
        onChangeDraft={setJiraDraft}
        onSave={(p, d, r) => void handleSave(p, d, r)}
        onDelete={(p) => void handleRemove(p)}
        onCopy={onCopy}
      />
      <TicketingProviderCard
        provider="servicenow"
        title="ServiceNow ITSM / SecOps"
        existing={existingServiceNow}
        draft={snDraft}
        canManage={canManage}
        isBusy={isBusy}
        projectLabel="Target Table (incident / sn_vul_vulnerable_item)"
        emailLabel="Service Account Username"
        revealedSecret={
          revealedWebhookSecret?.provider === 'servicenow' ? revealedWebhookSecret.secret : null
        }
        onChangeDraft={setSnDraft}
        onSave={(p, d, r) => void handleSave(p, d, r)}
        onDelete={(p) => void handleRemove(p)}
        onCopy={onCopy}
      />
    </div>
  );
}
