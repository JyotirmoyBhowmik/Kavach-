import { useEffect, useState, type FormEvent } from 'react';
import { validateSlackWebhookClient, validateSlaPolicyUpdateClient } from '../lib/findingDomain';
import { extractApiErrorMessage } from '../lib/kavachDomain';
import type {
  RemediationSweepSummary,
  TenantNotificationChannel,
  TenantNotificationChannelUpdate,
  TenantSlaPolicy,
  TenantSlaPolicyUpdate,
} from '../types/api';
import { FindingAdminSettingsTab } from './FindingInboxAndSettings';

interface FindingAdminSettingsContainerProps {
  slaPolicy: TenantSlaPolicy;
  notificationChannel: TenantNotificationChannel;
  isSweeping: boolean;
  onRunSweep: () => Promise<void>;
  onUpdateSlaPolicy: (payload: TenantSlaPolicyUpdate) => Promise<TenantSlaPolicy>;
  onUpdateNotificationChannel: (
    payload: TenantNotificationChannelUpdate,
  ) => Promise<TenantNotificationChannel>;
  onTestSlackWebhook: (webhookUrl?: string | null) => Promise<{ ok: boolean; detail: string }>;
  onStatusMessage: (msg: string | null) => void;
  onErrorMessage: (msg: string | null) => void;
}

export function FindingAdminSettingsContainer({
  slaPolicy,
  notificationChannel,
  isSweeping,
  onRunSweep,
  onUpdateSlaPolicy,
  onUpdateNotificationChannel,
  onTestSlackWebhook,
  onStatusMessage,
  onErrorMessage,
}: FindingAdminSettingsContainerProps) {
  const [slaDraft, setSlaDraft] = useState<TenantSlaPolicyUpdate>({ ...slaPolicy });
  const [channelDraft, setChannelDraft] = useState<TenantNotificationChannelUpdate>({
    in_app_enabled: notificationChannel.in_app_enabled,
    email_enabled: notificationChannel.email_enabled,
    slack_enabled: notificationChannel.slack_enabled,
    slack_webhook_url: '',
    clear_slack_webhook: false,
    slack_channel_label: notificationChannel.slack_channel_label ?? '',
    notify_on_assignment: notificationChannel.notify_on_assignment,
    notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
    notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
    notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
  });
  const [isSavingAdmin, setIsSavingAdmin] = useState(false);

  useEffect(() => {
    setSlaDraft({ ...slaPolicy });
  }, [slaPolicy]);

  useEffect(() => {
    setChannelDraft((prev) => ({
      ...prev,
      in_app_enabled: notificationChannel.in_app_enabled,
      email_enabled: notificationChannel.email_enabled,
      slack_enabled: notificationChannel.slack_enabled,
      slack_channel_label: notificationChannel.slack_channel_label ?? '',
      notify_on_assignment: notificationChannel.notify_on_assignment,
      notify_on_sla_approaching: notificationChannel.notify_on_sla_approaching,
      notify_on_sla_breach: notificationChannel.notify_on_sla_breach,
      notify_on_exception_expiry: notificationChannel.notify_on_exception_expiry,
    }));
  }, [notificationChannel]);

  const handleSaveSlaPolicy = async (event: FormEvent) => {
    event.preventDefault();
    onErrorMessage(null);
    onStatusMessage(null);
    const valErr = validateSlaPolicyUpdateClient(slaDraft);
    if (valErr) {
      onErrorMessage(valErr);
      return;
    }
    setIsSavingAdmin(true);
    try {
      await onUpdateSlaPolicy(slaDraft);
      onStatusMessage('SLA policy updated and active finding deadlines recomputed.');
    } catch (err) {
      onErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSavingAdmin(false);
    }
  };

  const handleSaveChannel = async (event: FormEvent) => {
    event.preventDefault();
    onErrorMessage(null);
    onStatusMessage(null);
    if (channelDraft.slack_webhook_url?.trim()) {
      const urlErr = validateSlackWebhookClient(channelDraft.slack_webhook_url);
      if (urlErr) {
        onErrorMessage(urlErr);
        return;
      }
    }
    setIsSavingAdmin(true);
    try {
      await onUpdateNotificationChannel({
        ...channelDraft,
        slack_webhook_url: channelDraft.slack_webhook_url?.trim() || null,
        slack_channel_label: channelDraft.slack_channel_label?.trim() || null,
      });
      setChannelDraft((prev) => ({ ...prev, slack_webhook_url: '', clear_slack_webhook: false }));
      onStatusMessage('Notification channels saved.');
    } catch (err) {
      onErrorMessage(extractApiErrorMessage(err));
    } finally {
      setIsSavingAdmin(false);
    }
  };

  const handleTestSlack = async () => {
    onErrorMessage(null);
    onStatusMessage(null);
    try {
      const res = await onTestSlackWebhook(channelDraft.slack_webhook_url?.trim() || null);
      if (res.ok) onStatusMessage(res.detail);
      else onErrorMessage(res.detail);
    } catch (err) {
      onErrorMessage(extractApiErrorMessage(err));
    }
  };

  return (
    <FindingAdminSettingsTab
      slaDraft={slaDraft}
      channelDraft={channelDraft}
      slackConfigured={notificationChannel.slack_webhook_configured}
      slackMasked={notificationChannel.slack_webhook_masked ?? null}
      isSavingAdmin={isSavingAdmin}
      isSweeping={isSweeping}
      onChangeSlaDraft={setSlaDraft}
      onChangeChannelDraft={setChannelDraft}
      onRunSweep={onRunSweep}
      onSaveSlaPolicy={handleSaveSlaPolicy}
      onSaveChannel={handleSaveChannel}
      onTestSlack={handleTestSlack}
    />
  );
}

export type { RemediationSweepSummary };
