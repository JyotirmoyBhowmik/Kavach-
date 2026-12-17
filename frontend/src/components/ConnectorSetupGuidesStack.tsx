import type { ConnectorRecord } from '../types/api';
import { AwsInspectorSetupPanel } from './AwsInspectorSetupPanel';
import {
  CrowdStrikeSetupPanel,
  GenericConnectorSummaryPanel,
  MicrosoftDefenderSetupPanel,
} from './DefenderAndFalconSetupPanels';

interface ConnectorSetupGuidesStackProps {
  selectedConnector: ConnectorRecord | null;
  apiBaseUrl: string;
  isAdmin: boolean;
  awsGuideTab: 'iam' | 'trust' | 'eventbridge';
  defenderGuideTab: 'cloud' | 'endpoint' | 'cli';
  copiedKey: string | null;
  onChangeAwsGuideTab: (tab: 'iam' | 'trust' | 'eventbridge') => void;
  onChangeDefenderGuideTab: (tab: 'cloud' | 'endpoint' | 'cli') => void;
  onCopyText: (key: string, value: string) => Promise<void>;
  onOpenBuilder: (connector: ConnectorRecord) => void;
}

export function ConnectorSetupGuidesStack({
  selectedConnector,
  apiBaseUrl,
  isAdmin,
  awsGuideTab,
  defenderGuideTab,
  copiedKey,
  onChangeAwsGuideTab,
  onChangeDefenderGuideTab,
  onCopyText,
  onOpenBuilder,
}: ConnectorSetupGuidesStackProps) {
  if (!selectedConnector) return null;

  return (
    <>
      {selectedConnector.type === 'aws_inspector' && (
        <AwsInspectorSetupPanel
          connector={selectedConnector}
          apiBaseUrl={apiBaseUrl}
          activeTab={awsGuideTab}
          onChangeTab={onChangeAwsGuideTab}
          copiedKey={copiedKey}
          onCopyText={onCopyText}
        />
      )}

      {selectedConnector.type === 'microsoft_defender' && (
        <MicrosoftDefenderSetupPanel
          connector={selectedConnector}
          activeTab={defenderGuideTab}
          onChangeTab={onChangeDefenderGuideTab}
          copiedKey={copiedKey}
          onCopyText={onCopyText}
        />
      )}

      {selectedConnector.type === 'crowdstrike_falcon' && (
        <CrowdStrikeSetupPanel connector={selectedConnector} />
      )}

      {selectedConnector.type === 'generic' && (
        <GenericConnectorSummaryPanel
          connector={selectedConnector}
          apiBaseUrl={apiBaseUrl}
          isAdmin={isAdmin}
          copiedKey={copiedKey}
          onCopyText={onCopyText}
          onOpenBuilder={onOpenBuilder}
        />
      )}
    </>
  );
}
