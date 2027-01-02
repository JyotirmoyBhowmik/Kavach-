export type RuleOperator = 'eq' | 'neq' | 'in' | 'gte' | 'lte' | 'contains';
export type RuleActionType =
  | 'create_ticket'
  | 'notify_owner'
  | 'auto_accept_risk'
  | 'escalate_sla';

export interface BuilderCondition {
  id: string;
  field: string;
  op: RuleOperator;
  value: string;
}

export interface BuilderAction {
  id: string;
  type: RuleActionType;
  target: string;
}

export interface RuleDryRunPayload {
  rules: Array<{
    id: string;
    name: string;
    enabled: boolean;
    conditions: Array<{ field: string; op: RuleOperator; value: unknown }>;
    actions: Array<{ type: RuleActionType; params: Record<string, string> }>;
  }>;
  context: Record<string, unknown>;
  dry_run: boolean;
}

export interface RuleEvaluateResponse {
  dry_run: boolean;
  matched_rules: Array<{
    rule_id: string;
    rule_name: string;
    dry_run: boolean;
    actions: Array<{ type: string; params: Record<string, unknown> }>;
  }>;
  audit_events: Array<{
    action: string;
    rule_id: string;
    rule_name: string;
    recorded_at: string;
  }>;
}

export const RULE_FIELDS = [
  'severity',
  'is_kev',
  'internet_exposed',
  'cvss_score',
  'environment',
  'asset_criticality',
  'package_name',
] as const;

export const RULE_OPERATORS: readonly RuleOperator[] = ['eq', 'neq', 'in', 'gte', 'lte', 'contains'];

export const RULE_ACTION_TYPES: readonly RuleActionType[] = [
  'create_ticket',
  'notify_owner',
  'escalate_sla',
  'auto_accept_risk',
];

function coerceValue(raw: string, op: RuleOperator): unknown {
  const trimmed = raw.trim();
  if (op === 'in') {
    return trimmed
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed !== '' && !Number.isNaN(Number(trimmed))) {
    return Number(trimmed);
  }
  return trimmed;
}

export function buildEvaluateRulesPayload(params: {
  ruleName: string;
  conditions: readonly BuilderCondition[];
  actions: readonly BuilderAction[];
  context: Record<string, unknown>;
  dryRun?: boolean;
}): RuleDryRunPayload {
  return {
    rules: [
      {
        id: 'builder-preview',
        name: params.ruleName.trim() || 'Untitled Rule',
        enabled: true,
        conditions: params.conditions.map((c) => ({
          field: c.field.trim(),
          op: c.op,
          value: coerceValue(c.value, c.op),
        })),
        actions: params.actions.map((a) => ({
          type: a.type,
          params: a.target.trim() ? { target: a.target.trim() } : {},
        })),
      },
    ],
    context: params.context,
    dry_run: params.dryRun ?? true,
  };
}
