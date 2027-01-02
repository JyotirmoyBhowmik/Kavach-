export interface AssistantPlaybook {
  id: string;
  label: string;
  description: string;
  prompt: string;
}

export const ASSISTANT_PLAYBOOKS: readonly AssistantPlaybook[] = [
  {
    id: 'morning-triage',
    label: 'Morning Triage Brief',
    description: 'Summarize urgent open KEV and critical findings to prioritize today.',
    prompt: 'Show open critical KEV findings and summarize what to triage first today',
  },
  {
    id: 'patch-ticket',
    label: 'Draft Patch Ticket',
    description: 'Generate a concise ticket description for the top remediation action.',
    prompt: 'Draft a remediation ticket description for the top fix-first patch plan item',
  },
  {
    id: 'weekly-exec',
    label: 'Executive Weekly Summary',
    description: 'Create a plain-language weekly posture briefing for leadership.',
    prompt: 'Summarize the weekly security posture and risk trends for executives',
  },
  {
    id: 'exception-draft',
    label: 'Exception Justification',
    description: 'Draft review-ready risk-acceptance wording for a pending exception.',
    prompt: 'Suggest clear risk-exception wording for review on a low-risk dev finding',
  },
];

export function formatAssistantResponseMarkdown(params: {
  query: string;
  answer: string;
  structuredQuery: { tool: string; params: Record<string, unknown>; read_only: boolean } | null;
}): string {
  const lines = [
    '## Kavach Assistant Response',
    '',
    `**Prompt:** ${params.query.trim()}`,
    '',
    params.answer.trim(),
  ];

  if (params.structuredQuery) {
    lines.push(
      '',
      '### Structured Read-Only Query',
      '```json',
      JSON.stringify(params.structuredQuery, null, 2),
      '```',
    );
  }

  return lines.join('\n') + '\n';
}
