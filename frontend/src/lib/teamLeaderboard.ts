import type { GroupFindingsItem } from '../types/reporting';

export interface TeamLeaderboardRow {
  rank: number;
  groupId: string;
  groupName: string;
  openCount: number;
  criticalHighCount: number;
  overdueCount: number;
  kevCount: number;
  avgRiskScore: number;
  onTimePct: number;
  ratingGrade: string | null;
}

export function buildTeamLeaderboard(groups: readonly GroupFindingsItem[]): TeamLeaderboardRow[] {
  const rows = groups.map((g) => {
    const onTimePct =
      g.open_count > 0
        ? Number((((g.open_count - g.overdue_count) / g.open_count) * 100).toFixed(1))
        : 100;
    return {
      rank: 0,
      groupId: g.group_id,
      groupName: g.group_name,
      openCount: g.open_count,
      criticalHighCount: g.critical_high_count,
      overdueCount: g.overdue_count,
      kevCount: g.kev_count,
      avgRiskScore: Number(g.avg_risk_score.toFixed(1)),
      onTimePct: Math.max(0, Math.min(100, onTimePct)),
      ratingGrade: g.rating_grade ?? null,
    };
  });

  rows.sort((a, b) => {
    if (b.onTimePct !== a.onTimePct) return b.onTimePct - a.onTimePct;
    if (a.overdueCount !== b.overdueCount) return a.overdueCount - b.overdueCount;
    if (a.avgRiskScore !== b.avgRiskScore) return a.avgRiskScore - b.avgRiskScore;
    return a.groupName.localeCompare(b.groupName);
  });

  return rows.map((row, idx) => ({ ...row, rank: idx + 1 }));
}
