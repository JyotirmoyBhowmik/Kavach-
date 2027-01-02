import type { AgentGroupSchedule } from '../types/agentOperations';

export interface ScheduleOverlapWarning {
  intervalSeconds: number;
  groupNames: string[];
  message: string;
}

export function detectScheduleOverlaps(
  schedules: readonly AgentGroupSchedule[],
): ScheduleOverlapWarning[] {
  const byInterval = new Map<number, string[]>();
  for (const s of schedules) {
    if (!s.enabled) continue;
    const label = s.group_name ?? s.owner_group_id;
    const list = byInterval.get(s.inventory_interval_seconds) ?? [];
    list.push(label);
    byInterval.set(s.inventory_interval_seconds, list);
  }

  const warnings: ScheduleOverlapWarning[] = [];
  for (const [intervalSeconds, groupNames] of byInterval.entries()) {
    if (groupNames.length < 2) continue;
    const hours = intervalSeconds / 3600;
    const label = hours >= 1 ? `${String(Number(hours.toFixed(1)))}h` : `${String(Math.round(intervalSeconds / 60))}m`;
    warnings.push({
      intervalSeconds,
      groupNames,
      message: `${String(groupNames.length)} enabled groups share the ${label} interval (${groupNames.join(', ')}). Consider increasing jitter or staggering intervals to smooth check-in spikes.`,
    });
  }
  return warnings;
}

export function buildHourlyCheckinSlots(schedules: readonly AgentGroupSchedule[]): number[] {
  const slots: number[] = Array.from({ length: 24 }, () => 0);
  for (const s of schedules) {
    if (!s.enabled) continue;
    const intervalHours = Math.max(1, Math.round(s.inventory_interval_seconds / 3600));
    for (let hour = 0; hour < 24; hour += intervalHours) {
      slots[hour] = (slots[hour] ?? 0) + 1;
    }
  }
  return slots;
}
