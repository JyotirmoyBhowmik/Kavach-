import assert from 'node:assert/strict';
import { test } from 'vitest';

import {
  CONNECTOR_SCHEDULES,
  computeSchedulerBackoffMinutes,
  formatConnectorAlertTypeLabel,
  formatScheduleLabel,
} from '../src/lib/connectorDomain';

test('CONNECTOR_SCHEDULES includes every_15m cadence for serverless scheduler ticks', () => {
  const match = CONNECTOR_SCHEDULES.find((item) => item.value === 'every_15m');
  assert.ok(match);
  assert.equal(formatScheduleLabel('every_15m'), 'Every 15 minutes');
});

test('formatConnectorAlertTypeLabel returns clear operator labels', () => {
  assert.equal(formatConnectorAlertTypeLabel('repeated_failure'), 'Repeated sync failures');
  assert.equal(formatConnectorAlertTypeLabel('stuck_run'), 'Stuck sync reaped');
});

test('computeSchedulerBackoffMinutes applies exponential backoff capped at maxHours', () => {
  assert.equal(computeSchedulerBackoffMinutes(0), 0);
  assert.equal(computeSchedulerBackoffMinutes(1), 15);
  assert.equal(computeSchedulerBackoffMinutes(2), 30);
  assert.equal(computeSchedulerBackoffMinutes(3), 60);
  assert.equal(computeSchedulerBackoffMinutes(4), 120);
  assert.equal(computeSchedulerBackoffMinutes(10), 24 * 60);
});
