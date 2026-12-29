import assert from 'node:assert/strict';
import { test } from 'vitest';
import { getNavRoutesForRole } from '../src/lib/authDomain';
import {
  buildNavLayout,
  createDefaultNavPreferences,
  isNavLayoutCustomized,
  moveItemInArray,
  reorderById,
} from '../src/lib/navLayout';

test('buildNavLayout groups all role routes by function without dropping any route', () => {
  const adminRoutes = getNavRoutesForRole('admin', true);
  const defaults = createDefaultNavPreferences();
  const groups = buildNavLayout(adminRoutes, defaults);

  assert.deepEqual(
    groups.map((g) => g.id),
    ['command', 'exposure', 'collection', 'governance'],
  );

  const flattened = groups.flatMap((g) => g.items.map((i) => i.id));
  assert.equal(flattened.length, adminRoutes.length);
  assert.equal(new Set(flattened).size, adminRoutes.length);
  assert.equal(isNavLayoutCustomized(defaults), false);
});

test('buildNavLayout applies custom group order, item order, and collapsed state', () => {
  const adminRoutes = getNavRoutesForRole('admin', false);
  const prefs = {
    groupOrder: moveItemInArray(createDefaultNavPreferences().groupOrder, 2, 'up'),
    itemOrder: {
      collection: ['connectors', 'agents'] as const as ['connectors', 'agents'],
    },
    collapsedGroups: ['governance'] as const as ['governance'],
  };

  const groups = buildNavLayout(adminRoutes, prefs);
  assert.deepEqual(
    groups.map((g) => g.id),
    ['command', 'collection', 'exposure', 'governance'],
  );
  const collectionGroup = groups.find((g) => g.id === 'collection');
  assert.ok(collectionGroup);
  assert.equal(collectionGroup.items[0]?.id, 'connectors');
  assert.equal(collectionGroup.items[1]?.id, 'agents');
  // Unlisted default routes remain appended.
  assert.equal(collectionGroup.items.length, 5);
  assert.equal(groups.find((g) => g.id === 'governance')?.collapsed, true);
  assert.equal(isNavLayoutCustomized(prefs), true);
});

test('moveItemInArray and reorderById handle bounds and dragging cleanly', () => {
  assert.deepEqual(moveItemInArray(['a', 'b', 'c'], 0, 'up'), ['a', 'b', 'c']);
  assert.deepEqual(moveItemInArray(['a', 'b', 'c'], 2, 'down'), ['a', 'b', 'c']);
  assert.deepEqual(moveItemInArray(['a', 'b', 'c'], 1, 'up'), ['b', 'a', 'c']);
  assert.deepEqual(moveItemInArray(['a', 'b', 'c'], 0, 'down'), ['b', 'a', 'c']);
  assert.deepEqual(reorderById(['a', 'b', 'c', 'd'], 'd', 'b'), ['a', 'd', 'b', 'c']);
  assert.deepEqual(reorderById(['a', 'b', 'c'], 'x', 'a'), ['a', 'b', 'c']);
});
