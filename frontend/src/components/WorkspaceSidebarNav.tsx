import { useState, type DragEvent } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  GripVertical,
  RotateCcw,
  type LucideIcon,
} from 'lucide-react';
import {
  isNavLayoutCustomized,
  moveItemInArray,
  reorderById,
  type NavGroupId,
  type NavLayoutPreferences,
  type ResolvedNavGroup,
} from '../lib/navLayout';
import type { AppRouteId } from '../types/api';

interface WorkspaceSidebarNavProps {
  groups: readonly ResolvedNavGroup[];
  activeRouteId: AppRouteId;
  routeIcons: Record<AppRouteId, LucideIcon>;
  preferences: NavLayoutPreferences;
  ariaLabel: string;
  minItemHeightClass?: string;
  onSelectRoute: (routeId: AppRouteId) => void;
  onChangePreferences: (next: NavLayoutPreferences) => void;
  onResetPreferences: () => void;
}

export function WorkspaceSidebarNav({
  groups,
  activeRouteId,
  routeIcons,
  preferences,
  ariaLabel,
  minItemHeightClass = 'min-h-10',
  onSelectRoute,
  onChangePreferences,
  onResetPreferences,
}: WorkspaceSidebarNavProps) {
  const [arranging, setArranging] = useState(false);
  const [draggedGroupId, setDraggedGroupId] = useState<NavGroupId | null>(null);
  const [draggedItem, setDraggedItem] = useState<{
    groupId: NavGroupId;
    routeId: AppRouteId;
  } | null>(null);

  const customized = isNavLayoutCustomized(preferences);

  const toggleGroupCollapsed = (groupId: NavGroupId) => {
    const exists = preferences.collapsedGroups.includes(groupId);
    const collapsedGroups = exists
      ? preferences.collapsedGroups.filter((id) => id !== groupId)
      : [...preferences.collapsedGroups, groupId];
    onChangePreferences({ ...preferences, collapsedGroups });
  };

  const handleMoveGroup = (groupId: NavGroupId, direction: 'up' | 'down') => {
    const visibleIds = groups.map((g) => g.id);
    const idx = visibleIds.indexOf(groupId);
    if (idx === -1) return;
    const reorderedVisible = moveItemInArray(visibleIds, idx, direction);
    const hiddenIds = preferences.groupOrder.filter((id) => !visibleIds.includes(id));
    onChangePreferences({
      ...preferences,
      groupOrder: [...reorderedVisible, ...hiddenIds],
    });
  };

  const handleDropGroup = (targetGroupId: NavGroupId) => {
    if (!draggedGroupId || draggedGroupId === targetGroupId) {
      setDraggedGroupId(null);
      return;
    }
    const visibleIds = groups.map((g) => g.id);
    const reorderedVisible = reorderById(visibleIds, draggedGroupId, targetGroupId);
    const hiddenIds = preferences.groupOrder.filter((id) => !visibleIds.includes(id));
    onChangePreferences({
      ...preferences,
      groupOrder: [...reorderedVisible, ...hiddenIds],
    });
    setDraggedGroupId(null);
  };

  const handleMoveItem = (
    group: ResolvedNavGroup,
    routeId: AppRouteId,
    direction: 'up' | 'down',
  ) => {
    const currentOrder = group.items.map((item) => item.id);
    const idx = currentOrder.indexOf(routeId);
    if (idx === -1) return;
    const reordered = moveItemInArray(currentOrder, idx, direction);
    onChangePreferences({
      ...preferences,
      itemOrder: {
        ...preferences.itemOrder,
        [group.id]: reordered,
      },
    });
  };

  const handleDropItem = (group: ResolvedNavGroup, targetRouteId: AppRouteId) => {
    if (!draggedItem || draggedItem.groupId !== group.id || draggedItem.routeId === targetRouteId) {
      setDraggedItem(null);
      return;
    }
    const currentOrder = group.items.map((item) => item.id);
    const reordered = reorderById(currentOrder, draggedItem.routeId, targetRouteId);
    onChangePreferences({
      ...preferences,
      itemOrder: {
        ...preferences.itemOrder,
        [group.id]: reordered,
      },
    });
    setDraggedItem(null);
  };

  const onDragOverAllow = (event: DragEvent<HTMLElement>) => {
    event.preventDefault();
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex shrink-0 items-center justify-between gap-2 border-b border-slate-100 px-3 py-2">
        <button
          type="button"
          onClick={() => {
            setArranging((prev) => !prev);
          }}
          aria-pressed={arranging}
          className={`inline-flex items-center gap-1.5 rounded px-2 py-1 text-xs font-medium transition-colors ${
            arranging
              ? 'bg-slate-900 text-white'
              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
          }`}
        >
          <ArrowUpDown className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{arranging ? 'Done' : 'Arrange'}</span>
        </button>
        {customized && (
          <button
            type="button"
            onClick={onResetPreferences}
            className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-slate-500 hover:bg-slate-100 hover:text-slate-900"
            title="Reset navigation order and collapsed groups"
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            <span>Reset</span>
          </button>
        )}
      </div>

      <nav
        className="min-h-0 flex-1 space-y-4 overflow-y-auto px-3 py-3"
        aria-label={ariaLabel}
      >
        {groups.map((group, groupIndex) => (
          <div
            key={group.id}
            draggable={arranging}
            onDragStart={() => {
              if (!arranging || draggedItem) return;
              setDraggedGroupId(group.id);
            }}
            onDragOver={arranging && draggedGroupId ? onDragOverAllow : undefined}
            onDrop={() => {
              if (draggedGroupId) handleDropGroup(group.id);
            }}
            onDragEnd={() => {
              setDraggedGroupId(null);
            }}
            className={`space-y-1 ${
              draggedGroupId === group.id ? 'opacity-50' : ''
            }`}
          >
            <div className="flex items-center justify-between gap-1 px-1">
              <button
                type="button"
                onClick={() => {
                  toggleGroupCollapsed(group.id);
                }}
                aria-expanded={!group.collapsed}
                className="flex min-w-0 flex-1 items-center gap-1 rounded py-1 text-left text-[11px] font-semibold uppercase tracking-wider text-slate-500 hover:text-slate-800"
              >
                {arranging && (
                  <GripVertical
                    className="h-3.5 w-3.5 shrink-0 cursor-grab text-slate-400"
                    aria-hidden="true"
                  />
                )}
                {group.collapsed ? (
                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" aria-hidden="true" />
                )}
                <span className="truncate">{group.label}</span>
              </button>

              {arranging && (
                <div className="flex shrink-0 items-center gap-0.5">
                  <button
                    type="button"
                    disabled={groupIndex === 0}
                    onClick={() => {
                      handleMoveGroup(group.id, 'up');
                    }}
                    aria-label={`Move ${group.label} group up`}
                    className="inline-flex h-6 w-6 items-center justify-center rounded text-slate-500 hover:bg-slate-100 hover:text-slate-900 disabled:opacity-30"
                  >
                    <ArrowUp className="h-3 w-3" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={groupIndex === groups.length - 1}
                    onClick={() => {
                      handleMoveGroup(group.id, 'down');
                    }}
                    aria-label={`Move ${group.label} group down`}
                    className="inline-flex h-6 w-6 items-center justify-center rounded text-slate-500 hover:bg-slate-100 hover:text-slate-900 disabled:opacity-30"
                  >
                    <ArrowDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </div>
              )}
            </div>

            {!group.collapsed && (
              <div className="space-y-0.5">
                {group.items.map((item, itemIndex) => {
                  const Icon = routeIcons[item.id];
                  const isActive = activeRouteId === item.id;
                  const isDraggingThis =
                    draggedItem?.groupId === group.id && draggedItem.routeId === item.id;

                  return (
                    <div
                      key={item.id}
                      draggable={arranging}
                      onDragStart={(event) => {
                        if (!arranging) return;
                        event.stopPropagation();
                        setDraggedItem({ groupId: group.id, routeId: item.id });
                      }}
                      onDragOver={
                        arranging && draggedItem?.groupId === group.id
                          ? onDragOverAllow
                          : undefined
                      }
                      onDrop={(event) => {
                        if (draggedItem?.groupId === group.id) {
                          event.stopPropagation();
                          handleDropItem(group, item.id);
                        }
                      }}
                      onDragEnd={() => {
                        setDraggedItem(null);
                      }}
                      className={`flex items-center gap-1 rounded-md ${
                        isDraggingThis ? 'opacity-50' : ''
                      }`}
                    >
                      <button
                        type="button"
                        aria-current={isActive ? 'page' : undefined}
                        onClick={() => {
                          onSelectRoute(item.id);
                        }}
                        className={`flex ${minItemHeightClass} min-w-0 flex-1 items-center gap-2.5 rounded-md px-2.5 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
                          isActive
                            ? 'bg-slate-900 text-white'
                            : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                        }`}
                      >
                        {arranging && (
                          <GripVertical
                            className={`h-3.5 w-3.5 shrink-0 cursor-grab ${
                              isActive ? 'text-slate-300' : 'text-slate-400'
                            }`}
                            aria-hidden="true"
                          />
                        )}
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        <span className="truncate">{item.label}</span>
                      </button>

                      {arranging && (
                        <div className="flex shrink-0 items-center gap-0.5 pr-0.5">
                          <button
                            type="button"
                            disabled={itemIndex === 0}
                            onClick={() => {
                              handleMoveItem(group, item.id, 'up');
                            }}
                            aria-label={`Move ${item.label} up`}
                            className="inline-flex h-6 w-6 items-center justify-center rounded text-slate-500 hover:bg-slate-100 hover:text-slate-900 disabled:opacity-30"
                          >
                            <ArrowUp className="h-3 w-3" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            disabled={itemIndex === group.items.length - 1}
                            onClick={() => {
                              handleMoveItem(group, item.id, 'down');
                            }}
                            aria-label={`Move ${item.label} down`}
                            className="inline-flex h-6 w-6 items-center justify-center rounded text-slate-500 hover:bg-slate-100 hover:text-slate-900 disabled:opacity-30"
                          >
                            <ArrowDown className="h-3 w-3" aria-hidden="true" />
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        ))}
      </nav>
    </div>
  );
}
