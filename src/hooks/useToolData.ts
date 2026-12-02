import { useLiveQuery } from 'dexie-react-hooks';
import { db } from '../db/db';
import { TOOL_BY_ID } from '../registry/tools';
import type { ToolDef } from '../registry/types';

export function useFavoriteTools(): ToolDef[] {
  const rows = useLiveQuery(() => db.favorites.toArray(), [], []);
  return rows.map((r) => TOOL_BY_ID[r.toolId]).filter(Boolean);
}

export function useRecentTools(limit = 8): ToolDef[] {
  const rows = useLiveQuery(() => db.toolUsage.orderBy('lastUsed').reverse().limit(limit).toArray(), [limit], []);
  return rows.map((r) => TOOL_BY_ID[r.toolId]).filter(Boolean);
}

export function useIsFavorite(toolId: string): boolean {
  return useLiveQuery(async () => !!(await db.favorites.get(toolId)), [toolId], false);
}
