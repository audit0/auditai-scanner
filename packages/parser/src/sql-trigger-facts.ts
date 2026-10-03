import { definerGuardSkipsEveryone } from "./sql-inert-guard.js";

/** What a trigger function does to the columns of NEW, the part RLS cannot express. */
export interface TriggerColumnFacts {
  checkedColumns: string[];
  forcedColumns?: string[];
  /** See `SqlTrigger.inert`. */
  inert?: true;
}

const NEW_COLUMN = /(?<![A-Za-z0-9_$])new\s*\.\s*"?([A-Za-z_][A-Za-z0-9_]{0,62})"?/gi;
/** Distinct NEW columns examined per trigger function; hostile bodies stay linear in practice. */
const MAX_TRIGGER_COLUMNS = 200;

/** A literal, optionally cast: `'member'`, `'member'::user_role`, `null`, `0`. */
const FORCED_VALUE =
  /^\s*(?:'(?:[^']|'')*'|null|-?\d+(?:\.\d+)?|true|false)(?:\s*::\s*[\w.]+)?\s*$/i;

/**
 * Columns the trigger holds back on NEW: an `UPDATE OF` list, or a column its function reads off NEW
 * and also reads off OLD, assigns with `:=`, or reads in a body that raises. A trigger that only
 * stamps `new.updated_at := now()` holds back nothing else. The same reading for a trigger created by
 * a migration and for one a live database reports, so both inputs judge a guard alike. Never throws.
 */
export function triggerColumnFacts(
  body: string,
  securityDefiner: boolean,
  ofColumns: readonly string[],
): TriggerColumnFacts {
  if (securityDefiner && definerGuardSkipsEveryone(body)) {
    // `IF current_user NOT IN ('authenticated', 'anon') THEN RETURN NEW` under SECURITY DEFINER:
    // current_user is the owner, so the trigger returns before looking at any column.
    return { checkedColumns: [], inert: true };
  }
  const raises = /(?<![A-Za-z0-9_$])raise(?![A-Za-z0-9_$])/i.test(body);
  const read = new Set<string>();
  for (const m of body.matchAll(NEW_COLUMN)) {
    const col = m[1]?.toLowerCase();
    if (col) read.add(col);
    if (read.size >= MAX_TRIGGER_COLUMNS) break;
  }
  const checked = new Set(ofColumns);
  const forced = new Set<string>();
  for (const col of read) {
    // `new.role := 'member'`: the trigger overrides whatever the row brought with a literal. A value
    // computed from something else (`lower(new.role)`, a role looked up by `new.role_id`) may still
    // be the writer's own choice.
    const assignment = new RegExp(`(?<![A-Za-z0-9_$])new\\s*\\.\\s*"?${col}"?\\s*:=([^;]*)`, "gi");
    for (const m of body.matchAll(assignment)) {
      if (FORCED_VALUE.test(m[1] ?? "")) forced.add(col);
    }
  }
  for (const col of read) {
    const old = new RegExp(`(?<![A-Za-z0-9_$])old\\s*\\.\\s*"?${col}"?(?![A-Za-z0-9_$])`, "i");
    const assigned = new RegExp(`(?<![A-Za-z0-9_$])new\\s*\\.\\s*"?${col}"?\\s*:=`, "i");
    if (raises || old.test(body) || assigned.test(body)) checked.add(col);
  }
  return {
    checkedColumns: [...checked],
    ...(forced.size > 0 ? { forcedColumns: [...forced] } : {}),
  };
}
