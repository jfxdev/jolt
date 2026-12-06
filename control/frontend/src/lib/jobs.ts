import type { Job } from "./types.ts";

export const FINAL_JOB_STATES = new Set(["completed", "completed_with_warnings", "failed", "canceled"]);

export function stateVariant(
  state: string,
): "default" | "secondary" | "destructive" | "success" | "warning" {
  if (state === "completed") return "success";
  if (["failed", "canceled"].includes(state)) return "destructive";
  if (["completed_with_warnings", "waiting_user_decision"].includes(state))
    return "warning";
  if (["running", "queued"].includes(state)) return "default";
  return "secondary";
}

export const JOB_ACTIONS = [
  { state: ["running", "queued"], action: "pause", label: "Pausar" },
  { state: ["paused", "interrupted"], action: "resume", label: "Retomar" },
  { state: ["failed"], action: "retry", label: "Tentar novamente" },
  { state: ["running", "queued", "paused", "interrupted", "waiting_peer", "waiting_mount", "waiting_validation", "waiting_user_decision"], action: "cancel", label: "Cancelar" },
];

// The Control Tower revalidates resume, retry and item overrides against the
// job's paths, which it can only do for these local job types; it refuses them
// for jobs between nodes, so those actions are not offered there.
const REVALIDATED_JOB_TYPES = new Set(["copy_local", "move_local", "delete", "mkdir", "upload"]);

export function canRevalidate(job: Pick<Job, "type">): boolean {
  return REVALIDATED_JOB_TYPES.has(job.type);
}

export function jobActions(job: Pick<Job, "type" | "state">) {
  return JOB_ACTIONS.filter((action) =>
    action.state.includes(job.state) &&
    (canRevalidate(job) || (action.action !== "resume" && action.action !== "retry")));
}

const RFC3339 = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

// The node writes RFC 3339 with up to nine fractional digits and drops trailing
// zeros, so the strings do not sort in time order; compare the instants.
function jobInstant(value: string | undefined): [number, number] | null {
  const match = value ? RFC3339.exec(value) : null;
  if (!match) return null;
  const seconds = Date.parse(`${match[1]}${match[3]}`);
  if (Number.isNaN(seconds)) return null;
  return [seconds, Number((match[2] || "").padEnd(9, "0"))];
}

/**
 * True when `incoming` is an older state of the job than `current`. A value
 * that cannot be compared never counts as older: the update is applied.
 */
export function isOlderUpdate(incoming: string | undefined, current: string | undefined): boolean {
  const next = jobInstant(incoming);
  const held = jobInstant(current);
  if (!next || !held) return false;
  return next[0] < held[0] || (next[0] === held[0] && next[1] < held[1]);
}
