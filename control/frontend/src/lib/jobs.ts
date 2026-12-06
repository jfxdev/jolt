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
