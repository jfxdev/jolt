import type { ApiError } from "./types";

// A Control Tower answers a route whose optional feature is off with a 404
// whose code ends in "_disabled" (approvals_disabled, managed_tls_disabled).
// Retrying cannot help until the server is reconfigured, so pollers stop.
export function isFeatureDisabled(error: unknown) {
  const code = (error as ApiError | null | undefined)?.code;
  return typeof code === "string" && code.endsWith("_disabled");
}
