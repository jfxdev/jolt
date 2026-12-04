import type { DestructivePlan } from "./destructive-plan";
import type { IncomingBatch, IncomingLink, IncomingLinkMetadata, OperationAlert, ScheduleInput, ScheduleRun, ScheduleView, UploadVerification, ComparisonRow, FolderLocation, FolderShortcut, SearchScopeResult, TransferRecipe } from "./types";
import type {
  ApiError,
  AuthOptions,
  AccessGroup,
  Connection,
  ConnectionStatus,
  AuditEvent,
  AuditResponse,
  AuthUser,
  ApprovalDecision,
  BuildInfo,
  PendingApprovalNotice,
  PendingOperation,
  CertificateInventory,
  Revocation,
  AuthorizationKeys,
  CreatedJoinToken,
  Enrollment,
  JoinToken,
  TrashEntry,
  EffectiveAccessCheck,
  EffectiveAccessResponse,
  Grant,
  IdentityState,
  Job,
  JobItem,
  ListResponse,
  MTLSState,
  Mount,
  NodeInfo,
  PairingInvite,
  PairingRequest,
  Peer,
  PermissionsResponse,
  Policy,
  Role,
  ServiceAccount,
  ServiceAccountToken,
  ServiceCredential,
  TransferPlan,
	LogicalTransferRequest,
	LogicalTransferPlanResponse,
	TransferTargetsResponse,
  TrustView,
  User,
  WorkloadIdentity,
  WorkloadIdentityInput,
} from "./types";

interface RequestOptions extends RequestInit {}

/** mountFilesPath builds the proxied base path for one mount's file API. */
function mountFilesPath(nodeId: string, mountId: string) {
  return `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files`;
}

/** archiveQuery encodes the base path plus each explicitly selected name. */
function archiveQuery(path: string, names: string[]) {
  const params = new URLSearchParams({ path });
  for (const name of names) params.append("name", name);
  return params.toString();
}

function withSearch(path: string, query = "") {
  const value = query.trim();
  return value ? `${path}?q=${encodeURIComponent(value)}` : path;
}

async function request<T = unknown>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body instanceof Blob
        ? {}
        : options.body
          ? { "Content-Type": "application/json" }
          : {}),
      ...options.headers,
    },
  });
  if (response.status === 204) return null as T;
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json")
    ? await response.json()
    : await response.blob();
  if (!response.ok) {
    const error = new Error(
      payload?.error?.message || "Não foi possível concluir a operação.",
    ) as ApiError;
    error.code = payload?.error?.code;
    error.status = response.status;
    error.details = payload?.error?.details;
    // A resumable upload answers a 409 with the offset it actually holds; the
    // header is the fallback when the body could not be parsed as JSON.
    if (error.details?.offset === undefined) {
      const headerOffset = response.headers.get("X-Jolt-Upload-Offset");
      if (headerOffset !== null && headerOffset !== "") {
        const parsed = Number(headerOffset);
        if (Number.isFinite(parsed)) {
          error.details = { ...error.details, offset: parsed };
        }
      }
    }
    throw error;
  }
  return payload as T;
}

async function requestText(path: string): Promise<string> {
  const response = await fetch(path, { credentials: "same-origin" });
  if (response.ok) return response.text();
  const payload = await response.json().catch(() => null);
  const error = new Error(
    payload?.error?.message || "Não foi possível concluir a operação.",
  ) as ApiError;
  error.code = payload?.error?.code;
  error.status = response.status;
  throw error;
}

const publicIngress = "/api/v1/public/upload-request";
const incomingLinks = "/api/v1/control-tower/upload-requests";
const schedules = "/api/v1/control-tower/transfer-schedules";

export function uploadRequestClient(token: string, key = "") {
  function options(request: RequestInit = {}): RequestInit {
    return { ...request, credentials: "omit", cache: "no-store", headers: { ...request.headers,
      Authorization: `Bearer ${token}`, ...(key ? { "X-Jolt-Batch-Key": key } : {}) } };
  }
  const batchURL = (id: string) => `${publicIngress}/batches/${encodeURIComponent(id)}`;
  const fileURL = (batch: string, id: string) => `${batchURL(batch)}/files/${encodeURIComponent(id)}`;
  return {
    metadata: () => request<IncomingLinkMetadata>(publicIngress, options()),
    batch: (id: string) => request<IncomingBatch>(batchURL(id), options()),
    reserve: (files: {name: string; size: number}[], signal: AbortSignal) =>
      request<IncomingBatch>(`${publicIngress}/batches`, options({ method: "POST", body: JSON.stringify({ files }), signal })),
    open: (batch: string, id: string, signal: AbortSignal) =>
      request<{ offset: number; chunk_size: number }>(fileURL(batch, id), options({ method: "PUT", signal })),
    verify: (batch: string, id: string, after: number, signal: AbortSignal) =>
      request<UploadVerification>(`${fileURL(batch, id)}/verification?after=${after}`, options({ signal })),
    append: (batch: string, id: string, body: Blob, contentRange: string, signal: AbortSignal) =>
      request(fileURL(batch,id), options({ method: "PATCH", body, headers: { "Content-Range": contentRange, "Content-Type": "application/octet-stream" }, signal })),
    submit: (batch: string, signal: AbortSignal) =>
      request<IncomingBatch>(`${batchURL(batch)}/submit`, options({ method: "POST", signal })),
  };
}

export const api = {
  operationAlerts: (signal?: AbortSignal) => request<ListResponse<OperationAlert>>("/api/v1/control-tower/operation-alerts", { signal }),
  markOperationAlert: (id: string) => request(`/api/v1/control-tower/operation-alerts/${encodeURIComponent(id)}/read`, { method: "PUT" }),
  pendingOperation: (id: string) => request<PendingOperation>(`/api/v1/control-tower/pending-operations/${encodeURIComponent(id)}`),
  schedules: () => request<ListResponse<ScheduleView>>(schedules),
  createSchedule: (input: ScheduleInput) => request<ScheduleView>(schedules, { method: "POST", body: JSON.stringify(input) }),
  setScheduleEnabled: (id: string, enabled: boolean) => request<ScheduleView>(`${schedules}/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  scheduleRuns: (id: string) => request<ListResponse<ScheduleRun>>(`${schedules}/${encodeURIComponent(id)}/runs`),
  uploadRequests: (offset = 0) => request<ListResponse<IncomingLink> & { next_offset: number }>(`${incomingLinks}?offset=${offset}`),
  createUploadRequest: (input: FolderLocation & { label: string; review: boolean; max_bytes: number; max_files: number; expires_in_hours: number }) =>
    request<{ request: IncomingLink; url: string }>(incomingLinks, { method: "POST", body: JSON.stringify(input) }),
  revokeUploadRequest: (id: string) => request(`${incomingLinks}/${encodeURIComponent(id)}`, { method: "DELETE" }),
  uploadBatches: (id: string) => request<ListResponse<IncomingBatch>>(`${incomingLinks}/${encodeURIComponent(id)}/batches`),
  reviewUploadBatch: (id: string, batch: string, action: "approve" | "reject") =>
    request<IncomingBatch>(`${incomingLinks}/${encodeURIComponent(id)}/batches/${encodeURIComponent(batch)}`, { method: "POST", body: JSON.stringify({ action }) }),
  folderShortcuts: () => request<ListResponse<FolderShortcut>>("/api/v1/control-tower/folder-shortcuts"),
  putFolderShortcut: (folder: FolderLocation, input: { label: string } | { visit: true }) =>
    request("/api/v1/control-tower/folder-shortcuts", { method: "PUT", body: JSON.stringify({ ...folder, ...input }) }),
  unpinFolder: (folder: FolderLocation) =>
    request("/api/v1/control-tower/folder-shortcuts", { method: "DELETE", body: JSON.stringify(folder) }),
  networkSearch: (input: object, signal: AbortSignal) =>
    request<{ items: SearchScopeResult[]; scope_limited: boolean }>("/api/v1/control-tower/file-search", { method: "POST", body: JSON.stringify(input), signal }),
  compareFolders: (left: FolderLocation, right: FolderLocation, checksums: string[], signal: AbortSignal) =>
    request<{ items: ComparisonRow[]; left: SearchScopeResult; right: SearchScopeResult }>("/api/v1/control-tower/folder-comparison", { method: "POST", body: JSON.stringify({ left, right, checksums }), signal }),
  transferRecipes: () => request<ListResponse<TransferRecipe>>("/api/v1/control-tower/transfer-recipes"),
  saveTransferRecipe: (label: string, destination_node_id: string, transfer: LogicalTransferRequest) =>
    request<TransferRecipe>("/api/v1/control-tower/transfer-recipes", { method: "POST", body: JSON.stringify({ label, destination_node_id, transfer }) }),
  deleteTransferRecipe: (id: string) =>
    request(`/api/v1/control-tower/transfer-recipes/${encodeURIComponent(id)}`, { method: "DELETE" }),
  job: (nodeId: string, jobId: string, signal?: AbortSignal) =>
    request<Job>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs/${encodeURIComponent(jobId)}`, { signal }),
  me: () =>
    request<{ user: AuthUser }>("/api/v1/control-tower/auth/me"),
  trashEntries: (nodeId: string, mountId: string) =>
    request<ListResponse<TrashEntry>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/trash`,
    ),
  restoreTrashEntry: (nodeId: string, mountId: string, trashId: string) =>
    request<TrashEntry>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/trash/${encodeURIComponent(trashId)}/restore`,
      { method: "POST" },
    ),
  purgeTrashEntry: (nodeId: string, mountId: string, trashId: string) =>
    request<TrashEntry>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/trash/${encodeURIComponent(trashId)}`,
      { method: "DELETE" },
    ),
  createJoinToken: (body: { node_name: string; approval?: "auto" | "manual"; valid_minutes?: number }) =>
    request<CreatedJoinToken>("/api/v1/control-tower/enrollments/tokens", { method: "POST", body: JSON.stringify(body) }),
  joinTokens: () => request<ListResponse<JoinToken>>("/api/v1/control-tower/enrollments/tokens"),
  revokeJoinToken: (id: string) =>
    request<void>(`/api/v1/control-tower/enrollments/tokens/${encodeURIComponent(id)}`, { method: "DELETE" }),
  enrollments: (state?: string) =>
    request<ListResponse<Enrollment>>(`/api/v1/control-tower/enrollments${state ? `?state=${encodeURIComponent(state)}` : ""}`),
  approveEnrollment: (id: string) =>
    request<Enrollment>(`/api/v1/control-tower/enrollments/${encodeURIComponent(id)}/approve`, { method: "POST" }),
  rejectEnrollment: (id: string, note: string) =>
    request<Enrollment>(`/api/v1/control-tower/enrollments/${encodeURIComponent(id)}/reject`, { method: "POST", body: JSON.stringify({ note }) }),
  certificateInventory: () => request<CertificateInventory>("/api/v1/control-tower/crypto/ca"),
  authorizationKeys: () => request<AuthorizationKeys>("/api/v1/control-tower/crypto/authorization-keys"),
  revocations: () => request<ListResponse<Revocation>>("/api/v1/control-tower/crypto/revocations"),
  revokeCertificate: (body: { serial?: string; node_id?: string; reason?: string }) =>
    request<{ serial: string; bundle_version: number }>("/api/v1/control-tower/crypto/revocations", { method: "POST", body: JSON.stringify(body) }),
  rotateIntermediate: (body: { revoke_previous: boolean; reason?: string }) =>
    request<{ bundle_version: number }>("/api/v1/control-tower/crypto/ca/intermediate/rotate", { method: "POST", body: JSON.stringify(body) }),
  beginRootRotation: () => request<{ bundle_version: number }>("/api/v1/control-tower/crypto/ca/root/rotate", { method: "POST" }),
  promoteRoot: (force = false) =>
    request<{ bundle_version: number }>("/api/v1/control-tower/crypto/ca/root/promote", { method: "POST", body: JSON.stringify({ force }) }),
  pendingOperations: (options: { state?: string; mine?: boolean } = {}, signal?: AbortSignal) => {
    const query = new URLSearchParams();
    if (options.state) query.set("state", options.state);
    if (options.mine) query.set("mine", "true");
    const text = query.toString();
    return request<ListResponse<PendingOperation>>(
      `/api/v1/control-tower/pending-operations${text ? `?${text}` : ""}`,
      { signal },
    );
  },
  approvePendingOperation: (id: string, acknowledgeSelfApproval: boolean) =>
    request<ApprovalDecision>(
      `/api/v1/control-tower/pending-operations/${encodeURIComponent(id)}/approve`,
      { method: "POST", body: JSON.stringify({ acknowledge_self_approval: acknowledgeSelfApproval }) },
    ),
  rejectPendingOperation: (id: string, note: string) =>
    request<PendingOperation>(
      `/api/v1/control-tower/pending-operations/${encodeURIComponent(id)}/reject`,
      { method: "POST", body: JSON.stringify({ note }) },
    ),
  effectiveAccess: (
    actorType: "user" | "service_account",
    subjectId: string,
    checks: EffectiveAccessCheck[],
  ) =>
    request<EffectiveAccessResponse>(
      `/api/v1/control-tower/subjects/${encodeURIComponent(actorType)}/${encodeURIComponent(subjectId)}/effective-access`,
      { method: "POST", body: JSON.stringify({ checks }) },
    ),
  about: () =>
    request<BuildInfo>("/api/v1/control-tower/about"),
  permissions: (paths: string[]) =>
    request<PermissionsResponse>("/api/v1/control-tower/auth/permissions", {
      method: "POST",
      body: JSON.stringify({ paths }),
    }),
  authOptions: () =>
    request<AuthOptions>("/api/v1/control-tower/auth/options"),
  login: (username: string, password: string) =>
    request<{ user: AuthUser }>("/api/v1/control-tower/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () =>
    request<null>("/api/v1/control-tower/auth/logout", { method: "POST" }),
  users: (query = "") =>
    request<ListResponse<User>>(withSearch("/api/v1/control-tower/users", query)),
  createUser: (user: Partial<User> & { password?: string }) =>
    request<User>("/api/v1/control-tower/users", {
      method: "POST",
      body: JSON.stringify(user),
    }),
  updateUser: (
    userId: string,
    user: Partial<User> & { password?: string },
  ) =>
    request<User>(
      `/api/v1/control-tower/users/${encodeURIComponent(userId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(user),
      },
    ),
  deleteUser: (userId: string) =>
    request<null>(
      `/api/v1/control-tower/users/${encodeURIComponent(userId)}`,
      { method: "DELETE" },
    ),
  serviceAccounts: (query = "") =>
    request<ListResponse<ServiceAccount>>(
      withSearch("/api/v1/control-tower/service-accounts", query),
    ),
  disableAgentAccounts: () =>
    request<{ disabled: number }>("/api/v1/control-tower/service-accounts/disable?kind=agent", { method: "POST" }),
  createServiceAccount: (account: object) =>
    request<{
      service_account: ServiceAccount;
      credential: ServiceCredential;
    }>("/api/v1/control-tower/service-accounts", {
      method: "POST",
      body: JSON.stringify(account),
    }),
  updateServiceAccount: (
    accountId: string,
    account: object,
  ) =>
    request<ServiceAccount>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(account),
      },
    ),
  deleteServiceAccount: (accountId: string) =>
    request<null>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}`,
      { method: "DELETE" },
    ),
  serviceAccountTokens: (accountId: string) =>
    request<ListResponse<ServiceAccountToken>>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/tokens`,
    ),
  workloadIdentities: (accountId: string) =>
    request<ListResponse<WorkloadIdentity>>(`/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/workload-identities`),
  createWorkloadIdentity: (accountId: string, identity: WorkloadIdentityInput) =>
    request<WorkloadIdentity>(`/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/workload-identities`, { method: "POST", body: JSON.stringify(identity) }),
  setWorkloadIdentityEnabled: (accountId: string, credentialId: string, enabled: boolean) =>
    request<null>(`/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/workload-identities/${encodeURIComponent(credentialId)}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  rotateServiceAccountToken: (
    accountId: string,
    credential: object,
  ) =>
    request<ServiceCredential>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/tokens`,
      {
        method: "POST",
        body: JSON.stringify(credential),
      },
    ),
  revokeServiceAccountToken: (accountId: string, tokenId: string) =>
    request<null>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/tokens/${encodeURIComponent(tokenId)}`,
      { method: "DELETE" },
    ),
  updateAgentTokenLimits: (accountId: string, tokenId: string, limits: object) =>
    request<null>(`/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/tokens/${encodeURIComponent(tokenId)}`, { method: "PATCH", body: JSON.stringify({ agent_limits: limits }) }),
  accessGroups: (query = "") =>
    request<ListResponse<AccessGroup>>(
      withSearch("/api/v1/control-tower/access-groups", query),
    ),
  createAccessGroup: (group: object) =>
    request<AccessGroup>("/api/v1/control-tower/access-groups", {
      method: "POST",
      body: JSON.stringify(group),
    }),
  updateAccessGroup: (groupId: string, group: object) =>
    request<AccessGroup>(
      `/api/v1/control-tower/access-groups/${encodeURIComponent(groupId)}`,
      { method: "PATCH", body: JSON.stringify(group) },
    ),
  deleteAccessGroup: (groupId: string) =>
    request<null>(
      `/api/v1/control-tower/access-groups/${encodeURIComponent(groupId)}`,
      { method: "DELETE" },
    ),
  accessGroupNodes: (groupId: string) =>
    request<{ node_ids: string[] }>(
      `/api/v1/control-tower/access-groups/${encodeURIComponent(groupId)}/nodes`,
    ),
  setAccessGroupNodes: (groupId: string, ids: string[]) =>
    request<{ node_ids: string[] }>(
      `/api/v1/control-tower/access-groups/${encodeURIComponent(groupId)}/nodes`,
      { method: "PUT", body: JSON.stringify({ ids }) },
    ),
  accessGroupPolicies: (groupId: string) =>
    request<{ policy_ids: string[] }>(
      `/api/v1/control-tower/access-groups/${encodeURIComponent(groupId)}/policies`,
    ),
  setAccessGroupPolicies: (groupId: string, ids: string[]) =>
    request<{ policy_ids: string[] }>(
      `/api/v1/control-tower/access-groups/${encodeURIComponent(groupId)}/policies`,
      { method: "PUT", body: JSON.stringify({ ids }) },
    ),
  policies: (query = "") =>
    request<ListResponse<Policy>>(
      withSearch("/api/v1/control-tower/policies", query),
    ),
  createPolicy: (policy: object) =>
    request<Policy>("/api/v1/control-tower/policies", {
      method: "POST",
      body: JSON.stringify(policy),
    }),
  updatePolicy: (policyId: string, policy: object) =>
    request<Policy>(
      `/api/v1/control-tower/policies/${encodeURIComponent(policyId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(policy),
      },
    ),
  deletePolicy: (policyId: string) =>
    request<null>(
      `/api/v1/control-tower/policies/${encodeURIComponent(policyId)}`,
      { method: "DELETE" },
    ),
  roles: (query = "") =>
    request<ListResponse<Role>>(withSearch("/api/v1/control-tower/roles", query)),
  createRole: (role: object) =>
    request<Role>("/api/v1/control-tower/roles", {
      method: "POST",
      body: JSON.stringify(role),
    }),
  updateRole: (roleId: string, role: object) =>
    request<Role>(
      `/api/v1/control-tower/roles/${encodeURIComponent(roleId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(role),
      },
    ),
  deleteRole: (roleId: string) =>
    request<null>(
      `/api/v1/control-tower/roles/${encodeURIComponent(roleId)}`,
      { method: "DELETE" },
    ),
  userRoles: (userId: string) =>
    request<{ role_ids: string[] }>(
      `/api/v1/control-tower/users/${encodeURIComponent(userId)}/roles`,
    ),
  setUserRoles: (userId: string, roleIds: string[]) =>
    request<null>(
      `/api/v1/control-tower/users/${encodeURIComponent(userId)}/roles`,
      {
        method: "PUT",
        body: JSON.stringify({ role_ids: roleIds }),
      },
    ),
  userPolicies: (userId: string) =>
    request<{ policy_ids: string[] }>(
      `/api/v1/control-tower/users/${encodeURIComponent(userId)}/policies`,
    ),
  temporaryPolicies: (subject: "users" | "service-accounts", id: string) =>
    request<{ items: import("./types").TemporaryPolicyAssignment[] }>(`/api/v1/control-tower/${subject}/${encodeURIComponent(id)}/policies/temporary`),
  grantTemporaryPolicy: (subject: "users" | "service-accounts", id: string, policyId: string, durationSeconds: number) =>
    request<import("./types").TemporaryPolicyAssignment>(`/api/v1/control-tower/${subject}/${encodeURIComponent(id)}/policies/temporary`, { method: "POST", body: JSON.stringify({ policy_id: policyId, duration_seconds: durationSeconds }) }),
  revokeTemporaryPolicy: (subject: "users" | "service-accounts", id: string, policyId: string) =>
    request<null>(`/api/v1/control-tower/${subject}/${encodeURIComponent(id)}/policies/temporary/${encodeURIComponent(policyId)}`, { method: "DELETE" }),
  setUserPolicies: (userId: string, policyIds: string[]) =>
    request<null>(
      `/api/v1/control-tower/users/${encodeURIComponent(userId)}/policies`,
      {
        method: "PUT",
        body: JSON.stringify({ policy_ids: policyIds }),
      },
    ),
  serviceAccountPolicies: (accountId: string) =>
    request<{ policy_ids: string[] }>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/policies`,
    ),
  setServiceAccountPolicies: (accountId: string, policyIds: string[]) =>
    request<null>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/policies`,
      {
        method: "PUT",
        body: JSON.stringify({ policy_ids: policyIds }),
      },
    ),
  serviceAccountGroups: (accountId: string) =>
    request<{ group_ids: string[] }>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/groups`,
    ),
  setServiceAccountGroups: (accountId: string, groupIds: string[]) =>
    request<{ group_ids: string[] }>(
      `/api/v1/control-tower/service-accounts/${encodeURIComponent(accountId)}/groups`,
      { method: "PUT", body: JSON.stringify({ ids: groupIds }) },
    ),
  auditEvents: (filters: object = {}) => {
    const query = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => {
      if (value !== "" && value != null) query.set(key, String(value));
    });
    return request<AuditResponse>(
      `/api/v1/control-tower/audit?${query}`,
    );
  },
  nodes: () => request<ListResponse<NodeInfo>>("/api/v1/control-tower/nodes", { signal: AbortSignal.timeout(30_000) }),
  addNode: (node: object) =>
    request<NodeInfo>("/api/v1/control-tower/nodes", {
      method: "POST",
      body: JSON.stringify(node),
    }),
  removeNode: (id: string) =>
    request<null>(
      `/api/v1/control-tower/nodes/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  rotateNodeToken: (id: string) =>
    request<unknown>(
      `/api/v1/control-tower/nodes/${encodeURIComponent(id)}/rotate-token`,
      {
        method: "POST",
        body: JSON.stringify({}),
      },
    ),
  mounts: (nodeId: string, signal?: AbortSignal, capacity = false) =>
    request<ListResponse<Mount>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts${capacity ? "?capacity=1" : ""}`, { signal }
    ),
  createMount: (nodeId: string, mount: object) =>
    request<Mount>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts`, {
      method: "POST",
      headers: { "Idempotency-Key": crypto.randomUUID() },
      body: JSON.stringify(mount),
    }),
  browseFilesystem: (nodeId: string, path: string) =>
    request<import("./types").BrowseResult>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/fs/browse?path=${encodeURIComponent(path)}`,
    ),
  files: (nodeId: string, mountId: string, path: string, after = "") =>
    request<import("./types").FilePage>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files?path=${encodeURIComponent(path)}&after=${encodeURIComponent(after)}`,
    ),
  diskUsage: (nodeId: string, mountId: string, path: string) =>
    request<import("./types").DiskUsageResponse>(
      `${mountFilesPath(nodeId, mountId)}/disk-usage?path=${encodeURIComponent(path)}`,
    ),
  transferTargets: (
    sourceNodeId: string,
    source: { mount_id: string; paths: string[] },
    operation: "copy" | "move",
  ) =>
    request<TransferTargetsResponse>(
      `/api/v1/nodes/${encodeURIComponent(sourceNodeId)}/transfers/targets`,
      {
        method: "POST",
        body: JSON.stringify({
          operation,
          source: { node_id: sourceNodeId, ...source },
        }),
      },
    ),
  planTransfer: (destinationNodeId: string, transfer: LogicalTransferRequest) =>
    request<LogicalTransferPlanResponse>(
      `/api/v1/nodes/${encodeURIComponent(destinationNodeId)}/transfers/plan`,
      { method: "POST", body: JSON.stringify(transfer) },
    ),
  createTransfer: (destinationNodeId: string, transfer: LogicalTransferRequest) =>
    request<Job | PendingApprovalNotice>(
      `/api/v1/nodes/${encodeURIComponent(destinationNodeId)}/transfers`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(transfer),
      },
    ),
  jobSummary: (nodeId: string, signal?: AbortSignal) => request<import("./types").JobSummary>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs/summary`, { signal }),
  jobs: (nodeId: string, limit?: number, signal?: AbortSignal) =>
    request<ListResponse<Job>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs${limit ? `?limit=${limit}` : ""}`,
      { signal },
    ),
  jobItems: (nodeId: string, jobId: string, after = 0) =>
    request<ListResponse<JobItem>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs/${encodeURIComponent(jobId)}/items?after=${after}`,
    ),
  overrideJobItem: (
    nodeId: string,
    jobId: string,
    ordinal: number,
    decision: object,
  ) =>
    request<Job>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs/${encodeURIComponent(jobId)}/items/${ordinal}/override`,
      {
        method: "POST",
        body: JSON.stringify(decision),
      },
    ),
  jobEventsURL: (nodeId: string) =>
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs/events`,
  controlJob: (nodeId: string, jobId: string, action: string) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/jobs/${encodeURIComponent(jobId)}/${action}`,
      { method: "POST" },
    ),
  planCopy: (nodeId: string, mountId: string, copy: object) =>
    request<TransferPlan>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/copy/plan`,
      {
        method: "POST",
        body: JSON.stringify(copy),
      },
    ),
  copy: (nodeId: string, mountId: string, copy: object) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/copy`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(copy),
      },
    ),
  move: (nodeId: string, mountId: string, move: object) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/move`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(move),
      },
    ),
  mkdir: (nodeId: string, mountId: string, path: string) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/directories`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({ path }),
      },
    ),
  upload: (nodeId: string, mountId: string, path: string, file: Blob) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/content?path=${encodeURIComponent(path)}`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/octet-stream",
          "Idempotency-Key": crypto.randomUUID(),
        },
        body: file,
      },
    ),
  removeFile: (
    nodeId: string,
    mountId: string,
    path: string,
    recursive: boolean,
  ) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files?path=${encodeURIComponent(path)}&recursive=${recursive}`,
      {
        method: "DELETE",
        headers: { "Idempotency-Key": crypto.randomUUID() },
      },
    ),
  planDestructive: (
    nodeId: string,
    mountId: string,
    plan: {
      operation: "delete" | "move";
      source_path: string;
      destination_path?: string;
      overwrite?: boolean;
    },
  ) =>
    request<DestructivePlan | PendingApprovalNotice>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/destructive-plans`,
      { method: "POST", body: JSON.stringify(plan) },
    ),
  confirmDestructive: (
    nodeId: string,
    mountId: string,
    planId: string,
    token: string,
  ) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/destructive-plans/${encodeURIComponent(planId)}/confirm`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({ token }),
      },
    ),
  pairingInvites: (nodeId: string) =>
    request<ListResponse<PairingInvite>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/pairing/invites`,
    ),
  pairingRequests: (nodeId: string) =>
    request<ListResponse<PairingRequest>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/pairing/requests`,
    ),
  peers: (nodeId: string) =>
    request<ListResponse<Peer>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/peers`,
    ),
  updatePeerEndpoints: (
    nodeId: string,
    peerNodeId: string,
    endpoints: object,
  ) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/peers/${encodeURIComponent(peerNodeId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(endpoints),
      },
    ),
  revokePeer: (nodeId: string, peerNodeId: string) =>
    request<{ canceled_jobs?: number }>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/peers/${encodeURIComponent(peerNodeId)}`,
      { method: "DELETE" },
    ),
  recoverPeerIdentity: (
    nodeId: string,
    peerNodeId: string,
    confirmedFingerprint: string,
  ) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/peers/${encodeURIComponent(peerNodeId)}/identity`,
      {
        method: "PATCH",
        body: JSON.stringify({ confirmed_fingerprint: confirmedFingerprint }),
      },
    ),
  identityState: (nodeId: string) =>
    request<IdentityState>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/crypto/identity`,
    ),
  rotateIdentity: (nodeId: string, confirmedFingerprint: string) =>
    request<IdentityState>(
      `/api/v1/control-tower/nodes/${encodeURIComponent(nodeId)}/rotate-identity`,
      {
        method: "POST",
        body: JSON.stringify({ confirmed_fingerprint: confirmedFingerprint }),
      },
    ),
  distributeIdentityHandovers: (nodeId: string) =>
    request<IdentityState>(
      `/api/v1/control-tower/nodes/${encodeURIComponent(nodeId)}/distribute-identity-handovers`,
      {
        method: "POST",
        body: JSON.stringify({}),
      },
    ),
  mtlsState: (nodeId: string, signal?: AbortSignal) =>
    request<MTLSState>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/crypto/mtls`, { signal }
    ),
  prepareMTLSRotation: (nodeId: string, validityDays: number) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/crypto/mtls/rotate`,
      {
        method: "POST",
        body: JSON.stringify({ validity_days: validityDays }),
      },
    ),
  distributeMTLSRotation: (nodeId: string) =>
    request<{
      acknowledged_peer_node_ids?: string[];
      pending_peer_node_ids?: string[];
    }>(
      `/api/v1/control-tower/nodes/${encodeURIComponent(nodeId)}/distribute-mtls-rotation`,
      {
        method: "POST",
        body: JSON.stringify({}),
      },
    ),
  promoteMTLSRotation: (nodeId: string, graceHours: number) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/crypto/mtls/promote`,
      {
        method: "POST",
        body: JSON.stringify({ grace_hours: graceHours }),
      },
    ),
  grants: (nodeId: string) =>
    request<ListResponse<Grant>>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/grants`,
    ),
  createGrant: (nodeId: string, grant: object) =>
    request<Grant>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/grants`, {
      method: "POST",
      body: JSON.stringify(grant),
    }),
  updateGrant: (
    nodeId: string,
    grantId: string,
    grant: object,
  ) =>
    request<Grant>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/grants/${encodeURIComponent(grantId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(grant),
      },
    ),
  deleteGrant: (nodeId: string, grantId: string) =>
    request<null>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/grants/${encodeURIComponent(grantId)}`,
      { method: "DELETE" },
    ),
  pullTransfer: (nodeId: string, transfer: object) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/transfers/pull`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(transfer),
      },
    ),
  planDirectoryPull: (nodeId: string, transfer: object) =>
    request<TransferPlan>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/transfers/pull/directory/plan`,
      {
        method: "POST",
        body: JSON.stringify(transfer),
      },
    ),
  pullDirectory: (nodeId: string, transfer: object) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/transfers/pull/directory`,
      {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(transfer),
      },
    ),
  /** Single source of truth for a node's trust: both sides, resolved server-side. */
  nodeTrust: (nodeId: string, signal?: AbortSignal) =>
    request<TrustView>(
      `/api/v1/control-tower/nodes/${encodeURIComponent(nodeId)}/trust`, { signal }
    ),
  connections: () =>
    request<ListResponse<Connection>>("/api/v1/control-tower/connections"),
  /** Idempotent: finishes whichever half of the handshake is missing. */
  reconcileConnection: (requestId: string) =>
    request<{ status: ConnectionStatus; trust_established: boolean }>(
      `/api/v1/control-tower/connections/${encodeURIComponent(requestId)}/reconcile`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  /** Removes trust on both nodes at once; a half-done revoke fails loudly. */
  revokeConnection: (requestId: string) =>
    request<{ status: ConnectionStatus }>(
      `/api/v1/control-tower/connections/${encodeURIComponent(requestId)}/revoke`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  createConnection: (connection: object) =>
    request<{ status: string; auto_approved: boolean }>("/api/v1/control-tower/connections", {
      method: "POST",
      body: JSON.stringify(connection),
    }),
  revokeInvite: (nodeId: string, inviteId: string) =>
    request<null>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/pairing/invites/${encodeURIComponent(inviteId)}`,
      { method: "DELETE" },
    ),
  approveConnection: (requestId: string, confirmedFingerprint: string) =>
    request<unknown>(
      `/api/v1/control-tower/connections/${encodeURIComponent(requestId)}/approve`,
      {
        method: "POST",
        body: JSON.stringify({ confirmed_fingerprint: confirmedFingerprint }),
      },
    ),
  rejectConnection: (requestId: string) =>
    request<unknown>(
      `/api/v1/control-tower/connections/${encodeURIComponent(requestId)}/reject`,
      {
        method: "POST",
        body: JSON.stringify({}),
      },
    ),
  search: (
    nodeId: string,
    mountId: string,
    path: string,
    options: {
      query?: string;
      type?: "file" | "directory";
      extensions?: string;
      minSize?: number;
      maxSize?: number;
      modifiedAfter?: string;
      modifiedBefore?: string;
      limit?: number;
    },
  ) => {
    const params = new URLSearchParams({ path });
    if (options.query) params.set("query", options.query);
    if (options.type) params.set("type", options.type);
    if (options.extensions) params.set("extensions", options.extensions);
    if (options.minSize) params.set("min_size", String(options.minSize));
    if (options.maxSize) params.set("max_size", String(options.maxSize));
    if (options.modifiedAfter) params.set("modified_after", options.modifiedAfter);
    if (options.modifiedBefore) params.set("modified_before", options.modifiedBefore);
    if (options.limit) params.set("limit", String(options.limit));
    return request<import("./types").SearchResponse>(
      `${mountFilesPath(nodeId, mountId)}/search?${params}`,
    );
  },
  archivePlan: (nodeId: string, mountId: string, path: string, names: string[] = []) =>
    request<import("./types").ArchivePlan>(
      `${mountFilesPath(nodeId, mountId)}/archive/plan?${archiveQuery(path, names)}`,
    ),
  archiveUrl: (nodeId: string, mountId: string, path: string, names: string[] = []) =>
    `${mountFilesPath(nodeId, mountId)}/archive?${archiveQuery(path, names)}`,

  // --- resumable uploads ---
  createUpload: (
    nodeId: string,
    mountId: string,
    input: { path: string; size: number; overwrite: boolean; checksum?: string },
  ) =>
    request<import("./types").UploadSession>(
      `${mountFilesPath(nodeId, mountId)}/uploads`,
      { method: "POST", body: JSON.stringify(input) },
    ),
  uploadSessions: (nodeId: string, mountId: string) =>
    request<{ sessions: import("./types").UploadSession[] }>(
      `${mountFilesPath(nodeId, mountId)}/uploads`,
    ),
  uploadSession: (nodeId: string, mountId: string, uploadId: string) =>
    request<import("./types").UploadSession>(
      `${mountFilesPath(nodeId, mountId)}/uploads/${encodeURIComponent(uploadId)}`,
    ),
  authorizeUpload: (nodeId: string, mountId: string, uploadId: string) =>
    request<null>(
      `${mountFilesPath(nodeId, mountId)}/uploads/${encodeURIComponent(uploadId)}/authorize`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  uploadVerification: (nodeId: string, mountId: string, uploadId: string, after = 0, signal?: AbortSignal) =>
    request<import("./types").UploadVerification>(`${mountFilesPath(nodeId, mountId)}/uploads/${encodeURIComponent(uploadId)}/verification?after=${after}`, { signal }),
  appendUploadChunk: (
    nodeId: string,
    mountId: string,
    uploadId: string,
    chunk: Blob,
    offset: number,
    total: number,
    signal?: AbortSignal,
  ) =>
    request<import("./types").UploadSession>(
      `${mountFilesPath(nodeId, mountId)}/uploads/${encodeURIComponent(uploadId)}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/octet-stream",
          // The node writes at this offset and refuses anything else, so a
          // retried chunk can never create a hole.
          "Content-Range": `bytes ${offset}-${offset + chunk.size - 1}/${total}`,
        },
        body: chunk,
        signal,
      },
    ),
  completeUpload: (nodeId: string, mountId: string, uploadId: string) =>
    request<{ upload_id: string; destination_path: string; size: number; checksum: string }>(
      `${mountFilesPath(nodeId, mountId)}/uploads/${encodeURIComponent(uploadId)}/complete`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  abortUpload: (nodeId: string, mountId: string, uploadId: string) =>
    request<unknown>(
      `${mountFilesPath(nodeId, mountId)}/uploads/${encodeURIComponent(uploadId)}`,
      { method: "DELETE" },
    ),

  // --- public share links ---
  shares: () =>
    request<{ shares: import("./types").Share[] }>("/api/v1/control-tower/shares"),
  createShare: (input: import("./types").CreateShareInput) =>
    request<import("./types").CreatedShare>("/api/v1/control-tower/shares", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  revokeShare: (shareId: string) =>
    request<unknown>(
      `/api/v1/control-tower/shares/${encodeURIComponent(shareId)}/revoke`,
      { method: "POST", body: JSON.stringify({}) },
    ),
  deleteShare: (shareId: string) =>
    request<unknown>(`/api/v1/control-tower/shares/${encodeURIComponent(shareId)}`, {
      method: "DELETE",
    }),
  publicShare: (token: string) =>
    request<{ share: import("./types").PublicShare }>(
      `/api/v1/public/shares/${encodeURIComponent(token)}`,
    ),
  unlockPublicShare: (token: string, password: string) =>
    request<{ unlocked: boolean }>(
      `/api/v1/public/shares/${encodeURIComponent(token)}/unlock`,
      { method: "POST", body: JSON.stringify({ password }) },
    ),
  publicShareList: (token: string, path: string, after = "") =>
    request<import("./types").FilePage>(
      `/api/v1/public/shares/${encodeURIComponent(token)}/list?path=${encodeURIComponent(path)}&after=${encodeURIComponent(after)}`,
    ),
  publicShareContentUrl: (token: string, path: string) =>
    `/api/v1/public/shares/${encodeURIComponent(token)}/content?path=${encodeURIComponent(path)}`,
  publicShareArchiveUrl: (token: string, path: string) =>
    `/api/v1/public/shares/${encodeURIComponent(token)}/archive?path=${encodeURIComponent(path)}`,
  downloadUrl: (nodeId: string, mountId: string, path: string) =>
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/content?path=${encodeURIComponent(path)}`,
  previewUrl: (nodeId: string, mountId: string, path: string) =>
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/content?path=${encodeURIComponent(path)}&disposition=inline`,
  editorContent: (nodeId: string, mountId: string, path: string) =>
    requestText(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/content?path=${encodeURIComponent(path)}&editor=true`,
    ),
  saveEditorContent: (nodeId: string, mountId: string, path: string, content: string) =>
    request<unknown>(
      `/api/v1/nodes/${encodeURIComponent(nodeId)}/mounts/${encodeURIComponent(mountId)}/files/content?path=${encodeURIComponent(path)}&editor=true&overwrite=true`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Idempotency-Key": crypto.randomUUID(),
        },
        body: new Blob([content], { type: "text/plain;charset=utf-8" }),
      },
    ),
};

export type { AuditEvent };
