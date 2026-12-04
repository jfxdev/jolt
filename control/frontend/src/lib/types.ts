// Domain types for the Control Tower API. Fields mirror the JSON returned by
// the Go backend; many are optional because the UI reads them defensively.

export type Capability =
  | "read"
  | "list"
  | "create"
  | "update"
  | "delete"
  | "write"
  | "execute"
  | "sudo"
  | "deny";

export interface AuthUser {
  user_id: string;
  username: string;
  role: string;
  enabled: boolean;
  auth_source?: "local" | "oidc";
}

export interface AuthOptions {
  password: boolean;
  oidc: { enabled: boolean; display_name?: string; login_url?: string };
}

export interface User extends AuthUser {}

export interface BuildInfo {
  version: string;
  commit: string;
  build_date: string;
  features?: { typed_policies?: boolean; approvals?: boolean; managed_tls?: boolean; transfer_schedules?: boolean; upload_requests?: boolean };
}

export interface ServiceAccount {
  kind: "automation" | "agent";
  service_account_id: string;
  name: string;
  description: string;
  enabled: boolean;
}

export interface AgentLimits {
  requests_per_minute: number;
  burst: number;
  max_concurrent: number;
  max_response_bytes: number;
  daily_bytes: number;
  allowed_cidrs: string[];
  read_media_types?: string[];
  capabilities?: ("list" | "read")[];
  // May ask a person to delete a file; a rule that needs approval must allow it.
  request_deletes?: boolean;
}

export interface TemporaryPolicyAssignment {
  policy_id: string;
  created_by: string;
  created_at: string;
  expires_at: string;
}

export interface AccessGroup {
  group_id: string;
  name: string;
  description: string;
  enabled: boolean;
  node_ids: string[];
  policy_ids: string[];
  created_at?: string;
  updated_at?: string;
}

export interface ServiceAccountToken {
  agent_limits?: AgentLimits | null;
  token_id: string;
  name: string;
  expires_at: string | null;
  created_at: string;
  revoked_at?: string | null;
}

export interface ServiceCredential extends ServiceAccountToken {
  token: string;
}

export interface WorkloadIdentityInput {
  provider_id: string;
  issuer: string;
  subject: string;
  audience: string;
  agent_limits?: AgentLimits;
}

export interface WorkloadIdentity extends WorkloadIdentityInput {
  credential_id: string;
  service_account_id: string;
  enabled: boolean;
  revoked: boolean;
  created_at: string;
  updated_at: string;
}

// What a typed rule matches by file type. The node decides each entry's real
// type; directories are never filtered by type.
export interface FileTypeSelector {
  classes?: string[];
  extensions?: string[];
  names?: string[];
}

export interface PolicyRule {
  path: string;
  capabilities: Capability[];
  // Present only on typed rules, which the Control Tower accepts when typed
  // policies are enabled.
  file_types?: FileTypeSelector;
  visibility?: "hidden" | "visible";
  // Capabilities this rule grants only once a person approves each request.
  needs_approval?: ApprovalCapability[];
}

export type ApprovalCapability = "delete" | "update";

export type PendingState =
  | "pending"
  | "executing"
  | "executed"
  | "failed"
  | "rejected"
  | "expired"
  | "indeterminate";

// What a file operation answers (202) when a policy asks for a person's approval.
export interface PendingApprovalNotice {
  pending_operation_id: string;
  state: "pending_approval";
  expires_at: string;
  operation: "delete" | "move" | "copy";
  // Set when a folder operation waits: what the approver will be asked about.
  files?: number;
  directories?: number;
  bytes?: number;
}

export interface PendingOperation {
  pending_operation_id: string;
  requester_type: string;
  requester_id: string;
  requester_name?: string;
  method: string;
  node_id: string;
  resource: string;
  summary: {
    operation?: string;
    scheduled?: boolean;
    mount_id?: string;
    paths?: string[];
    tree?: boolean;
    // A transfer between nodes: where it goes and from which node.
    destination?: string;
    requester_kind?: string;
    source_node?: string;
    files?: number;
    directories?: number;
    bytes?: number;
  };
  requirements: { path: string; capability: string }[];
  state: PendingState;
  created_at: string;
  expires_at: string;
  decided_by_id?: string;
  decided_by_name?: string;
  decided_at?: string;
  note?: string;
  result_status?: number;
}

export interface ApprovalDecision {
  pending_operation: PendingOperation;
  result: { status: number; body?: unknown };
  replayed?: boolean;
}

export interface Policy {
  policy_id: string;
  name: string;
  description: string;
  rules: PolicyRule[];
}

export type EffectiveOutcome = "allowed" | "denied" | "hidden" | "blocked" | "approval";

export interface EffectiveCapability {
  allowed: boolean;
  denied: boolean;
  outcome: EffectiveOutcome;
  policy_ids: string[];
  typed: boolean;
  // The rules the answer was made from.
  rules?: {
    policy_id: string;
    path: string;
    capabilities: string[];
    effect: "allow" | "deny" | "typed_allow" | "typed_deny";
    file_types?: { classes?: string[]; extensions?: string[]; names?: string[] };
    visibility?: string;
    needs_approval?: string[];
  }[];
}

export interface EffectiveAccessCheck {
  path: string;
  entry_type: "file" | "directory";
}

export interface EffectiveAccessResult extends EffectiveAccessCheck {
  capabilities: Record<string, EffectiveCapability>;
  reason?: string;
}

export interface EffectiveAccessResponse {
  subject: { actor_type: string; id: string; name?: string; role?: string; enabled: boolean };
  typed_policies: boolean;
  notes: string[];
  results: EffectiveAccessResult[];
}

export interface Role {
  role_id: string;
  name: string;
  description: string;
  policy_ids: string[];
}

export interface AuditEvent {
  chain_data?: string;
  chain_hash?: string;
  event_id?: string;
  actor_type?: string;
  actor_id?: string;
  action?: string;
  result?: string;
  capability?: string;
  correlation_id?: string;
  resource?: string;
  evaluated_path?: string;
  policy_ids?: string[];
  created_at?: string;
  [key: string]: unknown;
}

export type NodeState = "online" | "offline" | "degraded" | "untrusted" | string;

export interface NodeInfo {
  upload_inspection?: { enabled: boolean; block_executables: boolean; allowed_media_types: string[] | null };
  configuration?: { source: "yaml"; apply_mode: "restart"; mounts_mutable: boolean; grants_mutable: boolean };
  node_id: string;
  name: string;
  endpoint: string;
  state: NodeState;
  last_seen_at?: string | null;
}

export type MountMode = "read_write" | "read_only";

export interface Mount {
  mount_id: string;
  name: string;
  local_path?: string;
  mode: MountMode;
  published?: boolean;
  enabled?: boolean;
  free_bytes?: number;
  min_free_bytes?: number;
  state?: "available" | "unavailable" | "degraded";
  // Present when deleting here moves the entry to a trash kept for retention_days.
  trash?: { enabled: boolean; retention_days: number };
}

export interface TrashEntry {
  trash_id: string;
  mount_id: string;
  path: string;
  type: "file" | "directory";
  size?: number;
  state: string;
  deleted_at: string;
  expires_at: string;
}

export type FileEntryType = "directory" | "file" | "symlink";

export interface FileEntry {
  name: string;
  display_name?: string;
  path: string;
  type: FileEntryType;
  size?: number;
  disk_usage?: number;
  modified_at?: string;
  // The policy shows this entry but does not let the caller use it.
  blocked?: boolean;
}

export interface BrowseResult {
  home: string;
  path: string;
  parent: string;
  items: FileEntry[];
}

export interface Job {
  job_id: string;
  type: string;
  state: string;
  source_path?: string;
  destination_path?: string;
  mount_id?: string;
  bytes_completed?: number;
  bytes_total?: number;
  bytes_per_second?: number;
  eta_seconds?: number | null;
  eta_confidence?: string;
  files_total?: number;
  files_completed?: number;
  files_failed?: number;
  error?: string;
  created_at?: string;
  completed_at?: string;
  updated_at?: string;
  peer_node_id?: string;
  phase?: string;
  attempt?: number;
  correlation_id?: string;
}

export interface FolderLocation {
  node_id: string;
  mount_id: string;
  path: string;
}

export interface FolderShortcut extends FolderLocation {
  label?: string;
  visited_at?: string;
}

export interface SearchScopeResult extends FolderLocation {
  state: string;
  entries: FileEntry[];
  scanned: number;
  truncated: boolean;
  truncated_reason?: string;
}

export interface ComparisonRow {
  path: string;
  left?: FileEntry;
  right?: FileEntry;
  state: string;
}

export interface TransferRecipe {
  id: string;
  label: string;
  destination_node_id: string;
  transfer: LogicalTransferRequest;
  created_at: string;
}

export interface JobItem {
  ordinal: number;
  action: string;
  source_path?: string;
  destination_path?: string;
  [key: string]: unknown;
}

export type PeerState =
  | "trusted"
  | "unknown"
  | "online"
  | "offline"
  | "degraded"
  | "identity_changed"
  /** The peer's listener refused our certificate: it dropped us. */
  | "revoked_by_peer"
  | "untrusted"
  | "revoked"
  | string;

export interface Peer {
  node_id: string;
  name: string;
  fingerprint: string;
  state: PeerState;
  local_role?: string;
  remote_role?: string;
  cluster_id?: string;
  transfer_mode?: string;
  endpoint?: string;
  mtls_endpoint?: string;
}

export interface GrantPermissions {
  read: boolean;
  write: boolean;
  delete: boolean;
  rename: boolean;
}

export type GrantDirection = "send" | "receive" | "send_receive";

export interface Grant {
	  exclude?: string[];
  configured_enabled?: boolean;
  inactive_reason?: string;
  grant_id: string;
  peer_node_id: string;
  mount_id: string;
  path: string;
  direction: GrantDirection;
  permissions: GrantPermissions;
  conflict_policies: string[];
  visible_to_peer: boolean;
  enabled: boolean;
}

export type PairingInviteStatus =
  | "pending"
  | "consumed"
  | "revoked"
  | "expired"
  | string;

export interface PairingInvite {
  invite_id: string;
  target_node_id: string;
  purpose?: string;
  issuer_role: string;
  invitee_role: string;
  expires_at?: string;
  status: PairingInviteStatus;
}

export type PairingRequestStatus =
  | "pending_review"
  | "accepted"
  | "rejected"
  | "expired"
  | string;

export interface PairingRequest {
  request_id: string;
  issuer_name: string;
  issuer_fingerprint: string;
  purpose?: string;
  transfer_mode: string;
  status: PairingRequestStatus;
}

export type ConnectionStatus =
  | "pending_review"
  | "connected"
  /** One node trusts the other but the handshake never finished. */
  | "partially_connected"
  | "rejected"
  | "revoked"
  | string;

export interface Connection {
  request_id: string;
  invite_id: string;
  issuer_node_id: string;
  target_node_id: string;
  issuer_fingerprint: string;
  status: ConnectionStatus;
  expires_at: string;
  created_at: string;
  updated_at: string;
}

/**
 * Why the two sides of a pairing disagree, as resolved by the Control Tower.
 * The browser cannot tell these apart from two peer listings, which is why the
 * server classifies them.
 */
export type TrustStatus =
  | "connected"
  | "revoked_by_peer"
  | "missing_on_peer"
  | "identity_changed"
  | "unreachable"
  | "revoked"
  | "not_registered"
  | "remote_unreadable"
  | string;

export interface TrustPeer extends Peer {
  previous_fingerprint?: string;
  identity_epoch?: number;
  last_seen_at?: string;
  consecutive_failures?: number;
  trusted_at?: string;
  remote_state?: PeerState;
  reciprocal: boolean;
  trust_status: TrustStatus;
  asymmetry_reason?: string;
  registered: boolean;
	registered_node_id?: string;
  grants: Grant[];
}

export interface TrustView {
  node_id: string;
  peers: TrustPeer[];
  invites: PairingInvite[];
  requests: PairingRequest[];
  connections: Connection[];
  can_read_pairing: boolean;
  can_list_grants: boolean;
}

export interface MTLSRolloutPeer {
  node_id: string;
  status: string;
}

export interface MTLSRollout {
  peers?: Record<string, MTLSRolloutPeer>;
}

export interface MTLSState {
  next?: { serial: string; key_id: string } | null;
  rollouts?: Record<string, MTLSRollout>;
  [key: string]: unknown;
}

export interface IdentityState {
  active?: { fingerprint: string } | null;
  next_active?: { fingerprint: string } | null;
  restart_required?: boolean;
  acknowledged_peer_node_ids?: string[];
  pending_peer_node_ids?: string[];
  delivery_complete?: boolean;
}

export interface TransferPlan {
	files_total: number;
	bytes_total: number;
	copy_count: number;
	skip_count?: number;
	rename_count?: number;
	conflict_count: number;
	truncated?: boolean;
	items?: JobItem[];
	remote_file?: boolean;
	// Source entries the current policy hides; they are counted, never listed.
	sources_omitted?: number;
	// The one-use confirmation of a move, returned when the move is previewed.
	move_plan?: { plan_id: string; token: string; expires_at: string };
}

export interface LogicalTransferRequest {
	operation: "copy" | "move";
	source: { node_id: string; mount_id: string; paths: string[] };
	destination: { mount_id: string; path: string };
	conflict_policy?: string;
	verify_checksum?: boolean;
	bandwidth_limit_bytes_per_second?: number;
	max_parallel_files?: number;
	max_parallel_chunks?: number;
	// Required to create a move: the confirmation returned by its preview.
	move_plan?: { plan_id: string; token: string };
}

export interface TransferTargetMount {
	mount_id: string;
	name: string;
	root_path: string;
	conflict_policies: string[];
	can_browse: boolean;
	available: boolean;
	state: string;
}

export interface TransferTargetNode {
	node_id: string;
	name: string;
	state: NodeState;
	available: boolean;
	mounts: TransferTargetMount[];
}

export interface TransferTargetsResponse {
	max_source_paths: number;
	targets: TransferTargetNode[];
	blocked_targets?: {
		node_id: string;
		name: string;
		reasons: ("source_grant_missing" | "destination_grant_missing")[];
	}[];
}

export interface LogicalTransferPlanResponse {
	max_source_paths: number;
	plan: TransferPlan;
}

export interface ListResponse<T> {
  items: T[];
}

export interface AuditResponse {
  events: AuditEvent[];
  has_more?: boolean;
  next_before_id?: string | null;
}

export interface PermissionsResponse {
  paths: Record<string, Capability[]>;
}

export interface ApiError extends Error {
  code?: string;
  status?: number;
  /** details carries structured data the server attached to the error, such as
   * the authoritative offset of a resumable upload. */
  details?: Record<string, unknown> & { offset?: number };
}

export interface SearchResponse {
	entries: FileEntry[];
	scanned: number;
	truncated: boolean;
	truncated_reason?: "results" | "entries" | "depth" | "timeout";
}

export interface DiskUsageResponse {
	path: string;
	total_bytes: number;
	entries: FileEntry[];
	scanned: number;
	read_errors: number;
	truncated: boolean;
	truncated_reason?: "entries" | "timeout";
}

export interface ArchivePlan {
	files: number;
	bytes: number;
	skipped_symlinks: number;
	max_files: number;
	max_bytes: number;
}

export interface JobSummary { counts: Record<string, number>; observed_at: string }
export interface FilePage extends ListResponse<FileEntry> { next_after?: string; has_more?: boolean }
export interface UploadVerification { offset: number; next_after: number; blocks: { offset: number; size: number; sha256: string }[] }

export interface UploadSession {
 state?: "open" | "publishing" | "completed" | "rejected";
 completed_at?: string;
	upload_id: string;
	mount_id: string;
	destination_path: string;
	size: number;
	offset: number;
	overwrite: boolean;
	checksum?: string;
	chunk_size: number;
	created_at: string;
	updated_at: string;
	expires_at: string;
}

export interface Share {
	share_id: string;
	node_id: string;
	mount_id: string;
	path: string;
	kind: "file" | "directory";
	name: string;
	has_password: boolean;
	allow_archive: boolean;
	max_downloads: number;
	download_count: number;
	created_by: string;
	created_by_type: "user" | "service_account";
	created_at: string;
	expires_at?: string;
	revoked_at?: string;
	last_access_at?: string;
}

export interface CreatedShare {
	share: Share;
	token: string;
	url: string;
}

export interface CreateShareInput {
	node_id: string;
	mount_id: string;
	path: string;
	kind: "file" | "directory";
	password?: string;
	allow_archive?: boolean;
	max_downloads?: number;
	expires_in_seconds?: number;
}

/** PublicShare is what an anonymous visitor may learn about a link: never its
 * node, mount or path. */
export interface PublicShare {
	name: string;
	kind: "file" | "directory";
	has_password: boolean;
	unlocked: boolean;
	allow_archive: boolean;
	expires_at?: string;
	remaining_downloads?: number;
}

export type CertificateKind = "root" | "intermediate" | "https" | "client" | "signing_key";

/** One certificate or key the Control Tower's own authority keeps. It carries no secret. */
export interface CertificateItem {
  kind: CertificateKind;
  subject: string;
  state: "active" | "pending" | "retired" | "next";
  serial?: string;
  fingerprint: string;
  not_before: string;
  not_after: string;
}

/** Where a root rotation stands: nothing under way, the next root published, or promoted and the old one still in the bundle. */
export interface RootRotation {
  phase: "none" | "prepared" | "promoted";
  next_root_fingerprint?: string;
  previous_root_fingerprint?: string;
}

/** An enrolled node as the inventory describes it. */
export interface NodeCertificate {
  node_id: string;
  name: string;
  bundle_version: number;
  bundle_behind: number;
  cert_serial: string;
  cert_not_after: string;
  auth_mode?: "token" | "certificate";
  last_error?: string;
  last_error_at?: string;
}

export interface CertificateInventory {
  mode: "managed";
  root_fingerprint: string;
  root_fingerprint_display: string;
  bundle_version: number;
  items: CertificateItem[];
  rotation: RootRotation;
  next_root_fingerprint_display?: string;
  nodes: NodeCertificate[];
}

export interface Revocation {
  serial: string;
  subject: string;
  reason: string;
  revoked_at: string;
  not_after: string;
}

export interface AuthorizationKeys {
  signing_key_id: string;
  keys: { id: string; key: string; not_after: string }[];
  node_yaml: string;
}

export interface JoinToken {
  token_id: string;
  node_name: string;
  approval: "auto" | "manual";
  created_by: string;
  created_at: string;
  expires_at: string;
  used_at?: string;
  enrollment_id?: string;
}

/** What creating a token answers: the secret shows here and nowhere else. */
export interface CreatedJoinToken {
  token_id: string;
  token: string;
  node_name: string;
  approval: "auto" | "manual";
  expires_at: string;
  control_url: string;
}

export interface Enrollment {
  enrollment_id: string;
  token_id: string;
  state: "pending" | "issued" | "rejected" | "expired";
  node_name: string;
  node_id: string;
  node_fingerprint: string;
  api_endpoint: string;
  remote_addr: string;
  decided_by?: string;
  note?: string;
  created_at: string;
  expires_at: string;
  decided_at?: string;
}

export interface TransferWindow { day: number; start: string; end: string }
export interface ScheduleInput {
  recipe_id: string; label: string; account_id: string; credential_id: string;
  cron: string; timezone: string; windows: TransferWindow[]; enabled: boolean;
}
export interface ScheduleView {
  schedule: Omit<ScheduleInput, "recipe_id"> & { id: string; destination_node_id: string };
  next_occurrences: string[];
}
export interface ScheduleRun {
  id: string; state: string; scheduled_at: number; job_id?: string; pending_id?: string; reason?: string;
}
export interface OperationAlert {
  id: string; event: string; created_at: number; read: boolean; link: string; delivery?: string;
}
export interface IncomingLink {
  id: string; label: string; review: boolean; max_bytes: number; max_files: number; expires_at: number;
  revoked_at?: number; node_id: string; mount_id: string; path: string;
}
export interface IncomingBatch {
  id: string; state: string; created_at: number;
  files: { id: string; name: string; size: number; state: string; checksum?: string; reason?: string }[];
}
export type IncomingLinkMetadata = Pick<IncomingLink, "label" | "review" | "max_bytes" | "max_files" | "expires_at">;
