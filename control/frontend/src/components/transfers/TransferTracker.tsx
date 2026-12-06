import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowLeftRight, PanelRightClose, PanelRightOpen, X } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "@/lib/api";
import { FINAL_JOB_STATES, isOlderUpdate, jobActions, stateVariant } from "@/lib/jobs";
import type { Job } from "@/lib/types";
import { cn } from "@/lib/utils";
import { isUnauthorized } from "@/context/AuthContext";
import { useNodes } from "@/context/NodesContext";
import { usePermissions } from "@/context/PermissionsContext";
import { useConfirm } from "@/context/ConfirmProvider";
import { useTransferTracker, type TrackedTransfer } from "@/context/TransferTrackerContext";
import { useApiError } from "@/hooks/useApiError";
import { useJobEvents } from "@/hooks/useJobEvents";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { JobProgress, JobTransferDetails } from "@/components/workspace/JobsPanel";

// Without a live stream, an unfinished job is asked for again this often.
const POLL_INTERVAL_MS = 4000;

const transferKey = (nodeId: string, jobId: string) => `${nodeId}:${jobId}`;

/**
 * Right-hand panel that follows the transfers requested in this session, so
 * their state and progress stay visible while the person keeps browsing.
 */
export function TransferTracker() {
  const { transfers, open, collapsed, setCollapsed, close, remove } = useTransferTracker();
  const [jobs, setJobs] = useState<Record<string, Job>>({});
  const [liveNodes, setLiveNodes] = useState<Record<string, boolean>>({});

  const updateJob = useCallback((nodeId: string, job: Job) => {
    setJobs((previous) => {
      const key = transferKey(nodeId, job.job_id);
      const current = previous[key];
      // The stream replays older events of the job: never step back in time.
      if (current && isOlderUpdate(job.updated_at, current.updated_at)) return previous;
      return { ...previous, [key]: job };
    });
  }, []);
  const setLive = useCallback((nodeId: string, live: boolean) => {
    setLiveNodes((previous) => (previous[nodeId] === live ? previous : { ...previous, [nodeId]: live }));
  }, []);

  // One stream per node serves every unfinished transfer on it.
  const streams = useMemo(() => {
    const byNode = new Map<string, string[]>();
    for (const transfer of transfers) {
      const job = jobs[transferKey(transfer.nodeId, transfer.jobId)];
      if (job && FINAL_JOB_STATES.has(job.state)) continue;
      byNode.set(transfer.nodeId, [...(byNode.get(transfer.nodeId) || []), transfer.jobId]);
    }
    return [...byNode];
  }, [transfers, jobs]);

  if (!open) return null;
  return (
    <aside
      aria-label="Transferências"
      onKeyDown={(event) => {
        if (event.key !== "Escape" || collapsed) return;
        event.stopPropagation();
        setCollapsed(true);
      }}
      className={cn(
        "z-40 flex flex-col border-l bg-background",
        // Wide screens make room beside the page; narrower ones lay it on top.
        collapsed
          ? "fixed top-1/2 right-0 w-12 -translate-y-1/2 rounded-l-md border-y shadow-md xl:sticky xl:top-0 xl:h-svh xl:shrink-0 xl:self-start xl:translate-y-0 xl:rounded-none xl:border-y-0 xl:shadow-none"
          : "fixed inset-y-0 right-0 w-full shadow-lg sm:w-96 xl:sticky xl:bottom-auto xl:h-svh xl:shrink-0 xl:self-start xl:shadow-none",
      )}
    >
      {streams.map(([nodeId, jobIds]) => (
        <NodeJobStream key={nodeId} nodeId={nodeId} jobIds={jobIds} onJob={updateJob} onLive={setLive} />
      ))}
      {collapsed ? (
        <button
          type="button"
          className="flex flex-col items-center gap-2 py-3 text-muted-foreground hover:text-foreground"
          aria-label={`Mostrar transferências (${transfers.length})`}
          onClick={() => setCollapsed(false)}
        >
          <PanelRightOpen className="size-4" />
          <ArrowLeftRight className="size-4" />
          <span className="text-xs font-medium tabular-nums">{transfers.length}</span>
        </button>
      ) : (
        <div className="flex items-center justify-between gap-2 border-b px-4 py-3">
          <div>
            <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">Atividade</p>
            <h2 className="text-sm font-semibold">Transferências</h2>
          </div>
          <div className="flex items-center gap-1">
            <Button variant="ghost" size="icon" aria-label="Recolher transferências" onClick={() => setCollapsed(true)}>
              <PanelRightClose />
            </Button>
            <Button variant="ghost" size="icon" aria-label="Fechar transferências" onClick={close}>
              <X />
            </Button>
          </div>
        </div>
      )}
      {/* Collapsing only hides the list: the cards keep following their jobs. */}
      <ul className={cn("grid flex-1 content-start gap-3 overflow-y-auto p-4", collapsed && "hidden")}>
        {transfers.map((transfer) => (
          <TrackedTransferCard
            key={transferKey(transfer.nodeId, transfer.jobId)}
            transfer={transfer}
            job={jobs[transferKey(transfer.nodeId, transfer.jobId)] || null}
            live={!!liveNodes[transfer.nodeId]}
            onJob={updateJob}
            onRemove={() => remove(transfer)}
          />
        ))}
      </ul>
    </aside>
  );
}

function NodeJobStream({ nodeId, jobIds, onJob, onLive }: {
  nodeId: string;
  jobIds: string[];
  onJob: (nodeId: string, job: Job) => void;
  onLive: (nodeId: string, live: boolean) => void;
}) {
  const { hasPermission, loadPermissions } = usePermissions();
  // The Control Tower opens the node's job stream to whoever may list its jobs.
  const policy = `nodes/${nodeId}/jobs`;
  useEffect(() => {
    void loadPermissions([policy]);
  }, [policy, loadPermissions]);
  const tracked = useRef(new Set(jobIds));
  useEffect(() => {
    tracked.current = new Set(jobIds);
  });
  const apply = useCallback((updater: (previous: Job[]) => Job[]) => {
    // The stream carries every job of the node; only tracked ones are kept.
    for (const job of updater([])) if (tracked.current.has(job.job_id)) onJob(nodeId, job);
  }, [nodeId, onJob]);
  const live = useCallback((value: boolean) => onLive(nodeId, value), [nodeId, onLive]);
  useJobEvents(nodeId, hasPermission(policy, "list"), apply, live);
  return null;
}

function TrackedTransferCard({ transfer, job, live, onJob, onRemove }: {
  transfer: TrackedTransfer;
  job: Job | null;
  live: boolean;
  onJob: (nodeId: string, job: Job) => void;
  onRemove: () => void;
}) {
  const { nodes } = useNodes();
  const { hasPermission, loadPermissions } = usePermissions();
  const handleError = useApiError();
  const confirm = useConfirm();
  // A read error belongs to the job state it failed to refresh: once the stream
  // or a later read brings a newer state, the error no longer applies.
  const [failure, setFailure] = useState<{ message: string; job: Job | null } | null>(null);
  const error = failure && failure.job === job ? failure.message : "";
  const current = useRef(job);
  useEffect(() => {
    current.current = job;
  });
  const [busy, setBusy] = useState(false);
  const { nodeId, jobId } = transfer;
  const node = nodes.find((item) => item.node_id === nodeId);
  const policy = `nodes/${nodeId}/jobs/${jobId}`;
  const finished = !!job && FINAL_JOB_STATES.has(job.state);

  const load = useCallback(async (signal?: AbortSignal) => {
    // A read that fails after a newer state arrived reports on that older state,
    // so its error stays hidden.
    const started = current.current;
    try {
      const next = await api.job(nodeId, jobId, signal);
      if (!signal?.aborted) { onJob(nodeId, next); setFailure(null); }
    } catch (reason) {
      if (signal?.aborted) return;
      // An expired session must sign the person out, as everywhere else.
      if (isUnauthorized(reason)) handleError(reason);
      setFailure({ message: (reason as Error).message, job: started });
    }
  }, [nodeId, jobId, onJob, handleError]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    void loadPermissions([policy]);
    return () => controller.abort();
  }, [load, policy, loadPermissions]);

  // Without a live stream (refused, dropped or reconnecting) the card asks again.
  useEffect(() => {
    if (live || finished) return;
    const controller = new AbortController();
    const timer = window.setInterval(() => void load(controller.signal), POLL_INTERVAL_MS);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [live, finished, load]);

  async function control(action: string) {
    if (action === "cancel" && !await confirm({ title: "Cancelar esta transferência?", destructive: true })) return;
    setBusy(true);
    try {
      await api.controlJob(nodeId, jobId, action);
      await load();
    } catch (failure) { handleError(failure); }
    finally { setBusy(false); }
  }

  return (
    <li className="grid gap-3 rounded-lg border p-3 text-sm">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <strong className="block truncate">{transfer.label}</strong>
          <small className="block truncate text-muted-foreground">
            {transfer.operation === "move" ? "Mover" : "Copiar"} · {transfer.sourceName} → {node?.name || nodeId}
          </small>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <span aria-live="polite">
            {job && <Badge variant={stateVariant(job.state)}>{job.state.replaceAll("_", " ")}</Badge>}
          </span>
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={finished || error ? `Dispensar ${transfer.label}` : `Parar de acompanhar ${transfer.label}`}
            onClick={onRemove}
          >
            <X />
          </Button>
        </div>
      </div>
      {error && <p role="alert" className="break-all text-destructive">{error}</p>}
      {!job && !error && <p className="text-muted-foreground">Carregando…</p>}
      {job && <>
        {job.destination_path && <small className="block truncate text-muted-foreground">Destino: {job.destination_path}</small>}
        {job.phase && !finished && <small className="text-muted-foreground">Etapa: {job.phase.replaceAll("_", " ")}</small>}
        <JobProgress job={job} />
        <JobTransferDetails job={job} />
        {job.error && <p className="break-all text-destructive">{job.error}</p>}
        <div className="flex flex-wrap gap-1">
          {hasPermission(policy, "execute") && jobActions(job).map((action) => (
            <Button variant="outline" size="sm" key={action.action} disabled={busy} onClick={() => void control(action.action)}>{action.label}</Button>
          ))}
          <Button variant="link" size="sm" render={<Link to={`/jobs?${new URLSearchParams({ node: nodeId, job: jobId })}`} />}>Ver em jobs</Button>
        </div>
      </>}
    </li>
  );
}
