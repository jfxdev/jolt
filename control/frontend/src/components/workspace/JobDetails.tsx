import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { Job, NodeInfo } from "@/lib/types";
import { useNodes } from "@/context/NodesContext";
import { usePermissions } from "@/context/PermissionsContext";
import { useConfirm } from "@/context/ConfirmProvider";
import { useApiError } from "@/hooks/useApiError";
import { useJobEvents } from "@/hooks/useJobEvents";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ConflictDecisionDialog } from "@/components/workspace/ConflictDecisionDialog";

const actions = [
  { state: ["running", "queued"], action: "pause", label: "Pausar" },
  { state: ["paused", "interrupted"], action: "resume", label: "Retomar" },
  { state: ["failed"], action: "retry", label: "Tentar novamente" },
  { state: ["running", "queued", "paused", "interrupted", "waiting_peer", "waiting_mount", "waiting_validation", "waiting_user_decision"], action: "cancel", label: "Cancelar" },
];

export function JobDetails({ node, jobId, open, onClose, onChanged }: {
  node: NodeInfo;
  jobId: string;
  open: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { nodes } = useNodes();
  const { hasPermission, loadPermissions } = usePermissions();
  const handleError = useApiError();
  const confirm = useConfirm();
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState("");
  const [conflict, setConflict] = useState(false);
  const [busy, setBusy] = useState(false);
  const policy = `nodes/${node.node_id}/jobs/${jobId}`;
  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const next = await api.job(node.node_id, jobId, signal);
      if (!signal?.aborted) { setJob(next); setError(""); }
    } catch (failure) {
      if (!signal?.aborted) { setJob(null); setError((failure as Error).message); }
    }
  }, [node.node_id, jobId]);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    void load(controller.signal);
    void loadPermissions([policy, `${policy}/items`]);
    return () => controller.abort();
  }, [open, load, policy, loadPermissions]);

  const applyEvents = useCallback((updater: (previous: Job[]) => Job[]) => {
    setJob((current) => current ? updater([current]).find((item) => item.job_id === jobId) || current : null);
  }, [jobId]);
  useJobEvents(node.node_id, open && !!job && hasPermission(policy, "read"), applyEvents);

  async function control(action: string) {
    if (action === "cancel" && !await confirm({ title: "Cancelar esta operação?", destructive: true })) return;
    setBusy(true);
    try {
      await api.controlJob(node.node_id, jobId, action);
      await load();
      onChanged();
      toast.success("Operação atualizada.");
    } catch (failure) { handleError(failure); }
    finally { setBusy(false); }
  }

  const peer = nodes.find((item) => item.node_id === job?.peer_node_id);
  const eta = job?.eta_seconds;
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent>
        <DialogHeader><DialogTitle>Detalhe da operação</DialogTitle></DialogHeader>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        {!job && !error && <p className="text-sm text-muted-foreground">Carregando…</p>}
        {job && <div className="grid gap-3 text-sm">
          <p className="font-medium">{job.type.replaceAll("_", " ")}</p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-2">
            {job.source_path && <><dt>Origem</dt><dd className="break-all">{peer?.name || (!job.peer_node_id ? node.name : "Node remoto")} · {job.source_path}</dd></>}
            {job.destination_path && <><dt>Destino</dt><dd className="break-all">{node.name} · {job.destination_path}</dd></>}
            <dt>Estado</dt><dd>{job.state.replaceAll("_", " ")}</dd>
            {job.phase && <><dt>Etapa</dt><dd>{job.phase.replaceAll("_", " ")}</dd></>}
            {(job.bytes_total || 0) > 0 && <><dt>Progresso</dt><dd>{formatBytes(job.bytes_completed || 0)} / {formatBytes(job.bytes_total || 0)}</dd></>}
            {(job.bytes_per_second || 0) > 0 && <><dt>Velocidade</dt><dd>{formatBytes(job.bytes_per_second || 0)}/s</dd></>}
            {eta != null && <><dt>Tempo restante</dt><dd>{Math.ceil(eta / 60)} min</dd></>}
          </dl>
          {job.error && <p className="break-all text-destructive">{job.error}</p>}
          <div className="flex flex-wrap gap-2">
            {hasPermission(policy, "execute") && actions.filter((action) => action.state.includes(job.state)).map((action) => (
              <Button variant="outline" size="sm" key={action.action} disabled={busy} onClick={() => void control(action.action)}>{action.label}</Button>
            ))}
            {job.state === "waiting_user_decision" && hasPermission(policy, "update") && <Button size="sm" onClick={() => setConflict(true)}>Resolver conflito</Button>}
            <Button variant="link" size="sm" render={<Link to={`/nodes/${encodeURIComponent(node.node_id)}`} />}>Abrir node</Button>
          </div>
          {conflict && <ConflictDecisionDialog nodeId={node.node_id} job={job} onClose={() => setConflict(false)} onResolved={() => { void load(); onChanged(); }} />}
        </div>}
      </DialogContent>
    </Dialog>
  );
}
