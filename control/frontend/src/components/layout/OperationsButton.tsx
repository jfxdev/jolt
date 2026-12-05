import { useEffect, useRef, useState } from "react";
import { Activity } from "lucide-react";
import { Link } from "react-router-dom";
import { useNodes } from "@/context/NodesContext";
import { usePermissions } from "@/context/PermissionsContext";
import { useFeature } from "@/context/FeaturesContext";
import { api } from "@/lib/api";
import { runLimited } from "@/lib/concurrency";
import { isFeatureDisabled } from "@/lib/features";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import JobsPage from "@/pages/JobsPage";

const activeStates = ["queued", "running", "pause_requested", "cancel_requested"];
const pendingStates = ["waiting_peer", "waiting_mount", "waiting_validation", "waiting_user_decision", "paused", "interrupted"];

export function OperationsButton() {
  const { nodes } = useNodes();
  const { hasPermission } = usePermissions();
  const [unread, setUnread] = useState(0);
  const [open, setOpen] = useState(false);
  const [counts, setCounts] = useState({ active: 0, pending: 0, partial: false });
  const canReview = hasPermission("control-tower/approvals", "list");
  const approvals = useFeature("approvals") === true;
  // Set once the server refuses with approvals_disabled, so later polls skip it.
  const approvalsRefused = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    let loading = false;
    async function poll() {
      if (document.hidden || loading) return;
      loading = true;
      let active = 0, pending = 0, partial = false;
      const tasks = nodes.map((node) => async () => {
        try {
          const result = await api.jobSummary(node.node_id, AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]));
          active += activeStates.reduce((total, state) => total + (result.counts[state] || 0), 0);
          pending += pendingStates.reduce((total, state) => total + (result.counts[state] || 0), 0);
        } catch { partial = true; }
      });
      if (approvals && !approvalsRefused.current) tasks.push(async () => {
        try {
          const response = await api.pendingOperations(
            { state: "pending", mine: !canReview },
            AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]),
          );
          pending += response.items.length;
        } catch (error) {
          if (isFeatureDisabled(error)) approvalsRefused.current = true;
        }
      });
      tasks.push(async () => {
        try {
          const result = await api.operationAlerts(AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]));
          if (!controller.signal.aborted) setUnread(result.items.filter((item) => !item.read).length);
        } catch { /* Job counts are available independently. */ }
      });
      try {
        await runLimited(tasks);
        if (!controller.signal.aborted) setCounts({ active, pending, partial });
      } finally {
        loading = false;
      }
    }
    void poll();
    const timer = window.setInterval(() => void poll(), 15000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [nodes, canReview, approvals]);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button variant="ghost" size="sm" aria-label={`Operações: ${counts.active} ativas, ${counts.pending} pendências, ${unread} alertas não lidos`} onClick={() => setOpen(true)}>
        <Activity /><span className="hidden sm:inline">{counts.active} ativas</span>
        {counts.pending > 0 && <span className="rounded bg-warning/15 px-1.5 text-warning">{counts.pending}</span>}
      </Button>
      {open && <DialogContent className="max-h-[88dvh] gap-2 overflow-auto sm:max-w-5xl">
        <DialogHeader><DialogTitle>Central de operações</DialogTitle></DialogHeader>
        <div className="flex flex-wrap items-center gap-2 px-4 text-sm">
          <span>{counts.active} ativas · {counts.pending} pendências{counts.partial ? " · cobertura parcial" : ""}</span>
          <Button variant="link" size="sm" render={<Link to="/jobs" onClick={() => setOpen(false)} />}>Abrir página de jobs</Button>
          <Button variant="link" size="sm" render={<Link to="/alerts" onClick={() => setOpen(false)} />}>Alertas {unread > 0 && `(${unread})`}</Button>
          {canReview && approvals && <Button variant="link" size="sm" render={<Link to="/access?tab=approvals" onClick={() => setOpen(false)} />}>Revisar aprovações</Button>}
        </div>
        <JobsPage embedded />
      </DialogContent>}
    </Dialog>
  );
}
