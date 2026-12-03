import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { PendingOperation } from "@/lib/types";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";

export function ApprovalDetails({ id, onClose }: { id: string; onClose: () => void }) {
  const [approval, setApproval] = useState<PendingOperation | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    void api.pendingOperation(id).then((value) => { if (active) setApproval(value); }).catch((failure) => { if (active) setError(failure.message); });
    return () => { active = false; };
  }, [id]);
  return <Dialog open onOpenChange={(open) => !open && onClose()}>
    <DialogContent>
      <DialogHeader><DialogTitle>Pedido de aprovação</DialogTitle></DialogHeader>
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {approval && <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-2 text-sm">
        <dt>Situação</dt><dd>{approval.state === "pending" ? "Aguardando decisão" : approval.state}</dd>
        <dt>Operação</dt><dd>{approval.summary.operation || approval.method}</dd>
        {approval.summary.destination && <><dt>Destino</dt><dd className="break-all">{approval.summary.destination}</dd></>}
        {approval.summary.files != null && <><dt>Arquivos</dt><dd>{approval.summary.files}</dd></>}
      </dl>}
    </DialogContent>
  </Dialog>;
}
