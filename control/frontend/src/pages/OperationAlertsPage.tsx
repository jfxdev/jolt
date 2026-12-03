import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bell, Check } from "lucide-react";
import { api } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { OperationAlert } from "@/lib/types";
import { useApiError } from "@/hooks/useApiError";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";

const labels: Record<string, string> = {
  approval_pending: "Operação aguardando aprovação",
  upload_review_pending: "Lote de arquivos aguardando revisão",
  schedule_failed: "Falha ao executar agenda",
  job_failed: "Job falhou",
  job_stalled: "Job sem progresso há pelo menos 15 minutos",
  job_conflict: "Job aguardando resolução de conflito",
};

export default function OperationAlertsPage() {
  const handleError = useApiError();
  const [items, setItems] = useState<OperationAlert[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [unreadOnly, setUnreadOnly] = useState(false);

  const load = useCallback(async () => {
    try { setItems((await api.operationAlerts()).items); setLoaded(true); }
    catch (error) { handleError(error); }
  }, [handleError]);

  useEffect(() => { void load(); }, [load]);

  async function markRead(item: OperationAlert) {
    if (item.read) return;
    try {
      await api.markOperationAlert(item.id);
      setItems((previous) => previous.map((row) => row.id === item.id ? { ...row, read: true } : row));
    } catch (error) { handleError(error); }
  }

  const visible = unreadOnly ? items.filter((item) => !item.read) : items;
  return (
    <section className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-semibold">Alertas operacionais</h1>
        <Button size="sm" variant="outline" onClick={() => void load()}>Atualizar</Button>
      </div>
      <label className="flex gap-2 text-sm"><input type="checkbox" checked={unreadOnly} onChange={(event) => setUnreadOnly(event.target.checked)} /> Apenas não lidos</label>
      {loaded && visible.length === 0 && <p className="text-sm text-muted-foreground">Nenhum alerta para exibir.</p>}
      {visible.map((item) => <Card className="flex flex-wrap items-center justify-between gap-3 p-4" key={item.id}>
        <div className="flex items-center gap-3">
          <Bell className={item.read ? "size-4 text-muted-foreground" : "size-4 text-primary"} />
          <div>
            <p className="font-medium">{labels[item.event] || item.event}</p>
            <p className="text-sm text-muted-foreground">{formatDate(new Date(item.created_at * 1000).toISOString())}</p>
            {item.delivery === "failed" && <p className="text-sm text-destructive">Falha de entrega no webhook</p>}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!item.read && <Button variant="ghost" size="sm" onClick={() => void markRead(item)}><Check /> Marcar como lido</Button>}
          <Button variant="outline" size="sm" render={<Link to={item.link} onClick={() => void markRead(item)} />}>Abrir</Button>
        </div>
      </Card>)}
    </section>
  );
}
