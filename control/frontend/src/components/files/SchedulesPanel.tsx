import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "@/lib/api";
import type { ScheduleRun, ScheduleView, ServiceAccount, ServiceAccountToken, TransferRecipe, TransferWindow } from "@/lib/types";
import { useAuth } from "@/context/AuthContext";
import { useBuildInfo } from "@/context/FeaturesContext";
import { useApiError } from "@/hooks/useApiError";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const days = ["Domingo", "Segunda", "Terça", "Quarta", "Quinta", "Sexta", "Sábado"];
const runStates: Record<string, string> = {
  dispatching: "Admitindo", pending_approval: "Aguardando aprovação", submitted: "Job criado",
  skipped: "Pulado", completed: "Concluído", completed_with_warnings: "Concluído com avisos", failed: "Falhou", canceled: "Cancelado",
};
const reasons: Record<string, string> = {
  missed_while_unavailable: "Horário perdido durante indisponibilidade", previous_run_active: "Ocorrência anterior ativa",
  approval_window_closed: "Janela de aprovação encerrada", dispatch_window_closed: "Janela de admissão encerrada",
  credential_inactive: "Credencial inativa", permission_denied: "Permissão insuficiente",
};
function scheduleDate(date: Date, timeZone: string) {
  return new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "short", timeZone }).format(date);
}

export function SchedulesPanel({ recipes }: { recipes: TransferRecipe[] }) {
  const { user } = useAuth();
  const build = useBuildInfo();
  const handleError = useApiError();
  const [query] = useSearchParams();
  const [items, setItems] = useState<ScheduleView[]>([]);
  const [accounts, setAccounts] = useState<ServiceAccount[]>([]);
  const [tokens, setTokens] = useState<ServiceAccountToken[]>([]);
  const [accountID, setAccountID] = useState("");
  const [windows, setWindows] = useState<TransferWindow[]>([]);
  const [open, setOpen] = useState(query.get("schedule") || "");
  const [runs, setRuns] = useState<ScheduleRun[]>([]);
  const [busy, setBusy] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const enabled = user?.role === "admin" && build?.features?.transfer_schedules === true;
  const scheduleRequest = useRef(0);
  const load = useCallback(async (quiet = false) => {
    if (!enabled) return;
    const sequence = ++scheduleRequest.current;
    try {
      const answer = await api.schedules();
      if (sequence === scheduleRequest.current) setItems(answer.items);
    } catch (error) {
      if (!quiet && sequence === scheduleRequest.current) handleError(error);
    }
  }, [enabled, handleError]);

  useEffect(() => {
    if (!enabled) return;
    void load();
    const timer = window.setInterval(() => void load(true), 15000);
    return () => {
      scheduleRequest.current++;
      window.clearInterval(timer);
    };
  }, [enabled, load]);
  useEffect(() => {
    let active = true;
    if (enabled && createOpen) void api.serviceAccounts().then((result) => {
      if (active) setAccounts(result.items.filter((account) => account.kind === "automation" && account.enabled));
    }).catch((error) => { if (active) handleError(error); });
    return () => { active = false; };
  }, [enabled, createOpen, handleError]);

  useEffect(() => {
    let active = true;
    setTokens([]);
    if (enabled && accountID) void api.serviceAccountTokens(accountID).then((result) => {
      if (active) setTokens(result.items.filter((token) => !token.revoked_at && (!token.expires_at || Date.parse(token.expires_at) > Date.now())));
    }).catch((error) => { if (active) handleError(error); });
    return () => { active = false; };
  }, [enabled, accountID, handleError]);

  useEffect(() => {
    let active = true;
    setRuns([]);
    if (!enabled || !open) return;
    const poll = () => { void api.scheduleRuns(open).then((result) => { if (active) setRuns(result.items); }).catch(() => {}); };
    poll();
    const timer = window.setInterval(poll, 15000);
    return () => { active = false; window.clearInterval(timer); };
  }, [enabled, open]);

  function windowChanged(index: number, patch: Partial<TransferWindow>) {
    setWindows((old) => old.map((row, at) => at === index ? { ...row, ...patch } : row));
  }

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    setBusy(true);
    try {
      const result = await api.createSchedule({
        recipe_id: String(values.get("recipe")), label: String(values.get("label")),
        account_id: accountID, credential_id: String(values.get("credential")),
        cron: String(values.get("cron")), timezone: String(values.get("timezone")), windows, enabled: true,
      });
      setCreateOpen(false);
      setOpen(result.schedule.id);
      await load();
    } catch (error) { handleError(error); }
    finally { setBusy(false); }
  }

  async function toggle(item: ScheduleView) {
    setBusy(true);
    try {
      const changed = await api.setScheduleEnabled(item.schedule.id, !item.schedule.enabled);
      scheduleRequest.current++;
      setItems((list) => list.map((row) => row.schedule.id === changed.schedule.id ? changed : row));
      await load();
    } catch (error) { handleError(error); }
    finally { setBusy(false); }
  }

  if (!enabled) return null;
  return (
    <section className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold">Agendas de cópia</h2>
        <Button variant="outline" size="sm" disabled={!recipes.length} onClick={() => setCreateOpen(!createOpen)}>{createOpen ? "Fechar formulário" : "Criar agenda"}</Button>
      </div>
      {createOpen && <Card className="p-4"><form onSubmit={(event) => void create(event)} className="grid gap-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="grid gap-1 text-sm">Nome<Input name="label" maxLength={120} required /></label>
          <label className="grid gap-1 text-sm">Receita<select name="recipe" className="rounded-md border bg-background p-2" required>
            <option value="">Selecione</option>{recipes.map((recipe) => <option key={recipe.id} value={recipe.id}>{recipe.label}</option>)}
          </select></label>
          <label className="grid gap-1 text-sm">Conta de automação<select className="rounded-md border bg-background p-2" value={accountID} onChange={(event) => setAccountID(event.target.value)} required>
            <option value="">Selecione</option>{accounts.map((account) => <option value={account.service_account_id} key={account.service_account_id}>{account.name}</option>)}
          </select></label>
          <label className="grid gap-1 text-sm">Credencial<select name="credential" className="rounded-md border bg-background p-2" required key={accountID}>
            <option value="">Selecione</option>{tokens.map((token) => <option value={token.token_id} key={token.token_id}>{token.name}</option>)}
          </select></label>
          <label className="grid gap-1 text-sm">Cron de cinco campos<Input name="cron" defaultValue="0 2 * * *" required /></label>
          <label className="grid gap-1 text-sm">Fuso horário (IANA)<Input name="timezone" defaultValue={Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"} required /></label>
        </div>
        <fieldset className="grid gap-2">
          <legend className="mb-2 text-sm font-medium">Janelas de execução</legend>
          {windows.length === 0 && <p className="text-sm text-muted-foreground">A agenda pode iniciar cópias em qualquer horário.</p>}
          {windows.map((row, index) => <div className="flex flex-wrap items-center gap-2" key={index}>
            <select className="rounded-md border bg-background p-2 text-sm" value={row.day} aria-label="Dia da janela" onChange={(event) => windowChanged(index, {day: Number(event.target.value)})}>
              {days.map((day, value) => <option value={value} key={day}>{day}</option>)}
            </select>
            <Input type="time" className="w-auto" aria-label="Início" required value={row.start} onChange={(event) => windowChanged(index, { start: event.target.value })} />
            <Input type="time" className="w-auto" aria-label="Fim" required value={row.end} onChange={(event) => windowChanged(index, { end: event.target.value })} />
            <Button type="button" size="sm" variant="ghost" onClick={() => setWindows((old) => old.filter((_, at) => at !== index))}>Remover</Button>
          </div>)}
          <div><Button type="button" variant="outline" size="sm" disabled={windows.length >= 28} onClick={() => setWindows((old) => [...old, {day: 1, start: "01:00", end: "05:00"}])}>Adicionar janela</Button></div>
        </fieldset>
        <div><Button size="sm" disabled={busy}>Salvar e ativar</Button></div>
      </form></Card>}
      {items.map((item) => (
        <Card className="grid gap-3 p-4" key={item.schedule.id}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="font-medium">{item.schedule.label}</h3>
              <p className="text-sm text-muted-foreground">{item.schedule.cron} · {item.schedule.timezone} · {item.schedule.enabled ? "Ativa" : "Pausada"}</p>
            </div>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={() => setOpen(open === item.schedule.id ? "" : item.schedule.id)}>Histórico</Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void toggle(item)}>{item.schedule.enabled ? "Pausar agenda" : "Ativar agenda"}</Button>
            </div>
          </div>
          {item.schedule.enabled && item.next_occurrences.length > 0 && <p className="text-sm text-muted-foreground">Próximas ocorrências · {item.next_occurrences.slice(0, 3).map((date) => scheduleDate(new Date(date), item.schedule.timezone)).join(" · ")}</p>}
          {open === item.schedule.id && <ul className="divide-y text-sm">
            {runs.length === 0 && <li className="py-2 text-muted-foreground">Nenhuma ocorrência registrada.</li>}
            {runs.map((run) => <li key={run.id} className="flex flex-wrap items-center gap-2 py-2">
              <span>{scheduleDate(new Date(run.scheduled_at * 1000), item.schedule.timezone)} · {runStates[run.state] || run.state}</span>
              {run.reason && <span className="text-muted-foreground">{reasons[run.reason] || run.reason}</span>}
              {run.job_id && <Link className="text-primary hover:underline" to={`/jobs?${new URLSearchParams({ node: item.schedule.destination_node_id, job: run.job_id })}`}>Abrir job</Link>}
              {run.pending_id && run.state === "pending_approval" && <Link className="text-primary hover:underline" to={`/access?${new URLSearchParams({ tab: "approvals", approval: run.pending_id })}`}>Abrir aprovação</Link>}
            </li>)}
          </ul>}
        </Card>
      ))}
    </section>
  );
}
