import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Ban,
  Check,
  ChevronLeft,
  ChevronRight,
  Circle,
  CircleHelp,
  CirclePause,
  Clock,
  HardDrive,
  LoaderCircle,
  Network,
  Pause,
  RefreshCw,
  ShieldQuestionMark,
  TriangleAlert,
  Unplug,
  X,
  type LucideIcon,
} from "lucide-react";
import { api } from "@/lib/api";
import { formatBytes, formatDate } from "@/lib/format";
import {
  mergeNetworkJobs,
  pageCount,
  pageSlice,
  type NodeJobs,
  type NetworkJob,
} from "@/lib/jobs-list";
import { ApprovalDetails } from "@/components/workspace/ApprovalDetails";
import { JobDetails } from "@/components/workspace/JobDetails";
import { runLimited } from "@/lib/concurrency";
import { useNodes } from "@/context/NodesContext";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";

const PAGE_SIZE = 20;
// The node returns at most 500 jobs per request, newest first.
const NODE_JOB_LIMIT = 500;
// A node that accepts the connection but never answers must not hold back the
// jobs of the others: its request is aborted and reported as unavailable.
const NODE_REQUEST_TIMEOUT_MS = 15_000;

function stateVariant(
  state: string,
): "default" | "secondary" | "destructive" | "success" | "warning" {
  if (state === "completed") return "success";
  if (["failed", "canceled"].includes(state)) return "destructive";
  if (["completed_with_warnings", "waiting_user_decision"].includes(state))
    return "warning";
  if (["running", "queued"].includes(state)) return "default";
  return "secondary";
}

function stateIcon(state: string): LucideIcon {
  if (state === "completed") return Check;
  if (state === "failed") return X;
  if (state === "canceled") return Ban;
  if (state === "completed_with_warnings") return TriangleAlert;
  if (state === "waiting_user_decision") return CircleHelp;
  if (state === "running") return LoaderCircle;
  if (state === "queued") return Clock;
  if (state === "paused") return Pause;
  if (state === "pause_requested") return CirclePause;
  if (state === "interrupted") return Unplug;
  if (state === "waiting_peer") return Network;
  if (state === "waiting_mount") return HardDrive;
  if (state === "waiting_validation") return ShieldQuestionMark;
  return Circle;
}

function StateBadge({ state }: { state: string }) {
  const Icon = stateIcon(state);
  const label = state.replaceAll("_", " ");
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Badge
            variant={stateVariant(state)}
            tabIndex={0}
            className="size-5 px-0"
          />
        }
      >
        <Icon
          aria-hidden="true"
          className={state === "running" ? "animate-spin" : undefined}
        />
        <span className="sr-only">{label}</span>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

function progressPercent(bytesCompleted = 0, bytesTotal = 0) {
  if (bytesTotal <= 0) return null;
  return Math.min(100, Math.max(0, (bytesCompleted / bytesTotal) * 100));
}

export default function JobsPage({ embedded = false }: { embedded?: boolean }) {
  const { nodes, loaded: inventoryLoaded } = useNodes();
  const [results, setResults] = useState<NodeJobs[]>([]);
  const [failed, setFailed] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [page, setPage] = useState(1);
  const [query, setQuery] = useSearchParams();
  const [state, setState] = useState(embedded ? "" : query.get("state") || "");
  const [nodeFilter, setNodeFilter] = useState(embedded ? "" : query.get("node") || "");
  const [type, setType] = useState("");
  const [selected, setSelected] = useState<NetworkJob | null>(null);
  const deepNode = nodes.find((node) => !embedded && node.node_id === query.get("node"));
  const deepJob = !embedded ? query.get("job") : null;
  const approval = !embedded ? query.get("approval") : null;

  // Only the latest load may write state: a slower, superseded load must not
  // overwrite newer results or clear the loading flag early. Its requests are
  // aborted too, so they stop downloading jobs nobody will read.
  const latestLoad = useRef(0);
  const inFlight = useRef<AbortController | null>(null);

  const cancelLoad = useCallback(() => {
    latestLoad.current++;
    inFlight.current?.abort();
    inFlight.current = null;
  }, []);

  const load = useCallback(async () => {
    cancelLoad();
    const id = latestLoad.current;
    const controller = new AbortController();
    inFlight.current = controller;
    setLoading(true);
    const next: NodeJobs[] = [];
    const unavailable: string[] = [];
    await runLimited(nodes.map((node) => async () => {
      if (controller.signal.aborted) return;
      try {
        const result = await api.jobs(node.node_id, NODE_JOB_LIMIT, AbortSignal.any([
          controller.signal, AbortSignal.timeout(NODE_REQUEST_TIMEOUT_MS),
        ]));
        next.push({ node, jobs: result.items || [] });
      } catch {
        unavailable.push(node.name);
      }
    }));
    if (id !== latestLoad.current) return;
    inFlight.current = null;
    setResults(next);
    setFailed(unavailable);
    setLoaded(true);
    setLoading(false);
  }, [nodes, cancelLoad]);

  useEffect(() => {
    // Wait for the inventory: an empty list before the first fetch is not "no nodes".
    if (!inventoryLoaded) return;
    if (nodes.length) {
      void load();
    } else {
      // Nothing to ask: drop any load in flight and the jobs of removed nodes.
      cancelLoad();
      setResults([]);
      setFailed([]);
      setLoaded(true);
      setLoading(false);
    }
  }, [inventoryLoaded, nodes, load, cancelLoad]);

  // Leaving the page cancels what is still in flight.
  useEffect(() => cancelLoad, [cancelLoad]);

  const allJobs = useMemo(() => mergeNetworkJobs(results), [results]);
  const jobs = allJobs.filter(({node, job}) => (!nodeFilter || node.node_id === nodeFilter) &&
    (!type || job.type === type) && (!state || (
      state === "waiting" ? (job.state.startsWith("waiting_") || job.state === "paused") : job.state === state
    )));
  const states = [...new Set(allJobs.map(({job}) => job.state))].sort();
  const types = [...new Set(allJobs.map(({job}) => job.type))].sort();
  const pages = pageCount(jobs.length, PAGE_SIZE);
  const current = Math.min(page, pages);
  // Keep the clamped page: if the list shrinks (a node failed) and grows back on
  // a later refresh, the view must not jump back to the old page.
  useEffect(() => {
    if (page > pages) setPage(pages);
  }, [page, pages]);
  const visible = pageSlice(jobs, current, PAGE_SIZE);
  const first = jobs.length ? (current - 1) * PAGE_SIZE + 1 : 0;

  return (
    <section className="grid grid-cols-1 gap-4 p-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">
            Atividade
          </p>
          {!embedded && <h1 className="text-xl font-semibold">Jobs</h1>}
          <p className="text-sm text-muted-foreground">
            Jobs de todos os nodes, do mais recente para o mais antigo.
          </p>
        </div>
        <Button
          variant="ghost"
          size="sm"
          disabled={loading}
          onClick={() => void load()}
        >
          <RefreshCw className={loading ? "animate-spin" : undefined} />
          Atualizar
        </Button>
      </div>

      <div className="grid gap-2 sm:grid-cols-3">
        <select aria-label="Estado do job" className="rounded-md border bg-background p-2 text-sm" value={state} onChange={(event) => { setState(event.target.value); setPage(1); }}>
          <option value="">Todos os estados</option><option value="waiting">Aguardando</option>
          {states.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
        </select>
        <select aria-label="Node do job" className="rounded-md border bg-background p-2 text-sm" value={nodeFilter} onChange={(event) => { setNodeFilter(event.target.value); setPage(1); }}>
          <option value="">Todos os nodes</option>{nodes.map((node) => <option key={node.node_id} value={node.node_id}>{node.name}</option>)}
        </select>
        <select aria-label="Tipo do job" className="rounded-md border bg-background p-2 text-sm" value={type} onChange={(event) => { setType(event.target.value); setPage(1); }}>
          <option value="">Todos os tipos</option>{types.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
        </select>
      </div>
      {results.some((entry) => entry.jobs.length === NODE_JOB_LIMIT) && <p className="text-sm text-muted-foreground">Até {NODE_JOB_LIMIT} operações recentes por node.</p>}
      {failed.length > 0 && (
        <Alert variant="destructive">
          <AlertDescription>
            Não foi possível carregar os jobs de: {failed.join(", ")}.
          </AlertDescription>
        </Alert>
      )}

      <div className="overflow-auto rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="min-w-36">Criado em</TableHead>
              <TableHead className="min-w-36">Concluído em</TableHead>
              <TableHead className="min-w-64">Job</TableHead>
              <TableHead>Node</TableHead>
              <TableHead className="min-w-44">Progresso</TableHead>
              <TableHead>Estado</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map(({ node, job }) => {
              const percent = progressPercent(
                job.bytes_completed,
                job.bytes_total,
              );
              return (
                <TableRow key={`${node.node_id}:${job.job_id}`}>
                  <TableCell className="text-sm text-muted-foreground opacity-80">
                    {job.created_at ? formatDate(job.created_at) : "—"}
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground opacity-80">
                    {job.completed_at ? formatDate(job.completed_at) : "—"}
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <div className="min-w-0">
                      <button className="block text-left text-sm font-semibold hover:underline" onClick={() => setSelected({node,job})}>
                        {job.type.replaceAll("_", " ")}
                      </button>
                      <small className="block max-w-96 truncate text-muted-foreground">
                        {job.destination_path ||
                          job.source_path ||
                          job.mount_id}
                      </small>
                      {job.error ? (
                        <small className="block text-destructive">
                          {job.error}
                        </small>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell>
                    <Link
                      to={`/nodes/${node.node_id}`}
                      className="text-sm hover:underline"
                    >
                      {node.name}
                    </Link>
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    {percent == null ? (
                      <span className="text-xs text-muted-foreground">—</span>
                    ) : (
                      <div className="grid min-w-40 gap-1.5 text-xs text-muted-foreground">
                        <div className="flex justify-between gap-3">
                          <span>
                            {formatBytes(job.bytes_completed)} /{" "}
                            {formatBytes(job.bytes_total)}
                          </span>
                          <span>{Math.round(percent)}%</span>
                        </div>
                        <Progress value={percent} />
                      </div>
                    )}
                  </TableCell>
                  <TableCell>
                    <StateBadge state={job.state} />
                  </TableCell>
                </TableRow>
              );
            })}
            {!visible.length && (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className="py-8 text-center text-sm text-muted-foreground"
                >
                  {loaded ? "Nenhum job registrado." : "Carregando jobs…"}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>

      <div className="flex items-center justify-between gap-3 text-sm text-muted-foreground">
        <span>
          {jobs.length
            ? `${first}–${first + visible.length - 1} de ${jobs.length}`
            : "0 jobs"}
        </span>
        <div className="flex items-center gap-2">
          <span>
            Página {current} de {pages}
          </span>
          <Button
            variant="outline"
            size="sm"
            disabled={current <= 1}
            onClick={() => setPage(current - 1)}
          >
            <ChevronLeft />
            Anterior
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={current >= pages}
            onClick={() => setPage(current + 1)}
          >
            Próxima
            <ChevronRight />
          </Button>
        </div>
      </div>
      {(selected || (deepNode && deepJob)) && <JobDetails node={selected?.node || deepNode!} jobId={selected?.job.job_id || deepJob!} open
        key={selected?.job.job_id || deepJob!}
        onClose={() => {
          setSelected(null);
          if (deepJob) {
            const next = new URLSearchParams(query);
            next.delete("job");
            setQuery(next, { replace: true });
          }
        }}
        onChanged={() => void load()} />}
      {approval && <ApprovalDetails id={approval} onClose={() => { query.delete("approval"); setQuery(query, { replace: true }); }} />}
    </section>
  );
}
