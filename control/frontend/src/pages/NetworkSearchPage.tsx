import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Search } from "lucide-react";
import { api } from "@/lib/api";
import { safeDisplayName } from "@/lib/display-name";
import { folderURL, joinPath } from "@/lib/paths";
import type { SearchScopeResult } from "@/lib/types";
import { useNodes } from "@/context/NodesContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";

const stateLabels: Record<string, string> = {
  restricted: "Acesso restrito", unavailable: "Node indisponível", not_found: "Pasta indisponível", unsupported: "Recurso indisponível",
};

export default function NetworkSearchPage() {
  const { nodes } = useNodes();
  const [params] = useSearchParams();
  const current = { node_id: params.get("node") || "", mount_id: params.get("mount") || "", path: params.get("path") || "" };
  const [scope, setScope] = useState(current.mount_id ? "folder" : "all");
  const [nodeIDs, setNodeIDs] = useState<string[]>([]);
  const [results, setResults] = useState<SearchScopeResult[] | null>(null);
  const [limited, setLimited] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  async function search(form: FormData) {
    controller.current?.abort();
    const request = new AbortController();
    controller.current = request;
    setBusy(true);
    setError("");
    setResults(null);
    const text = (key: string) => String(form.get(key) || "").trim();
    const minimum = text("minimum");
    const maximum = text("maximum");
    const maxSize = maximum ? Math.round(Number(maximum) * 1048576) : 0;
    try {
      if (maximum && maxSize < 1) throw new Error("Informe um máximo de pelo menos 1 byte ou deixe o campo vazio.");
      const answer = await api.networkSearch({
        scopes: scope === "folder" ? [current] : [],
        node_ids: scope === "nodes" ? nodeIDs : [],
        all: scope === "all",
        query: text("query"), type: text("type"), extensions: text("extensions").split(",").map((value) => value.trim()).filter(Boolean),
        min_size: minimum ? Math.round(Number(minimum) * 1048576) : 0,
        max_size: maxSize,
        modified_after: text("after") ? new Date(text("after")).toISOString() : undefined,
        modified_before: text("before") ? new Date(text("before")).toISOString() : undefined,
      }, request.signal);
      if (request.signal.aborted) return;
      setResults(answer.items);
      setLimited(answer.scope_limited);
    } catch (failure) {
      if (!request.signal.aborted) setError((failure as Error).message);
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="grid gap-4">
      <h1 className="text-xl font-semibold">Buscar arquivos</h1>
      <Card className="p-4">
        <form className="grid gap-4" onSubmit={(event) => { event.preventDefault(); void search(new FormData(event.currentTarget)); }}>
          <label className="grid gap-1 text-sm">Escopo
            <select className="rounded-md border bg-background p-2" value={scope} onChange={(event) => setScope(event.target.value)}>
              {current.mount_id && <option value="folder">Pasta atual</option>}
              <option value="nodes">Nodes selecionados</option>
              <option value="all">Todos os mounts acessíveis</option>
            </select>
          </label>
          {scope === "nodes" && <fieldset className="flex flex-wrap gap-3 text-sm"><legend className="mb-2">Nodes</legend>{nodes.map((node) => (
            <label className="flex gap-1.5" key={node.node_id}><input type="checkbox" checked={nodeIDs.includes(node.node_id)}
              onChange={(event) => setNodeIDs((current) => event.target.checked ? [...current, node.node_id] : current.filter((id) => id !== node.node_id))} />{node.name}</label>
          ))}</fieldset>}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="grid gap-1 text-sm sm:col-span-2">Nome<Input name="query" maxLength={255} /></label>
            <label className="grid gap-1 text-sm sm:col-span-2">Extensões<Input name="extensions" placeholder="pdf, mp4" /></label>
            <label className="grid gap-1 text-sm">Mínimo (MiB)<Input name="minimum" type="number" min="0" step="any" /></label>
            <label className="grid gap-1 text-sm">Máximo (MiB)<Input name="maximum" type="number" min="0" step="any" /></label>
            <label className="grid gap-1 text-sm">Modificado a partir de<Input name="after" type="datetime-local" /></label>
            <label className="grid gap-1 text-sm">Modificado até<Input name="before" type="datetime-local" /></label>
          </div>
          <div><Button type="submit" disabled={busy || (scope === "nodes" && !nodeIDs.length)}><Search /> {busy ? "Buscando…" : "Buscar"}</Button></div>
        </form>
      </Card>
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {limited && <p role="status" className="text-sm text-warning">O limite de escopos foi atingido. Selecione menos nodes.</p>}
      {results?.length === 0 && <p className="text-sm text-muted-foreground">Nenhuma pasta acessível neste escopo.</p>}
      {results?.map((result) => (
        <Card className="grid gap-2 p-4" key={JSON.stringify([result.node_id, result.mount_id, result.path])}>
          <h2 className="text-sm font-medium">{nodes.find((node) => node.node_id === result.node_id)?.name || result.node_id} {result.mount_id && `/ ${result.mount_id}`} {result.path && `/ ${result.path}`}</h2>
          <p className="text-sm text-muted-foreground">{result.state === "ok" ? `${result.entries.length} resultado(s)${result.truncated ? " · busca parcial" : ""}` : stateLabels[result.state] || result.state}</p>
          <ul className="divide-y">
            {result.entries.map((entry) => {
              const target = joinPath(result.path, entry.path);
              const folder = entry.type === "directory" ? target : target.split("/").slice(0, -1).join("/");
              return <li className="break-all py-2 text-sm" key={entry.path}>
                {entry.blocked ? <span className="text-muted-foreground">{safeDisplayName(entry.path)}</span> :
                  <Link className="text-primary hover:underline" to={folderURL({ ...result, path: folder })}>{safeDisplayName(entry.path)}</Link>}
              </li>;
            })}
          </ul>
        </Card>
      ))}
    </div>
  );
}
