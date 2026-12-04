import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Copy, Inbox, Link2 } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { formatBytes, formatDate } from "@/lib/format";
import { folderURL } from "@/lib/paths";
import type { IncomingBatch, IncomingLink } from "@/lib/types";
import { useConfirm } from "@/context/ConfirmProvider";
import { useBuildInfo } from "@/context/FeaturesContext";
import { useApiError } from "@/hooks/useApiError";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const batchNames: Record<string, string> = {
  uploading: "Em envio", pending_review: "Aguardando revisão", published: "Publicado",
  partially_published: "Publicação parcial", rejected: "Rejeitado", publishing: "Publicação em andamento",
  publication_unconfirmed: "Publicação sem confirmação",
};
const fileNames: Record<string, string> = {
  reserved: "Em envio", sealed: "Recebido", published: "Publicado", rejected: "Recusado",
  publishing: "Publicação em andamento", link_inactive: "Link expirado ou revogado",
  node_removed: "Publicação sem confirmação do node",
  permission_denied: "Permissão alterada", destination_or_content_rejected: "Destino ou conteúdo recusado pelo node",
};

export default function UploadRequestsPage() {
  const build = useBuildInfo();
  const [query] = useSearchParams();
  const folder = { node_id: query.get("node") || "", mount_id: query.get("mount") || "", path: query.get("path") || "" };
  const [links, setLinks] = useState<IncomingLink[]>([]);
  const [nextOffset, setNextOffset] = useState(0);
  const linkRequest = useRef(0);
  const [opened, setOpened] = useState(query.get("request") || "");
  const [batchesByLink, setBatchesByLink] = useState<Record<string, IncomingBatch[]>>({});
  const batchRequests = useRef(new Map<string, number>());
  const [createdURL, setCreatedURL] = useState("");
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();
  const handleError = useApiError();
  const enabled = build?.features?.upload_requests === true;

  const load = useCallback(async (offset = 0) => {
    if (!enabled) return;
    const sequence = ++linkRequest.current;
    try {
      const answer = await api.uploadRequests(offset);
      if (sequence !== linkRequest.current) return;
      setLinks((current) => offset ? [...current, ...answer.items.filter((link) => !current.some((old) => old.id === link.id))] : answer.items);
      setNextOffset(answer.next_offset);
    }
    catch (error) { handleError(error); }
  }, [enabled, handleError]);

  useEffect(() => { void load(); }, [load]);

  const loadBatches = useCallback(async (id: string) => {
    const sequence = (batchRequests.current.get(id) || 0) + 1;
    batchRequests.current.set(id, sequence);
    const answer = await api.uploadBatches(id);
    if (batchRequests.current.get(id) === sequence) {
      setBatchesByLink((current) => ({ ...current, [id]: answer.items }));
    }
  }, []);

  useEffect(() => {
    if (!opened || !enabled) return;
    let active = true;
    void loadBatches(opened).catch((error) => { if (active) handleError(error); });
    return () => { active = false; };
  }, [opened, enabled, handleError, loadBatches]);

  async function create(data: FormData) {
    setBusy(true);
    try {
      const response = await api.createUploadRequest({
        ...folder, label: String(data.get("label") || ""),
        review: data.has("review"), max_bytes: Number(data.get("mib")) * 1048576,
        max_files: Number(data.get("count")), expires_in_hours: Number(data.get("hours")),
      });
      setCreatedURL(new URL(response.url, location.origin).href);
      await load();
    } catch (error) { handleError(error); }
    finally { setBusy(false); }
  }

  async function revoke(link: IncomingLink) {
    if (!await confirm({ title: "Revogar link de envio?", description: "Os arquivos pendentes serão descartados.", destructive: true })) return;
    setBusy(true);
    try { await api.revokeUploadRequest(link.id); await load(); }
    catch (error) { handleError(error); }
    finally { setBusy(false); }
  }

  async function decide(link: IncomingLink, batch: IncomingBatch, action: "approve" | "reject") {
    if (!await confirm({
      title: action === "approve" ? "Publicar os arquivos deste lote?" : "Rejeitar este lote?",
      description: action === "approve" ? "Os arquivos aceitos serão gravados na pasta de destino." : "Os envios pendentes do lote serão descartados.",
      destructive: action === "reject",
    })) return;
    setBusy(true);
    try {
      const result = await api.reviewUploadBatch(link.id, batch.id, action);
      batchRequests.current.set(link.id, (batchRequests.current.get(link.id) || 0) + 1);
      setBatchesByLink((current) => ({
        ...current, [link.id]: (current[link.id] || []).map((item) => item.id === batch.id ? result : item),
      }));
    } catch (error) {
      handleError(error);
      void loadBatches(link.id).catch(() => {});
    } finally { setBusy(false); }
  }

  return (
    <section className="grid gap-4">
      <h1 className="text-xl font-semibold">Links de envio</h1>
      {build && !enabled && <p className="text-sm text-muted-foreground">Links de envio indisponíveis nesta instalação.</p>}
      {enabled && folder.mount_id && <Card className="p-4">
        <form className="grid gap-3" onSubmit={(event) => { event.preventDefault(); void create(new FormData(event.currentTarget)); }}>
          <h2 className="font-medium">Criar link para receber arquivos</h2>
          <Link className="break-all text-sm text-primary hover:underline" to={folderURL(folder)}>{folder.node_id} / {folder.mount_id} / {folder.path}</Link>
          <label className="grid gap-1 text-sm">Nome visível ao remetente<Input name="label" maxLength={120} required /></label>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="grid gap-1 text-sm">Validade em horas<Input name="hours" type="number" min="1" max="168" defaultValue="24" required /></label>
            <label className="grid gap-1 text-sm">Limite de arquivos<Input name="count" type="number" min="1" max="100" defaultValue="20" required /></label>
            <label className="grid gap-1 text-sm">Limite total em MiB<Input name="mib" type="number" min="1" max="10240" defaultValue="1024" required /></label>
          </div>
          <label className="flex gap-2 text-sm"><input name="review" type="checkbox" defaultChecked /> Revisar antes de publicar</label>
          <div><Button type="submit" size="sm" disabled={busy}><Link2 /> Criar link</Button></div>
        </form>
        {createdURL && <div className="mt-3 flex items-end gap-2 rounded-md border p-3">
          <label className="grid flex-1 gap-1 text-sm">Link para compartilhar<Input readOnly value={createdURL} onFocus={(event) => event.currentTarget.select()} /></label>
          <Button size="icon" variant="outline" aria-label="Copiar link" onClick={() => {
            void navigator.clipboard?.writeText(createdURL).then(() => toast.success("Link copiado.")).catch(() => toast.error("Selecione o endereço para copiar."));
          }}><Copy /></Button>
        </div>}
      </Card>}
      {enabled && links.length === 0 && !folder.mount_id && <p className="text-sm text-muted-foreground">Abra uma pasta de destino e selecione Receber arquivos.</p>}
      {links.map((link) => {
        const active = !link.revoked_at && link.expires_at * 1000 > Date.now();
        const batches = batchesByLink[link.id] || [];
        return (
          <Card className="grid gap-3 p-4" key={link.id}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <h2 className="break-all font-medium">{link.label}</h2>
                <p className="break-all text-sm text-muted-foreground">{link.node_id} / {link.mount_id} / {link.path} · {link.revoked_at ? "Revogado" : active ? `Expira em ${formatDate(new Date(link.expires_at * 1000).toISOString())}` : "Expirado"}</p>
              </div>
              <div className="flex gap-2">
                <Button variant="outline" size="sm" onClick={() => setOpened(opened === link.id ? "" : link.id)}><Inbox /> Lotes</Button>
                {active && <Button variant="outline" size="sm" disabled={busy} onClick={() => void revoke(link)}>Revogar</Button>}
              </div>
            </div>
            {opened === link.id && <div className="grid gap-3">
              <div><Button size="sm" variant="ghost" onClick={() => void loadBatches(link.id).catch(handleError)}>Atualizar lotes</Button></div>
              {batches.length === 0 && <p className="text-sm text-muted-foreground">Nenhum lote disponível.</p>}
              {batches.map((batch) => <div className="grid gap-2 rounded-md border p-3" key={batch.id}>
                <h3 className="text-sm font-medium">{batchNames[batch.state] || batch.state}</h3>
                <ul className="divide-y text-sm">{batch.files.map((file) => <li className="break-all py-1" key={file.id}>
                  {file.name} · {formatBytes(file.size)} · {fileNames[file.reason || file.state] || file.state}
                </li>)}</ul>
                {active && (batch.state === "pending_review" || batch.state === "publishing") && <div className="flex flex-wrap gap-2">
                  {batch.state === "pending_review" && <Button disabled={busy} variant="outline" size="sm" onClick={() => void decide(link, batch, "reject")}>Rejeitar</Button>}
                  <Button disabled={busy} size="sm" onClick={() => void decide(link, batch, "approve")}>{batch.state === "publishing" ? "Retomar publicação" : "Aprovar e publicar"}</Button>
                </div>}
              </div>)}
            </div>}
          </Card>
        );
      })}
      {nextOffset > 0 && <div><Button size="sm" variant="outline" onClick={() => void load(nextOffset)}>Carregar mais links</Button></div>}
    </section>
  );
}
