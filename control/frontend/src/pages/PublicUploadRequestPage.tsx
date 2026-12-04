import { useEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { Upload } from "lucide-react";
import { uploadRequestClient } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { verifyUploadSource } from "@/lib/upload-verification";
import type { IncomingBatch, IncomingLinkMetadata } from "@/lib/types";
import { JoltMark } from "@/components/brand/JoltLogo";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";

const statusLabel: Record<string, string> = {
  pending_review: "Aguardando revisão", published: "Recebido e publicado", partially_published: "Publicação parcial",
  rejected: "Envio rejeitado", publishing: "Publicação em andamento", published_file: "Publicado",
};
type Receipt = { key: string; batch?: string };
function uploadKey() {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
async function receiptStorageKey(token: string) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return "jolt-incoming:" + Array.from(new Uint8Array(hash), (value) => value.toString(16).padStart(2, "0")).join("");
}

export default function PublicUploadRequestPage() {
  const token = useLocation().hash.slice(1);
  return <UploadReceiver key={token} token={token} />;
}

function UploadReceiver({ token }: { token: string }) {
  const [metadata, setMetadata] = useState<IncomingLinkMetadata | null>(null);
  const [batch, setBatch] = useState<IncomingBatch | null>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [progress, setProgress] = useState(0);
  const [stage, setStage] = useState("");
  const storeKey = useRef("");
  const receipt = useRef<Receipt | null>(null);
  const inFlight = useRef<AbortController | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        if (!/^[a-zA-Z0-9_-]{43}$/.test(token)) throw new Error("Link de envio inválido.");
        const info = await uploadRequestClient(token).metadata();
        if (!active) return;
        setMetadata(info);
        if (crypto.subtle) {
          storeKey.current = await receiptStorageKey(token);
          try { receipt.current = JSON.parse(sessionStorage.getItem(storeKey.current) || "null"); } catch { receipt.current = null; }
        }
        const saved = receipt.current;
        if (saved?.batch) {
          const recovered = await uploadRequestClient(token, saved.key).batch(saved.batch);
          if (active) setBatch(recovered);
        }
      } catch (failure) {
        if (active) setError((failure as Error).message);
      }
    }
    void load();
    return () => { active = false; inFlight.current?.abort(); };
  }, [token]);

  function saveReceipt(value: Receipt) {
    receipt.current = value;
    try { if (storeKey.current) sessionStorage.setItem(storeKey.current, JSON.stringify(value)); } catch { /* Current session can still finish. */ }
  }

  async function send() {
    const controller = new AbortController();
    inFlight.current = controller;
    setBusy(true);
    setError("");
    setProgress(0);
    try {
      const saved = receipt.current || { key: uploadKey() };
      saveReceipt(saved);
      const client = uploadRequestClient(token, saved.key);
      let current = batch;
      if (!current || current.state === "uploading") {
        setStage("Abrindo lote");
        current = await client.reserve(files.map(({ name, size }) => ({ name, size })), controller.signal);
        saveReceipt({ ...saved, batch: current.id });
        setBatch(current);
        const total = current.files.reduce((sum, item) => sum + item.size, 0);
        let sent = 0;
        if (current.state === "uploading") {
          for (const item of current.files) {
            const file = files.find((candidate) => candidate.name === item.name && candidate.size === item.size);
            if (!file) throw new Error("Selecione os arquivos originais para retomar o envio.");
            const session = await client.open(current.id, item.id, controller.signal);
            let offset = session.offset;
            if (session.chunk_size < 1 || offset < 0 || offset > file.size) throw new Error("O node retornou uma sessão inválida.");
            if (offset > 0) {
              setStage(`Verificando ${file.name}`);
              await verifyUploadSource(file, { size: item.size, offset }, (after) => client.verify(current!.id, item.id, after, controller.signal), controller.signal);
            }
            setStage(file.name);
            sent += offset;
            while (offset < file.size) {
              const end = Math.min(offset + session.chunk_size, file.size);
              await client.append(current.id, item.id, file.slice(offset, end), `bytes ${offset}-${end - 1}/${file.size}`, controller.signal);
              sent += end - offset;
              offset = end;
              setProgress(total ? 100 * sent / total : 100);
            }
          }
        }
      }
      setStage("Finalizando lote");
      const result = await client.submit(current.id, controller.signal);
      setBatch(result);
      setProgress(100);
    } catch (failure) {
      if (!controller.signal.aborted) setError((failure as Error).message);
    } finally {
      setBusy(false);
      setStage("");
    }
  }

  const canSend = !batch || batch.state === "uploading";
  return (
    <main className="mx-auto grid min-h-[100dvh] max-w-lg content-center gap-6 p-6">
      <div className="flex items-center gap-3"><JoltMark className="size-9" /><span className="text-lg font-semibold">Jolt</span></div>
      <Card className="grid gap-4 p-5">
        <h1 className="text-2xl font-semibold">{metadata?.label || "Enviar arquivos"}</h1>
        {!metadata && !error && <p role="status" className="text-sm text-muted-foreground">Verificando link…</p>}
        {metadata && <p className="text-sm text-muted-foreground">Até {metadata.max_files} arquivo(s) e {formatBytes(metadata.max_bytes)} por link. {metadata.review ? "O responsável revisa o lote antes da publicação." : "Os arquivos são publicados após a verificação."}</p>}
        {canSend && metadata && <>
          <label className="grid gap-2 text-sm">Arquivos
            <Input type="file" multiple disabled={busy} onChange={(event) => setFiles(Array.from(event.target.files || []))} />
          </label>
          {batch && <p className="text-sm text-muted-foreground">Selecione os arquivos originais para retomar o lote.</p>}
        </>}
        {busy && <div aria-live="polite" className="grid gap-2"><span className="break-all text-sm">{stage}</span><Progress value={progress} /></div>}
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        {batch && !canSend && <>
          <h2 className="font-medium">{statusLabel[batch.state] || batch.state}</h2>
          <ul className="divide-y text-sm">{batch.files.map((item) => <li className="break-all py-2" key={item.id}>{item.name} · {formatBytes(item.size)}{item.state === "rejected" ? " · recusado" : ""}</li>)}</ul>
        </>}
        <div className="flex flex-wrap gap-2">
          {metadata && (canSend || batch?.state === "publishing") && <Button disabled={busy || (canSend && files.length === 0)} onClick={() => void send()}>
            <Upload /> {batch?.state === "publishing" ? "Concluir publicação" : batch ? "Retomar envio" : "Enviar arquivos"}
          </Button>}
          {busy && <Button variant="outline" onClick={() => inFlight.current?.abort()}>Pausar</Button>}
          {batch && !canSend && !busy && <Button variant="outline" onClick={() => {
            if (receipt.current) void uploadRequestClient(token, receipt.current.key).batch(batch.id).then(setBatch).catch((failure) => setError(failure.message));
          }}>Atualizar estado</Button>}
        </div>
      </Card>
    </main>
  );
}
