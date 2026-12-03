import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { safeDisplayName } from "@/lib/display-name";
import { joinPath } from "@/lib/paths";
import type { ComparisonRow, FileEntry, FolderLocation } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";

const labels: Record<string, string> = {
  left_only: "Só na origem", right_only: "Só no destino", different_type: "Tipos diferentes",
  different: "Tamanho ou data diferente", directory: "Pasta nos dois lados",
  same_metadata: "Mesmo tamanho e data", same_checksum: "Mesmo SHA-256",
  different_checksum: "SHA-256 diferente", inconclusive: "Cobertura parcial",
  checksum_unavailable: "Checksum indisponível",
};

export function FolderComparison({ left, right, onClose, onCopy }: {
  left: FolderLocation;
  right: FolderLocation;
  onClose: () => void;
  onCopy?: (entries: FileEntry[]) => void;
}) {
  const [items, setItems] = useState<ComparisonRow[]>([]);
  const [partial, setPartial] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);
  const [selected, setSelected] = useState<string[]>([]);
  const [checksums, setChecksums] = useState<string[]>([]);
  const [onlyDifferences, setOnlyDifferences] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    setBusy(true);
    setError("");
    void api.compareFolders(left, right, checksums, controller.signal).then((answer) => {
      setItems(answer.items);
      setPartial(answer.left.state !== "ok" || answer.right.state !== "ok" || answer.left.truncated || answer.right.truncated);
    }).catch((failure: Error) => {
      if (!controller.signal.aborted) setError(failure.message);
    }).finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [left, right, checksums]);

  const matching = items.filter((row) => selected.includes(row.path));
  const verifiable = matching.filter((row) => row.left?.type === "file" && row.right?.type === "file");
  const copyable = matching.flatMap((row) => row.left ? [{ ...row.left, path: joinPath(left.path, row.path) }] : []);

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[85dvh] overflow-auto sm:max-w-3xl">
        <DialogHeader><DialogTitle>Comparação de pastas</DialogTitle></DialogHeader>
        {partial && <p role="status" className="text-sm text-warning">A comparação tem cobertura parcial. Alguns caminhos não puderam ser verificados.</p>}
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" disabled={busy || !verifiable.length || verifiable.length > 8} onClick={() => setChecksums(verifiable.map((row) => row.path))}>Verificar SHA-256</Button>
          {onCopy && <Button size="sm" disabled={busy || !copyable.length} onClick={() => onCopy(copyable)}>Copiar seleção</Button>}
          <label className="ml-auto flex items-center gap-2 text-sm"><input type="checkbox" checked={onlyDifferences} onChange={(event) => setOnlyDifferences(event.target.checked)} /> Só diferenças</label>
        </div>
        {busy && <p role="status" className="text-sm text-muted-foreground">Comparando pastas…</p>}
        <ul className="max-h-[55dvh] divide-y overflow-auto rounded-md border empty:hidden">
          {items.filter((row) => !onlyDifferences || selected.includes(row.path) || !["directory", "same_metadata", "same_checksum"].includes(row.state)).map((row) => (
            <li key={row.path} className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-1 p-2 sm:grid-cols-[auto_1fr_auto]">
              <input type="checkbox" aria-label={`Selecionar ${safeDisplayName(row.path)}`} checked={selected.includes(row.path)}
                onChange={(event) => setSelected((old) => event.target.checked ? [...old, row.path] : old.filter((path) => path !== row.path))} />
              <span className="break-all text-sm">{safeDisplayName(row.path)}</span>
              <span className="col-start-2 text-xs text-muted-foreground sm:col-start-3">{labels[row.state] || row.state}</span>
            </li>
          ))}
        </ul>
        {!busy && !error && items.every((row) => onlyDifferences && ["directory", "same_metadata", "same_checksum"].includes(row.state)) &&
          <p className="text-sm text-muted-foreground">Nenhuma diferença no escopo comparado.</p>}
      </DialogContent>
    </Dialog>
  );
}
