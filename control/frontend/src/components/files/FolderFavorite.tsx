import { useState } from "react";
import { Star } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { FolderLocation } from "@/lib/types";
import { sameFolder, useFolderShortcuts } from "@/context/FolderShortcutsContext";
import { useApiError } from "@/hooks/useApiError";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";

export function FolderFavorite({ folder, fallback }: { folder: FolderLocation; fallback: string }) {
  const { items, refresh, setLabel: updateShortcutLabel } = useFolderShortcuts();
  const existing = items.find((item) => item.label && sameFolder(item, folder));
  const [open, setOpen] = useState(false);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const labelTooLong = Array.from(label.trim()).length > 160;
  const handleError = useApiError();
  async function update(remove = false) {
    setBusy(true);
    try {
      if (remove) await api.unpinFolder(folder);
      else await api.putFolderShortcut(folder, { label });
      updateShortcutLabel(folder, remove ? "" : label.trim());
      setOpen(false);
      void refresh().catch(() => toast.error("Favorito atualizado. Não foi possível recarregar os atalhos."));
    } catch (error) {
      handleError(error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Popover open={open} onOpenChange={(next) => {
      if (next) setLabel(existing?.label || folder.path.split("/").at(-1) || fallback);
      setOpen(next);
    }}>
      <PopoverTrigger render={<Button variant="outline" size="icon-sm" aria-label="Favorito da pasta" />}>
        <Star className={existing ? "fill-current" : ""} />
      </PopoverTrigger>
      <PopoverContent align="end">
        <form className="grid gap-3" onSubmit={(event) => { event.preventDefault(); void update(); }}>
          <label className="grid gap-1.5 text-sm">Nome na barra lateral
            <Input value={label} onChange={(event) => setLabel(event.target.value)} required aria-invalid={labelTooLong} />
          </label>
          {labelTooLong && <p role="alert" className="text-sm text-destructive">Use até 160 caracteres no nome do favorito.</p>}
          <div className="flex justify-end gap-2">
            {existing && <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => void update(true)}>Remover</Button>}
            <Button type="submit" size="sm" disabled={busy || !label.trim() || labelTooLong}>Salvar</Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}
