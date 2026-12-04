import { useEffect, useState } from "react";
import { ChevronUp, Folder, Columns2, Copy, MoveLeft } from "lucide-react";
import { api } from "@/lib/api";
import type { FileEntry, FolderLocation, Mount } from "@/lib/types";
import { fileEntryDisplayName } from "@/lib/display-name";
import { usePermissions } from "@/context/PermissionsContext";
import { useNodes } from "@/context/NodesContext";
import { sameFolder, useFolderShortcuts } from "@/context/FolderShortcutsContext";
import { Button } from "@/components/ui/button";

export function DestinationPanel({ folder, onChange, onCompare, source, onTransfer }: {
  folder: FolderLocation;
  onChange: (next: FolderLocation) => void;
  onCompare: () => void;
  source: FolderLocation;
  onTransfer: (entries: FileEntry[], operation: "copy" | "move", mount: Mount) => void;
}) {
  const { nodes } = useNodes();
  const { loadPermissions, hasPermission } = usePermissions();
  const { items } = useFolderShortcuts();
  const [mounts, setMounts] = useState<Mount[]>([]);
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [next, setNext] = useState("");
  const [after, setAfter] = useState("");
  const [pageAttempt, setPageAttempt] = useState(0);
  const [loadingPage, setLoadingPage] = useState(false);
  const [error, setError] = useState("");
  const [ready, setReady] = useState("");
  const [selected, setSelected] = useState<FileEntry[]>([]);
  const key = [folder.node_id, folder.mount_id, folder.path].join("\0");

  useEffect(() => {
    let active = true;
    setMounts([]);
    if (folder.node_id) {
      void api.mounts(folder.node_id).then((response) => {
        if (active) setMounts(response.items.filter((item) => item.enabled));
      }).catch(() => { if (active) setError("Não foi possível carregar os mounts."); });
    }
    return () => { active = false; };
  }, [folder.node_id]);

  const scope = folder.mount_id ? `nodes/${folder.node_id}/files/mounts/${folder.mount_id}${folder.path ? "/" + folder.path : ""}` : "";
  const mount = mounts.find((item) => item.mount_id === folder.mount_id);
  useEffect(() => { if (scope) void loadPermissions([scope]); }, [scope, loadPermissions]);

  useEffect(() => {
    let active = true;
    if (!folder.mount_id) return;
    setLoadingPage(true);
    setError("");
    void api.files(folder.node_id, folder.mount_id, folder.path, after).then((result) => {
      if (!active) return;
      setEntries((previous) => after ? [...previous, ...result.items] : result.items);
      setNext(result.next_after || "");
      setReady(key);
    }).catch(() => {
      if (active) setError("Não foi possível abrir a pasta de destino.");
    }).finally(() => {
      if (active) setLoadingPage(false);
    });
    return () => { active = false; };
  }, [folder.node_id, folder.mount_id, folder.path, after, key, pageAttempt]);

  function change(nextFolder: FolderLocation) {
    if (sameFolder(folder, nextFolder)) return;
    setAfter("");
    setSelected([]);
    setReady("");
    setError("");
    setLoadingPage(false);
    onChange(nextFolder);
  }

  return (
    <section className="grid min-w-0 content-start gap-3 rounded-lg border p-3" aria-label="Pasta de destino">
      <h2 className="font-medium">Destino</h2>
      <div className="grid grid-cols-2 gap-2">
        <select aria-label="Node de destino" className="min-w-0 rounded-md border bg-background p-2 text-sm" value={folder.node_id}
          onChange={(event) => change({ node_id: event.target.value, mount_id: "", path: "" })}>
          <option value="">Escolher node</option>
          {nodes.map((node) => <option key={node.node_id} value={node.node_id}>{node.name}</option>)}
        </select>
        <select aria-label="Mount de destino" className="min-w-0 rounded-md border bg-background p-2 text-sm" value={folder.mount_id}
          onChange={(event) => change({ ...folder, mount_id: event.target.value, path: "" })}>
          <option value="">Escolher mount</option>
          {mounts.map((mount) => <option key={mount.mount_id} value={mount.mount_id}>{mount.name}</option>)}
        </select>
      </div>
      {items.length > 0 && (
        <select aria-label="Atalhos de destino" className="min-w-0 rounded-md border bg-background p-2 text-sm" value=""
          onChange={(event) => {
            const item = items[Number(event.target.value) - 1];
            if (item) change({ node_id: item.node_id, mount_id: item.mount_id, path: item.path });
          }}>
          <option value="">Favoritos e recentes</option>
          {items.map((item, index) => <option key={index} value={index + 1}>{item.label || item.path || "/"} · {nodes.find((node) => node.node_id === item.node_id)?.name || item.node_id}</option>)}
        </select>
      )}
      {folder.mount_id && (
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="icon-sm" aria-label="Pasta superior" disabled={!folder.path}
            onClick={() => change({ ...folder, path: folder.path.split("/").slice(0, -1).join("/") })}><ChevronUp /></Button>
          <span className="min-w-0 flex-1 break-all text-sm">{folder.path || "/"}</span>
          <Button variant="outline" size="sm" disabled={ready !== key || !!error} onClick={onCompare}><Columns2 /> Comparar pastas</Button>
        </div>
      )}
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      {ready === key && (
        <>
          {mount && selected.length > 0 && <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => onTransfer(selected, "copy", mount)}><Copy /> Copiar para a origem</Button>
            {mount.mode === "read_write" && hasPermission(scope, "delete") && <Button size="sm" variant="outline" onClick={() => onTransfer(selected, "move", mount)}><MoveLeft /> Mover para a origem</Button>}
          </div>}
          <ul className="max-h-96 overflow-auto divide-y rounded-md border empty:hidden">
            {entries.map((entry) => (
              <li key={entry.path} className="flex items-center gap-1">
                {folder.node_id !== source.node_id && hasPermission(scope, "read") && !entry.blocked && entry.type !== "symlink" && <input
                  type="checkbox" className="ml-2 shrink-0"
                  aria-label={`Selecionar ${fileEntryDisplayName(entry)} no destino`}
                  checked={selected.some((item) => item.path === entry.path)}
                  onChange={(event) => setSelected((current) => event.target.checked ? [...current, entry] : current.filter((item) => item.path !== entry.path))} />}
                {entry.type === "directory" && !entry.blocked ? (
                  <button className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-muted"
                    onClick={() => change({ ...folder, path: entry.path })}><Folder className="size-4 shrink-0" />{fileEntryDisplayName(entry)}</button>
                ) : <span className="block break-all px-3 py-2 text-sm text-muted-foreground">{fileEntryDisplayName(entry)}</span>}
              </li>
            ))}
          </ul>
          {entries.length === 0 && <p className="text-sm text-muted-foreground">Pasta vazia.</p>}
          {next && <Button variant="outline" size="sm" disabled={loadingPage} onClick={() => {
            setAfter(next);
            setPageAttempt((attempt) => attempt + 1);
          }}>Carregar mais</Button>}
        </>
      )}
    </section>
  );
}
