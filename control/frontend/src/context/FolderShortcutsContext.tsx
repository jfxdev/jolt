import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import type { FolderLocation, FolderShortcut } from "@/lib/types";

export function sameFolder(left: FolderLocation, right: FolderLocation) {
  return left.node_id === right.node_id && left.mount_id === right.mount_id && left.path === right.path;
}

type FolderShortcutsValue = {
  items: FolderShortcut[];
  refresh: () => Promise<void>;
  setLabel: (folder: FolderLocation, label: string) => void;
  visit: (folder: FolderLocation) => void;
};

const FolderShortcutsContext = createContext<FolderShortcutsValue>({
  items: [],
  refresh: async () => {},
  setLabel: () => {},
  visit: () => {},
});

export function FolderShortcutsProvider({ children }: {children: ReactNode}) {
  const [items, setItems] = useState<FolderShortcut[]>([]);
  const sequence = useRef(0);
  const lastVisit = useRef<FolderLocation | null>(null);
  const refresh = useCallback(async () => {
    const request = ++sequence.current;
    const answer = await api.folderShortcuts();
    if (request === sequence.current) setItems(answer.items);
  }, []);
  useEffect(() => {
    void refresh().catch(() => {});
    return () => { sequence.current++; };
  }, [refresh]);
  const visit = useCallback((folder: FolderLocation) => {
    if (lastVisit.current && sameFolder(lastVisit.current, folder)) return;
    lastVisit.current = folder;
    void api.putFolderShortcut(folder, { visit: true }).then(refresh).catch(() => {
      if (lastVisit.current === folder) lastVisit.current = null;
    });
  }, [refresh]);
  const setLabel = useCallback((folder: FolderLocation, label: string) => {
    sequence.current++;
    setItems((current) => {
      const existing = current.find((item) => sameFolder(item, folder));
      if (!existing) return label ? [...current, { ...folder, label }] : current;
      return current.flatMap((item) => item === existing
        ? (label || item.visited_at ? [{ ...item, label }] : [])
        : [item]);
    });
  }, []);
  return <FolderShortcutsContext.Provider value={{items, refresh, setLabel, visit}}>{children}</FolderShortcutsContext.Provider>;
}

export function useFolderShortcuts() {
  return useContext(FolderShortcutsContext);
}
