import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import type { FolderLocation, FolderShortcut } from "@/lib/types";

export function sameFolder(left: FolderLocation, right: FolderLocation) {
  return left.node_id === right.node_id && left.mount_id === right.mount_id && left.path === right.path;
}

type FolderShortcutsValue = {
  items: FolderShortcut[];
  refresh: () => Promise<void>;
  visit: (folder: FolderLocation) => void;
};

const FolderShortcutsContext = createContext<FolderShortcutsValue>({
  items: [],
  refresh: async () => {},
  visit: () => {},
});

export function FolderShortcutsProvider({ children }: {children: ReactNode}) {
  const [items, setItems] = useState<FolderShortcut[]>([]);
  const sequence = useRef(0);
  const lastVisit = useRef<FolderLocation | null>(null);
  const refresh = useCallback(async () => {
    const request = ++sequence.current;
    const answer = await api.folderShortcuts().catch(() => null);
    if (request === sequence.current) setItems(answer?.items || []);
  }, []);
  useEffect(() => {
    void refresh();
    return () => { sequence.current++; };
  }, [refresh]);
  const visit = useCallback((folder: FolderLocation) => {
    if (lastVisit.current && sameFolder(lastVisit.current, folder)) return;
    lastVisit.current = folder;
    void api.putFolderShortcut(folder, { visit: true }).then(refresh).catch(() => {
      if (lastVisit.current === folder) lastVisit.current = null;
    });
  }, [refresh]);
  return <FolderShortcutsContext.Provider value={{items, refresh, visit}}>{children}</FolderShortcutsContext.Provider>;
}

export function useFolderShortcuts() {
  return useContext(FolderShortcutsContext);
}
