import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export interface TrackedTransfer {
  // The job lives on the destination node: it pulls the bytes from the source.
  nodeId: string;
  jobId: string;
  operation: "copy" | "move";
  label: string;
  sourceName: string;
}

interface TransferTracker {
  transfers: TrackedTransfer[];
  open: boolean;
  collapsed: boolean;
  track: (transfer: TrackedTransfer) => void;
  remove: (transfer: TrackedTransfer) => void;
  setCollapsed: (collapsed: boolean) => void;
  close: () => void;
}

const TransferTrackerContext = createContext<TransferTracker | null>(null);

const same = (left: TrackedTransfer, right: TrackedTransfer) =>
  left.nodeId === right.nodeId && left.jobId === right.jobId;

/**
 * Keeps the transfers requested in this session so their progress stays
 * visible beside any page, without opening the jobs page.
 */
export function TransferTrackerProvider({ children }: { children: ReactNode }) {
  const [transfers, setTransfers] = useState<TrackedTransfer[]>([]);
  const [open, setOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);

  const track = useCallback((transfer: TrackedTransfer) => {
    setTransfers((previous) => [transfer, ...previous.filter((item) => !same(item, transfer))]);
    setOpen(true);
    setCollapsed(false);
  }, []);

  const remove = useCallback((transfer: TrackedTransfer) => {
    setTransfers((previous) => previous.filter((item) => !same(item, transfer)));
  }, []);

  // Closing forgets the list: the jobs page still has every job.
  const close = useCallback(() => {
    setOpen(false);
    setTransfers([]);
  }, []);

  // The panel hides itself once its last transfer is dismissed.
  const visible = open && transfers.length > 0;
  const value = useMemo(
    () => ({ transfers, open: visible, collapsed, track, remove, setCollapsed, close }),
    [transfers, visible, collapsed, track, remove, close],
  );
  return <TransferTrackerContext.Provider value={value}>{children}</TransferTrackerContext.Provider>;
}

export function useTransferTracker() {
  const context = useContext(TransferTrackerContext);
  if (!context) throw new Error("useTransferTracker must be used inside TransferTrackerProvider");
  return context;
}
