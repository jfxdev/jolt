import { useEffect, useRef } from "react";
import { api } from "@/lib/api";
import type { Job } from "@/lib/types";

/**
 * Subscribes to the node's Server-Sent job stream while `enabled`. Each "job"
 * event upserts into the jobs list, which is re-sorted by created_at (desc) and
 * capped at 100 — mirroring openJobEvents() in the original Vue app. The
 * EventSource is closed on unmount or when the node changes. `onLive`, when
 * given, hears whether the stream is currently connected.
 */
export function useJobEvents(
  nodeId: string | undefined,
  enabled: boolean,
  setJobs: (updater: (previous: Job[]) => Job[]) => void,
  onLive?: (live: boolean) => void,
) {
  const live = useRef(onLive);
  useEffect(() => {
    live.current = onLive;
  });
  useEffect(() => {
    if (!nodeId || !enabled) return;
    const source = new EventSource(api.jobEventsURL(nodeId), {
      withCredentials: true,
    });
    // An error is either a reconnect in progress or, on a refusal, the end of
    // the stream; both leave the caller without live updates until it reopens.
    const onOpen = () => live.current?.(true);
    const onError = () => live.current?.(false);
    source.addEventListener("open", onOpen);
    source.addEventListener("error", onError);
    const onJob = (message: MessageEvent) => {
      try {
        const payload = JSON.parse(message.data);
        const job: Job | undefined = payload.job;
        if (!job?.job_id) return;
        setJobs((previous) => {
          const index = previous.findIndex(
            (item) => item.job_id === job.job_id,
          );
          const next =
            index >= 0
              ? previous.map((item, i) => (i === index ? job : item))
              : [job, ...previous];
          return [...next]
            .sort((left, right) =>
              String(right.created_at).localeCompare(String(left.created_at)),
            )
            .slice(0, 100);
        });
      } catch {
        // A malformed event is ignored; EventSource resumes with the next id.
      }
    };
    source.addEventListener("job", onJob);
    return () => {
      source.removeEventListener("job", onJob);
      source.removeEventListener("open", onOpen);
      source.removeEventListener("error", onError);
      source.close();
      live.current?.(false);
    };
  }, [nodeId, enabled, setJobs]);
}
