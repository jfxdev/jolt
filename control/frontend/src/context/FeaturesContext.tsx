import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import type { BuildInfo } from "@/lib/types";

const FeaturesContext = createContext({ build: null as BuildInfo | null, failed: false, retry: () => {} });

export function FeaturesProvider({ children }: { children: ReactNode }) {
  const [build, setBuild] = useState<BuildInfo | null>(null);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let active = true;
    void api.about().then((value) => { if (active) setBuild(value); }).catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [attempt]);
  const retry = () => {
    setFailed(false);
    setAttempt((value) => value + 1);
  };
  return <FeaturesContext.Provider value={{ build, failed, retry }}>{children}</FeaturesContext.Provider>;
}

export function useBuildInfo() {
  return useContext(FeaturesContext).build;
}

type Feature = keyof NonNullable<BuildInfo["features"]>;

// Whether an optional feature is on: undefined while the answer is pending,
// false when discovery failed, so nothing calls a route the server may refuse.
export function useFeature(name: Feature): boolean | undefined {
  const { build, failed } = useContext(FeaturesContext);
  if (build) return build.features?.[name] === true;
  return failed ? false : undefined;
}

export function FeatureDiscoveryError() {
  const { failed, retry } = useContext(FeaturesContext);
  if (!failed) return null;
  return (
    <div role="alert" className="mb-3 flex flex-wrap items-center gap-2 text-sm text-destructive">
      Não foi possível consultar os recursos disponíveis.
      <button type="button" className="underline" onClick={retry}>Tentar novamente</button>
    </div>
  );
}
