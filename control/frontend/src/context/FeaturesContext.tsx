import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import type { BuildInfo } from "@/lib/types";

const FeaturesContext = createContext<BuildInfo | null>(null);

export function FeaturesProvider({ children }: { children: ReactNode }) {
  const [build, setBuild] = useState<BuildInfo | null>(null);
  useEffect(() => {
    let active = true;
    void api.about().then((value) => { if (active) setBuild(value); }).catch(() => {});
    return () => { active = false; };
  }, []);
  return <FeaturesContext.Provider value={build}>{children}</FeaturesContext.Provider>;
}

export function useBuildInfo() {
  return useContext(FeaturesContext);
}
