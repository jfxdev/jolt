import type { CSSProperties } from "react";
import { Outlet } from "react-router-dom";
import { FeatureDiscoveryError, FeaturesProvider } from "@/context/FeaturesContext";
import { FolderShortcutsProvider } from "@/context/FolderShortcutsContext";
import { TransferTrackerProvider } from "@/context/TransferTrackerContext";
import { TransferTracker } from "@/components/transfers/TransferTracker";
import { AppSidebar } from "./AppSidebar";
import { SiteHeader } from "./SiteHeader";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";

export function AppShell() {
  return (
    <FeaturesProvider>
    <FolderShortcutsProvider>
    <TransferTrackerProvider>
    <SidebarProvider
      style={{ "--sidebar-width": "17rem" } as CSSProperties}
    >
      <AppSidebar />
      <SidebarInset>
        <SiteHeader />
        <div className="flex flex-1 flex-col overflow-x-hidden p-4 md:p-6 lg:p-8">
          <FeatureDiscoveryError />
          <Outlet />
        </div>
      </SidebarInset>
      <TransferTracker />
    </SidebarProvider>
    </TransferTrackerProvider>
    </FolderShortcutsProvider>
    </FeaturesProvider>
  );
}
