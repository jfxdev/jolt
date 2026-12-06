import { formatBytes } from "./format.ts";

// What the node reports for a delete or move of a directory tree, and what the
// operator confirms before it runs.
export interface DestructivePlan {
  plan_id: string;
  token: string;
  expires_at: string;
  operation: "delete" | "move";
  mount_id: string;
  source_path: string;
  destination_path?: string;
  overwrite?: boolean;
  files: number;
  directories: number;
  bytes: number;
  destination_exists?: boolean;
  destination_files?: number;
  destination_bytes?: number;
}

function plural(count: number, singular: string, many: string): string {
  return `${count} ${count === 1 ? singular : many}`;
}

// destructivePlanDescription spells out exactly what will be lost, so the
// confirmation is about this tree and not a generic "are you sure".
export function destructivePlanDescription(plan: DestructivePlan, trashDays?: number): string {
  const tree = `${plural(plan.files, "arquivo", "arquivos")} em ${plural(plan.directories, "pasta", "pastas")} (${formatBytes(plan.bytes)})`;
  const parts =
    plan.operation === "delete"
      ? [
          trashDays
            ? `Serão movidos para a lixeira ${tree}, que poderão ser restaurados por ${plural(trashDays, "dia", "dias")}.`
            : `Serão removidos permanentemente ${tree}.`,
        ]
      : [`Serão movidos ${tree}.`];
  if (plan.operation === "move" && plan.destination_exists) {
    parts.push(
      `O destino existente, com ${plural(plan.destination_files ?? 0, "arquivo", "arquivos")} (${formatBytes(plan.destination_bytes ?? 0)}), será substituído e não poderá ser recuperado.`,
    );
  }
  parts.push("Se algo mudar nessa pasta antes da execução, a operação é cancelada e nada é alterado.");
  return parts.join(" ");
}

// bulkRemoveDescription sums a multi-item delete: which entries go, what they
// hold, and which folders wait for an approver instead.
export function bulkRemoveDescription(
  input: {
    names: string[];
    plans: DestructivePlan[];
    // Entries removed without a plan: files, and folders when plans are off.
    direct: { type: string; size?: number }[];
    pending: number;
  },
  trashDays?: number,
): string {
  const count = input.plans.length + input.direct.length;
  const one = count === 1;
  const items = plural(count, "item", "itens");
  const shown = input.names.slice(0, 5).join(", ");
  const more = input.names.length - 5;
  const parts = [
    trashDays
      ? `${one ? "Será movido" : "Serão movidos"} para a lixeira ${items}, que ${one ? "poderá ser restaurado" : "poderão ser restaurados"} por ${plural(trashDays, "dia", "dias")}.`
      : `${one ? "Será removido" : "Serão removidos"} permanentemente ${items}.`,
  ];
  if (shown) parts.push(more > 0 ? `${shown} e mais ${more}.` : `${shown}.`);
  if (input.plans.length) {
    const files = input.plans.reduce((total, plan) => total + plan.files, 0);
    const directories = input.plans.reduce((total, plan) => total + plan.directories, 0);
    const bytes = input.plans.reduce((total, plan) => total + plan.bytes, 0);
    parts.push(`${input.plans.length === 1 ? "A pasta soma" : "As pastas somam"} ${plural(files, "arquivo", "arquivos")} em ${plural(directories, "pasta", "pastas")} (${formatBytes(bytes)}).`);
  }
  const files = input.direct.filter((entry) => entry.type !== "directory");
  if (files.length) {
    const bytes = files.reduce((total, entry) => total + (entry.size || 0), 0);
    parts.push(`${files.length === 1 ? "O arquivo avulso tem" : `Os ${files.length} arquivos avulsos somam`} ${formatBytes(bytes)}.`);
  }
  const unplanned = input.direct.length - files.length;
  if (unplanned) {
    parts.push(`${plural(unplanned, "pasta será removida", "pastas serão removidas")} com todo o conteúdo, sem contagem prévia.`);
  }
  if (input.plans.length) parts.push("Uma pasta que mudar antes da execução não é removida.");
  if (input.pending) {
    parts.push(input.pending === 1
      ? "1 pasta aguarda aprovação de uma pessoa e não entra nesta remoção; o pedido já foi enviado e cancelar aqui não o retira."
      : `${input.pending} pastas aguardam aprovação de uma pessoa e não entram nesta remoção; os pedidos já foram enviados e cancelar aqui não os retira.`);
  }
  return parts.join(" ");
}

// planUnavailable is true when the Control Tower does not offer destructive
// plans (the feature is off), so the direct route still applies.
export function planUnavailable(error: { code?: string; status?: number } | null | undefined): boolean {
  return error?.code === "resource_not_found" && error?.status === 404;
}

// planRequired is true when the direct route refused a directory.
export function planRequired(error: { code?: string } | null | undefined): boolean {
  return error?.code === "plan_required";
}
