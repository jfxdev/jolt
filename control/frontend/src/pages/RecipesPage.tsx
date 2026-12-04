import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Link } from "react-router-dom";
import { api } from "@/lib/api";
import type { TransferPlan, TransferRecipe } from "@/lib/types";
import { useNodes } from "@/context/NodesContext";
import { useConfirm } from "@/context/ConfirmProvider";
import { useApiError } from "@/hooks/useApiError";
import { asPendingApproval, pendingToast } from "@/lib/approvals";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle} from "@/components/ui/dialog";
import { SchedulesPanel } from "@/components/files/SchedulesPanel";
import { TransferDestinationPreview } from "@/components/files/TransferDestinationPreview";

export default function RecipesPage() {
  const { nodes } = useNodes();
  const handleError = useApiError();
  const confirm = useConfirm();
  const [items, setItems] = useState<TransferRecipe[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [preview, setPreview] = useState<{ recipe: TransferRecipe; plan: TransferPlan } | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    void api.transferRecipes().then((response) => {
      if (active) { setItems(response.items); setLoaded(true); }
    }).catch((error) => { if (active) handleError(error); });
    return () => { active = false; };
  }, [handleError]);

  async function execute(recipe: TransferRecipe) {
    setBusy(true);
    try {
      if (preview?.recipe.id === recipe.id) {
        const result = await api.createTransfer(recipe.destination_node_id, recipe.transfer);
        const pending = asPendingApproval(result);
        if (pending) toast.info(pendingToast(pending));
        else toast.success("Cópia adicionada à fila.");
        setPreview(null);
      } else {
        const response = await api.planTransfer(recipe.destination_node_id, recipe.transfer);
        setPreview({ recipe, plan: response.plan });
      }
    } catch (error) { handleError(error); }
    finally { setBusy(false); }
  }

  async function remove(recipe: TransferRecipe) {
    const approved = await confirm({ title: "Excluir receita?", description: recipe.label });
    if (!approved) return;
    try {
      await api.deleteTransferRecipe(recipe.id);
      setItems((previous) => previous.filter((item) => item.id !== recipe.id));
    } catch (error) { handleError(error); }
  }

  const nodeName = (id: string) => nodes.find((node) => node.node_id === id)?.name || id;

  return (
    <section className="grid gap-4">
      <div className="flex items-center justify-between gap-3"><h1 className="text-xl font-semibold">Receitas e agendas</h1><Button render={<Link to="/jobs" />} variant="outline" size="sm">Abrir jobs</Button></div>
      {loaded && items.length === 0 && <p className="text-sm text-muted-foreground">Salve uma receita na prévia de uma cópia entre nodes.</p>}
      {items.map((recipe) => (
        <Card key={recipe.id} className="flex flex-wrap items-center justify-between gap-3 p-4">
          <div className="grid min-w-0 gap-1">
            <h2 className="font-medium">{recipe.label}</h2>
            <p className="break-all text-sm text-muted-foreground">{nodeName(recipe.transfer.source.node_id)} → {nodeName(recipe.destination_node_id)} · {recipe.transfer.destination.path || "/"}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void remove(recipe)}>Excluir</Button>
            <Button size="sm" disabled={busy} onClick={() => void execute(recipe)}>Executar novamente</Button>
          </div>
        </Card>
      ))}
      <SchedulesPanel recipes={items} />
      {preview && (
        <Dialog open onOpenChange={(open) => { if (!open && !busy) setPreview(null); }}>
          <DialogContent className="max-h-[85dvh] overflow-auto sm:max-w-2xl">
            <DialogHeader><DialogTitle>{preview.recipe.label}</DialogTitle></DialogHeader>
            <TransferDestinationPreview entries={preview.recipe.transfer.source.paths.map((path) => ({ path, name: path.split("/").at(-1) || "/", type: "file" }))} destinationPath={preview.recipe.transfer.destination.path} operation="copy" plan={preview.plan} />
            <DialogFooter><Button disabled={busy} onClick={() => void execute(preview.recipe)}>Confirmar cópia</Button></DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </section>
  );
}
