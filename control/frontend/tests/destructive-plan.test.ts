import assert from "node:assert/strict";
import { test } from "node:test";
import { bulkRemoveDescription, destructivePlanDescription, planRequired, planUnavailable, type DestructivePlan } from "../src/lib/destructive-plan.ts";

const base: DestructivePlan = {
  plan_id: "plan_1",
  token: "t",
  expires_at: "2026-11-05T12:00:00Z",
  operation: "delete",
  mount_id: "files",
  source_path: "tree",
  files: 2,
  directories: 3,
  bytes: 2048,
};

test("a delete plan states what is removed and that a change cancels it", () => {
  const text = destructivePlanDescription(base);
  assert.match(text, /2 arquivos em 3 pastas \(2\.0 KB\)/);
  assert.match(text, /removidos permanentemente/);
  assert.match(text, /nada é alterado/);
  assert.doesNotMatch(text, /substituído/);
});

test("singular counts and a replaced destination are spelled out", () => {
  const move = destructivePlanDescription({ ...base, operation: "move", files: 1, directories: 1, bytes: 10, destination_exists: true, destination_files: 4, destination_bytes: 1024 });
  assert.match(move, /1 arquivo em 1 pasta/);
  assert.match(move, /movidos/);
  assert.match(move, /destino existente, com 4 arquivos \(1\.0 KB\), será substituído/);
});

test("only the exact error codes select a fallback or a plan", () => {
  assert.equal(planUnavailable({ code: "resource_not_found", status: 404 }), true);
  assert.equal(planUnavailable({ code: "not_found", status: 404 }), false);
  assert.equal(planUnavailable({ code: "resource_not_found", status: 500 }), false);
  assert.equal(planUnavailable(undefined), false);
  assert.equal(planRequired({ code: "plan_required" }), true);
  assert.equal(planRequired({ code: "conflict" }), false);
});

import { omittedSourcesNotice } from "../src/lib/transfer-preview.ts";

test("a preview that left entries out says so, by count only", () => {
  const plan = { files_total: 2, bytes_total: 10, copy_count: 2, conflict_count: 0 };
  assert.equal(omittedSourcesNotice(null), "");
  assert.equal(omittedSourcesNotice(plan), "");
  assert.equal(omittedSourcesNotice({ ...plan, sources_omitted: 0 }), "");
  assert.equal(omittedSourcesNotice({ ...plan, sources_omitted: 1 }), "1 entrada da origem não está acessível para você e não será copiada.");
  assert.equal(omittedSourcesNotice({ ...plan, sources_omitted: 3 }), "3 entradas da origem não estão acessíveis para você e não serão copiadas.");
  assert.equal(omittedSourcesNotice({ ...plan, sources_omitted: -2 }), "");
});

import { moveNotice, withMovePlan } from "../src/lib/transfer-preview.ts";

test("a move is created only with the confirmation of its preview", () => {
  const request = { operation: "move" as const, source: { node_id: "a", mount_id: "m", paths: ["x"] }, destination: { mount_id: "n", path: "" } };
  const plan = { files_total: 1, bytes_total: 1, copy_count: 1, conflict_count: 0, move_plan: { plan_id: "plan_1", token: "t", expires_at: "2099-01-01T00:00:00Z" } };
  assert.deepEqual(withMovePlan(request, plan)?.move_plan, { plan_id: "plan_1", token: "t" });
  assert.equal(withMovePlan(request, null), null);
  assert.equal(withMovePlan(request, { ...plan, move_plan: undefined }), null);
  const copy = { ...request, operation: "copy" as const };
  assert.deepEqual(withMovePlan(copy, null), copy);
  assert.equal(withMovePlan(copy, plan)?.move_plan, undefined);
  assert.match(moveNotice("move", plan), /apagados/);
  assert.equal(moveNotice("copy", plan), "");
  assert.equal(moveNotice("move", null), "");
});

test("a multi-item delete names the entries and sums folders and loose files", () => {
  const text = bulkRemoveDescription({
    names: ["tree", "fotos", "a.txt", "b.txt", "c.txt", "d.txt"],
    plans: [base, { ...base, plan_id: "plan_2", files: 1, directories: 1, bytes: 1024 }],
    direct: [{ type: "file", size: 512 }, { type: "file", size: 512 }, { type: "file", size: 1024 }],
    pending: 0,
  });
  assert.match(text, /removidos permanentemente 5 itens/);
  assert.match(text, /tree, fotos, a\.txt, b\.txt, c\.txt e mais 1\./);
  assert.match(text, /As pastas somam 3 arquivos em 4 pastas \(3\.0 KB\)/);
  assert.match(text, /Os 3 arquivos avulsos somam 2\.0 KB/);
  assert.match(text, /mudar antes da execução não é removida/);
  assert.doesNotMatch(text, /aprovação|sem contagem/);
});

test("a multi-item delete to the trash keeps one item singular and warns that approvals stay filed", () => {
  const text = bulkRemoveDescription({ names: ["nota.txt"], plans: [], direct: [{ type: "file", size: 7 }], pending: 1 }, 7);
  assert.match(text, /Será movido para a lixeira 1 item, que poderá ser restaurado por 7 dias/);
  assert.match(text, /O arquivo avulso tem 7 B/);
  assert.match(text, /1 pasta aguarda aprovação de uma pessoa e não entra nesta remoção; o pedido já foi enviado e cancelar aqui não o retira/);
  assert.doesNotMatch(text, /somam|mudar antes/);
});

test("folders removed without a plan are called out as removed with their content", () => {
  const text = bulkRemoveDescription({ names: ["a", "b"], plans: [], direct: [{ type: "directory" }, { type: "directory" }], pending: 2 });
  assert.match(text, /2 pastas serão removidas com todo o conteúdo, sem contagem prévia/);
  assert.match(text, /2 pastas aguardam aprovação .* os pedidos já foram enviados e cancelar aqui não os retira/);
  assert.doesNotMatch(text, /avulso/);
});
