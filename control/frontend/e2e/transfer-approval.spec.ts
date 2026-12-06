import { expect, test, type Page } from "@playwright/test";

const now = "2026-11-05T12:00:00Z";
const soon = new Date(Date.now() + 4 * 60_000).toISOString();

const runningJob = { job_id: "job_9", type: "transfer_pull_directory", state: "running", destination_path: "dest/obras", bytes_completed: 1024, bytes_total: 4096, files_completed: 3, files_total: 12, updated_at: "2026-11-05T12:00:01Z" };
const completedJob = { ...runningJob, state: "completed", bytes_completed: 4096, files_completed: 12, updated_at: "2026-11-05T12:00:09Z" };

interface Options {
  createAnswer?: "pending" | "job";
  // The answer to GET job_9: the job, or an error status.
  jobAnswer?: object | number;
  // What the destination node's job stream does.
  destinationStream?: "idle" | "completes" | "refused";
}

async function fixture(page: Page, options: Options = {}) {
  const calls = { plans: 0, creates: [] as { body: any; key: string | undefined }[], jobReads: 0, controls: [] as string[], destinationStreams: 0,
    // Tests change it to move the job along.
    job: options.jobAnswer ?? runningJob as object | number };
  const nodes = ["a", "b"].map((id) => ({
    node_id: id,
    name: `Node ${id.toUpperCase()}`,
    endpoint: `http://${id}.invalid`,
    state: "online",
    last_seen_at: now,
    configuration: { source: "yaml", apply_mode: "restart", mounts_mutable: false, grants_mutable: false },
  }));
  await page.route("**/api/**", async (route) => {
    const request = route.request(),
      path = new URL(request.url()).pathname;
    const json = (data: unknown, status = 200) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(data) });
    if (path.endsWith("/auth/me"))
      return json({ user: { user_id: "operator", username: "operator", role: "operator", enabled: true } });
    if (path.endsWith("/auth/permissions")) {
      const { paths } = request.postDataJSON();
      return json({ paths: Object.fromEntries(paths.map((value: string) => [value, ["list", "read", "create", "update", "delete", "execute", "sudo"]])) });
    }
    if (path.endsWith("/about")) return json({ version: "x", commit: "unknown", build_date: "unknown", features: { typed_policies: false, approvals: true } });
    if (path === "/api/v1/control-tower/nodes") return json({ items: nodes });
    if (path.endsWith("/jobs/summary")) return json({ counts: {}, observed_at: now });
    if (path === "/api/v1/nodes/b/jobs/events") {
      calls.destinationStreams++;
      if (options.destinationStream === "refused")
        return json({ error: { code: "forbidden", message: "Sem permissão." } }, 403);
      if (options.destinationStream === "completes")
        return route.fulfill({ contentType: "text/event-stream", body: `id: 1\nevent: job\ndata: ${JSON.stringify({ job: completedJob })}\n\n` });
    }
    if (path.endsWith("/jobs/events")) return route.fulfill({ contentType: "text/event-stream", body: ": heartbeat\n\n" });
    if (path.endsWith("/jobs/job_9/pause") || path.endsWith("/jobs/job_9/cancel")) {
      calls.controls.push(path.split("/").pop()!);
      return json({ job_id: "job_9", state: "pause_requested" }, 202);
    }
    if (path.endsWith("/jobs/job_9")) {
      calls.jobReads++;
      const answer = calls.job;
      return typeof answer === "number"
        ? json({ error: { code: "node_unavailable", message: "Node de destino indisponível." } }, answer)
        : json(answer);
    }
    if (path.endsWith("/jobs")) return json({ items: [] });
    if (path.endsWith("/trust")) return json({ peers: [], connections: [], requests: [], invites: [] });
    if (path.endsWith("/mounts"))
      return json({ items: [{ mount_id: "media", name: "Arquivos", enabled: true, published: true, mode: "read_write", state: "available", readable: true, writable: true }] });
    if (path.endsWith("/transfers/targets"))
      return json({
        max_source_paths: 1000,
        targets: [{
          node_id: "b", name: "Node B", state: "online", available: true,
          mounts: [{ mount_id: "media", name: "Arquivos", root_path: "dest", conflict_policies: ["fail"], can_browse: true, available: true, state: "available" }],
        }],
      });
    if (path.endsWith("/transfers/plan")) {
      calls.plans++;
      return json({
        max_source_paths: 1000,
        plan: { files_total: 12, bytes_total: 4096, copy_count: 12, conflict_count: 0, move_plan: { plan_id: "plan1", token: "token-1", expires_at: soon } },
      });
    }
    if (path.endsWith("/transfers") && request.method() === "POST") {
      calls.creates.push({ body: request.postDataJSON(), key: request.headers()["idempotency-key"] });
      if (options.createAnswer === "pending")
        return json({ pending_operation_id: "pop_7", state: "pending_approval", expires_at: soon, operation: "move", files: 12, bytes: 4096 }, 202);
      return json({ job_id: "job_9", type: "copy_remote", state: "queued" }, 202);
    }
    if (path.endsWith("/files"))
      return json({ items: [{ name: "obras", path: "obras", type: "directory", size: 4096, modified_at: now }, { name: "nota.txt", path: "nota.txt", type: "file", size: 7, modified_at: now }], has_more: false, next_after: "" });
    if (path.endsWith("/config/effective")) return json({ transfer_max_source_paths: 1000 });
    return json({ items: [] });
  });
  return calls;
}

async function openMoveDialog(page: Page) {
  await page.goto("/nodes/a/mounts/media");
  await page.getByRole("checkbox", { name: "Selecionar obras", exact: true }).check();
  await page.getByRole("button", { name: "Mover para…", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Mover para outro node");
}

test("a transfer that needs approval tells the requester it is waiting and creates no job", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "pending" });
  await openMoveDialog(page);
  await page.getByRole("button", { name: "Gerar prévia" }).click();
  await expect(page.getByRole("dialog")).toContainText("Arquivos");
  await expect.poll(() => calls.plans).toBe(1);
  await page.getByRole("button", { name: "Confirmar transferência" }).click();
  await expect.poll(() => calls.creates.length).toBe(1);
  // The move was confirmed with the preview the requester saw, once.
  expect(calls.creates[0].body).toMatchObject({ operation: "move", move_plan: { plan_id: "plan1", token: "token-1" } });
  expect(calls.creates[0].key).toBeTruthy();
  await expect(page.getByText(/Mover 12 arquivos \(4\.0 KB\) aguardando aprovação de uma pessoa/)).toBeVisible();
  // The dialog closed and no job was announced.
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText(/adicionada à fila/)).toHaveCount(0);
  await expect(page.getByText(/Job .* criado/)).toHaveCount(0);
});

test("a transfer that needs no approval opens the side panel on the job it created", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "job" });
  await openMoveDialog(page);
  await page.getByRole("button", { name: "Gerar prévia" }).click();
  await expect.poll(() => calls.plans).toBe(1);
  await page.getByRole("button", { name: "Confirmar transferência" }).click();
  await expect.poll(() => calls.creates.length).toBe(1);
  // The dialog gives way to the side panel, which follows the job in place.
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const panel = page.getByRole("complementary", { name: "Transferências" });
  await expect(panel).toContainText("obras");
  await expect(panel).toContainText("Mover · Node A / Arquivos → Node B");
  await expect(panel).toContainText("running");
  await expect(panel).toContainText("25%");
  await expect(page).toHaveURL(/\/nodes\/a\/mounts\/media/);
  // Jobs between nodes cannot be resumed or retried through the Control Tower.
  await expect(panel.getByRole("button", { name: "Pausar" })).toBeVisible();
  await expect(panel.getByRole("button", { name: "Retomar" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Pausar" }).click();
  await expect.poll(() => calls.controls).toEqual(["pause"]);

  await panel.getByRole("button", { name: "Recolher transferências" }).click();
  await expect(panel.getByText("obras", { exact: true })).toBeHidden();
  await panel.getByRole("button", { name: "Mostrar transferências (1)" }).click();
  await expect(panel.getByText("obras", { exact: true })).toBeVisible();
  await panel.getByRole("button", { name: "Fechar transferências" }).click();
  await expect(panel).toHaveCount(0);
});

test("the context menu of a selected row transfers the whole selection", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "job" });
  await page.goto("/nodes/a/mounts/media");
  await page.getByRole("checkbox", { name: "Selecionar obras", exact: true }).check();
  await page.getByRole("checkbox", { name: "Selecionar nota.txt", exact: true }).check();
  await page.getByRole("row", { name: "Ações para nota.txt" }).click({ button: "right" });
  await page.getByRole("menuitem", { name: "Copiar para…" }).click();
  await expect(page.getByRole("dialog")).toContainText("2 raizes selecionadas");
  await page.getByRole("button", { name: "Gerar prévia" }).click();
  await expect.poll(() => calls.plans).toBe(1);
  await page.getByRole("button", { name: "Confirmar transferência" }).click();
  await expect.poll(() => calls.creates.length).toBe(1);
  expect(calls.creates[0].body.source.paths).toEqual(["obras", "nota.txt"]);
});

async function confirmMove(page: Page, calls: { plans: number; creates: unknown[] }) {
  await openMoveDialog(page);
  await page.getByRole("button", { name: "Gerar prévia" }).click();
  await expect.poll(() => calls.plans).toBe(1);
  await page.getByRole("button", { name: "Confirmar transferência" }).click();
  await expect.poll(() => calls.creates.length).toBe(1);
  return page.getByRole("complementary", { name: "Transferências" });
}

test("the panel follows the job through the destination node's stream", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "job", destinationStream: "completes" });
  const panel = await confirmMove(page, calls);
  await expect(panel).toContainText("completed");
  await expect(panel).toContainText("100%");
  await expect(panel.getByRole("button", { name: "Pausar" })).toHaveCount(0);
  // One stream serves the node, however many times the card rerenders.
  expect(calls.destinationStreams).toBeLessThanOrEqual(2);
});

test("without the stream the panel asks for the job again until it finishes", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "job", destinationStream: "refused" });
  const panel = await confirmMove(page, calls);
  await expect(panel).toContainText("running");
  calls.job = completedJob;
  await expect(panel).toContainText("completed", { timeout: 10_000 });
  const reads = calls.jobReads;
  await page.waitForTimeout(5000);
  // A finished job is not asked for again.
  expect(calls.jobReads).toBe(reads);
});

test("a job the panel cannot read reports why and can still be dismissed", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "job", destinationStream: "refused", jobAnswer: 502 });
  const panel = await confirmMove(page, calls);
  await expect(panel.getByRole("alert")).toContainText("Node de destino indisponível.");
  await panel.getByRole("button", { name: "Dispensar obras" }).click();
  await expect(panel).toHaveCount(0);
});

test("a read error clears once the stream brings the job back", async ({ page }) => {
  const calls = await fixture(page, { createAnswer: "job", destinationStream: "completes", jobAnswer: 502 });
  const panel = await confirmMove(page, calls);
  await expect(panel).toContainText("completed");
  await expect(panel.getByRole("alert")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Dispensar obras" })).toBeVisible();
});
