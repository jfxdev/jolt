import { test, expect, type APIResponse, type Page } from "@playwright/test";

const nodeA = process.env.JOLT_INTEGRATION_NODE_A_ID || "";
const nodeB = process.env.JOLT_INTEGRATION_NODE_B_ID || "";
const control = "/api/v1/control-tower";

async function json(response: APIResponse, status: number) {
  expect(response.status(), (await response.text()).slice(0, 300)).toBe(status);
  return response.json();
}

async function prepareAutomation(page: Page, suffix: string) {
  const group = await json(await page.request.post(`${control}/access-groups`, {data: {name: `schedule-${suffix}`}}), 201);
  const groupPath = `${control}/access-groups/${group.group_id}`;
  expect((await page.request.put(`${groupPath}/nodes`, {data: {ids: [nodeA, nodeB]}})).ok()).toBe(true);
  const policy = await json(await page.request.post(`${control}/policies`, {data: {
    name: `schedule-${suffix}`, rules: [
      {path: `nodes/${nodeA}/files/mounts/files/**`, capabilities: ["list", "read"]},
      {path: `nodes/${nodeB}/files/mounts/files/**`, capabilities: ["list", "create"]},
      {path: `nodes/${nodeB}/transfers`, capabilities: ["create", "execute"]},
    ],
  }}), 201);
  expect((await page.request.put(`${groupPath}/policies`, {data: {ids: [policy.policy_id]}})).ok()).toBe(true);
  const auth = await page.request.post(`${control}/service-accounts`, {
    data: {name: `schedule-${suffix}`, kind: "automation", group_ids: [group.group_id]},
  });
  // The creation response contains the one-time token. Keep it out of assertions and logs.
  expect(auth.status()).toBe(201);
  const account = await auth.json();
  return {account_id: account.service_account.service_account_id, credential_id: account.credential.token_id};
}

test("cross-node search, comparison, scheduled copy and reviewed external upload", async ({ page, browser }) => {
  test.skip(process.env.JOLT_INTEGRATION_OPERATIONS !== "true", "Run browser integration with --operations");
  test.setTimeout(170_000);
  const name = `operations-${test.info().project.name}-${Date.now()}.txt`;
  const source = `/api/v1/nodes/${nodeA}/mounts/files/files`;
  const dest = `/api/v1/nodes/${nodeB}/mounts/files/files`;
  await page.goto("/login");
  await page.getByRole("textbox", {name: "Usuário", exact: true}).fill("admin");
  await page.getByLabel("Senha", {exact: true}).fill(process.env.JOLT_INTEGRATION_ADMIN_PASSWORD || "");
  await page.getByRole("button", {name: "Entrar na torre"}).click();
  await expect(page).toHaveURL(/\/$/);

  const seed = await page.request.put(`${source}/content?path=${encodeURIComponent(name)}`, {
    data: "scheduled content", headers: {"Content-Type": "application/octet-stream"},
  });
  expect(seed.status()).toBe(201);
  await page.goto("/search");
  await page.getByRole("textbox", {name: "Nome", exact: true}).fill(name);
  await page.getByRole("button", {name: "Buscar", exact: true}).click();
  await expect(page.getByRole("link", {name, exact: true})).toBeVisible();

  await page.goto(`/nodes/${nodeA}/mounts/files`);
  expect((await page.request.put(`${control}/folder-shortcuts`, {
    data: {node_id: nodeB, mount_id: "files", path: "", label: `Destino ${name}`},
  })).status()).toBe(204);
  await page.reload();
  await page.getByRole("button", {name: /Dois painéis|Escolher destino/}).click();
  const shortcuts = page.getByRole("combobox", {name: "Atalhos de destino", exact: true});
  const options = shortcuts.getByRole("option").filter({hasText: `Destino ${name}`});
  await shortcuts.selectOption({value: await options.getAttribute("value") || ""});
  await expect(page.getByRole("button", {name: "Comparar pastas", exact: true})).toBeEnabled();
  await shortcuts.selectOption({value: await options.getAttribute("value") || ""});
  await page.getByRole("button", {name: "Comparar pastas", exact: true}).click();
  await page.getByRole("checkbox", {name: `Selecionar ${name}`, exact: true}).check();
  await page.getByRole("button", {name: "Copiar seleção", exact: true}).click();
  await page.getByRole("button", {name: "Gerar prévia", exact: true}).click();
  await page.getByLabel("Nome da receita").fill(name);
  await page.getByRole("button", {name: "Salvar como receita", exact: true}).click();
  await expect(page.getByRole("button", {name: "Receita salva", exact: true})).toBeVisible();

  const recipes = await json(await page.request.get(`${control}/transfer-recipes`), 200);
  const recipe = recipes.items.find((value: {label: string}) => value.label === name);
  expect(recipe?.destination_node_id).toBe(nodeB);
  const automation = await prepareAutomation(page, name);
  const result = await json(await page.request.post(`${control}/transfer-schedules`, {
    data: { ...automation, recipe_id: recipe.id, label: name, cron: "* * * * *", timezone: "UTC", windows: [], enabled: true },
  }), 201);
  const scheduleURL = `${control}/transfer-schedules/${result.schedule.id}`;

  const incoming = `external-${name}`;
  await page.goto(`/upload-requests?${new URLSearchParams({node: nodeB, mount: "files"})}`);
  await page.getByLabel("Nome visível ao remetente").fill(incoming);
  const [linkResponse] = await Promise.all([
    page.waitForResponse((response) =>
      new URL(response.url()).pathname === `${control}/upload-requests` && response.request().method() === "POST"),
    page.getByRole("button", {name: "Criar link", exact: true}).click(),
  ]);
  // The response contains a bearer secret. Check status before examining the body.
  expect(linkResponse.status()).toBe(201);
  const link = await linkResponse.json();
  const anonymous = await browser.newContext({ignoreHTTPSErrors: true, viewport: page.viewportSize() || undefined});
  try {
    const receiver = await anonymous.newPage();
    await receiver.goto(new URL(link.url, page.url()).href);
    await receiver.getByLabel("Arquivos", {exact: true}).setInputFiles({name: incoming, mimeType: "text/plain", buffer: Buffer.from("external content")});
    await receiver.getByRole("button", {name: "Enviar arquivos", exact: true}).click();
    await expect(receiver.getByRole("heading", {name: "Aguardando revisão"})).toBeVisible();
    expect((await page.request.get(`${dest}/content?path=${encodeURIComponent(incoming)}`)).status()).toBe(404);
    await page.goto(`/upload-requests?request=${link.request.id}`);
    await expect(page.getByText(incoming, {exact: true})).toBeVisible();
    await page.getByRole("button", {name: "Aprovar e publicar", exact: true}).click();
    await page.getByRole("button", {name: "Confirmar", exact: true}).click();
    await expect.poll(async () => (await page.request.get(`${dest}/content?path=${encodeURIComponent(incoming)}`)).text()).toBe("external content");
    expect((await page.request.delete(`${control}/upload-requests/${link.request.id}`)).status()).toBe(204);
    await receiver.reload();
    await expect(receiver.getByRole("alert")).toContainText("Link de envio indisponível");
  } finally {
    await anonymous.close();
  }
  try {
    await expect.poll(async () => {
      const response = await json(await page.request.get(`${scheduleURL}/runs`), 200);
      return response.items.some((run: {state: string}) => run.state === "completed");
    }, {timeout: 100_000}).toBe(true);
    expect(await (await page.request.get(`${dest}/content?path=${encodeURIComponent(name)}`)).text()).toBe("scheduled content");
    await page.getByRole("button", {name: /^Operações:/}).click();
    await expect(page.getByRole("heading", {name: "Central de operações"})).toBeVisible();
  } finally {
    await page.request.patch(scheduleURL, {data: {enabled: false}});
  }
});
