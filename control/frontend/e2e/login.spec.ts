import { expect, test, type Page } from "@playwright/test";

async function mockAuth(page: Page, oidc: Record<string, unknown>) {
  await page.route("**/api/**", async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/auth/me")) return route.fulfill({ status: 401, body: "{}" });
    if (url.pathname.endsWith("/auth/options")) {
      return route.fulfill({ contentType: "application/json", body: JSON.stringify({ password: true, oidc }) });
    }
    return route.fulfill({ contentType: "application/json", body: JSON.stringify({ items: [] }) });
  });
}

test("login starts with an empty username and no SSO button when SSO is off", async ({ page }) => {
  await mockAuth(page, { enabled: false });
  await page.goto("/login");
  await expect(page.getByRole("textbox", { name: "Usuário" })).toHaveValue("");
  await expect(page.getByRole("textbox", { name: "Usuário" })).toBeFocused();
  await expect(page.getByRole("button", { name: "Entrar na torre" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Entrar com/ })).toHaveCount(0);
});

test("login offers SSO beside the password form", async ({ page }) => {
  await mockAuth(page, { enabled: true, display_name: "Pocket ID", login_url: "/api/v1/control-tower/auth/oidc/login" });
  await page.goto("/login");
  const sso = page.getByRole("link", { name: "Entrar com Pocket ID" });
  await expect(sso).toHaveAttribute("href", "/api/v1/control-tower/auth/oidc/login");
  await expect(page.getByLabel("Senha")).toBeVisible();
});

test("login explains a failed SSO attempt", async ({ page }) => {
  await mockAuth(page, { enabled: true, display_name: "SSO", login_url: "/api/v1/control-tower/auth/oidc/login" });
  await page.goto("/login?error=oidc_no_access");
  await expect(page.getByText("Sua conta não pertence a nenhum grupo com acesso à torre.")).toBeVisible();
});

test("login falls back to a generic message for unknown SSO codes", async ({ page }) => {
  await mockAuth(page, { enabled: true, display_name: "SSO", login_url: "/api/v1/control-tower/auth/oidc/login" });
  for (const code of ["__proto__", "constructor", "made_up"]) {
    await page.goto(`/login?error=${code}`);
    await expect(page.getByText("Não foi possível concluir o login por SSO.")).toBeVisible();
  }
});
