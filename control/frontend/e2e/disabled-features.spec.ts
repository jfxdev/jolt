import { expect, test, type Page } from "@playwright/test";

// Approvals and managed TLS are optional. With them off, the UI must not ask
// for their routes at all; if the server still refuses with *_disabled, the
// panels stop polling instead of retrying every few seconds.

interface Options {
  features: { approvals: boolean; managed_tls: boolean };
}

async function fixture(page: Page, options: Options) {
  const calls = { pendingOperations: 0, joinTokens: 0, enrollments: 0 };
  await page.route("**/api/**", async (route) => {
    const request = route.request(),
      path = new URL(request.url()).pathname;
    const json = (data: unknown, status = 200) =>
      route.fulfill({ status, contentType: "application/json", body: JSON.stringify(data) });
    const disabled = (code: string) => json({ error: { code, message: "off" } }, 404);
    if (path.endsWith("/auth/me")) return json({ user: { user_id: "admin", username: "admin", role: "admin", enabled: true } });
    if (path.endsWith("/auth/permissions")) {
      const { paths } = request.postDataJSON();
      return json({ paths: Object.fromEntries(paths.map((value: string) => [value, ["list", "read", "create", "update", "delete", "execute", "sudo"]])) });
    }
    if (path.endsWith("/about")) return json({ version: "x", commit: "unknown", build_date: "unknown", features: { typed_policies: false, ...options.features } });
    // The server is always off here: a call that gets through is either the
    // bug (feature reported off) or the defensive case (reported on).
    if (path.includes("/pending-operations")) {
      calls.pendingOperations++;
      return disabled("approvals_disabled");
    }
    if (path.endsWith("/enrollments/tokens")) {
      calls.joinTokens++;
      return disabled("managed_tls_disabled");
    }
    if (path.endsWith("/enrollments")) {
      calls.enrollments++;
      return disabled("managed_tls_disabled");
    }
    if (path.endsWith("/crypto/ca"))
      return json({ mode: "managed", root_fingerprint: "ab".repeat(32), root_fingerprint_display: "AB:AB", bundle_version: 1, items: [] });
    if (path.endsWith("/crypto/authorization-keys")) return json({ signing_key_id: "k", keys: [], node_yaml: "authorization_public_keys:\n" });
    return json({ items: [] });
  });
  return calls;
}

test("with approvals and managed TLS off, their routes are never called", async ({ page }) => {
  await page.clock.install();
  const calls = await fixture(page, { features: { approvals: false, managed_tls: false } });
  await page.goto("/access?tab=approvals");
  await expect(page.getByText("As aprovações humanas não estão habilitadas")).toBeVisible();
  await page.getByRole("tab", { name: "Certificados" }).click();
  await expect(page.getByText("Os certificados gerenciados não estão habilitados")).toBeVisible();
  await page.clock.runFor(45_000);
  expect(calls).toEqual({ pendingOperations: 0, joinTokens: 0, enrollments: 0 });
});

test("a *_disabled answer stops the polling even when about says the feature is on", async ({ page }) => {
  await page.clock.install();
  const calls = await fixture(page, { features: { approvals: true, managed_tls: true } });
  await page.goto("/access?tab=approvals");
  await expect(page.getByText("As aprovações humanas não estão habilitadas")).toBeVisible();
  await page.getByRole("tab", { name: "Certificados" }).click();
  await expect(page.getByTestId("enrollments-disabled")).toBeVisible();
  const settled = { ...calls };
  expect(settled.pendingOperations).toBeGreaterThan(0);
  expect(settled.joinTokens).toBeGreaterThan(0);
  await page.clock.runFor(45_000);
  expect(calls).toEqual(settled);
});
