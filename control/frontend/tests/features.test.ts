import assert from "node:assert/strict";
import { test } from "node:test";
import { isFeatureDisabled } from "../src/lib/features.ts";

test("a refusal because a feature is off is told apart from other errors", () => {
  const error = (code?: string, status = 404) => Object.assign(new Error("x"), { code, status });
  assert.equal(isFeatureDisabled(error("approvals_disabled")), true);
  assert.equal(isFeatureDisabled(error("managed_tls_disabled")), true);
  assert.equal(isFeatureDisabled(error("not_found")), false);
  assert.equal(isFeatureDisabled(error("forbidden", 403)), false);
  assert.equal(isFeatureDisabled(error()), false);
  assert.equal(isFeatureDisabled(new Error("network")), false);
  assert.equal(isFeatureDisabled(null), false);
  assert.equal(isFeatureDisabled(undefined), false);
});
