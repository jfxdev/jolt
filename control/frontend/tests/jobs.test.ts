import assert from "node:assert/strict";
import { test } from "node:test";
import { canRevalidate, isOlderUpdate, jobActions, stateVariant } from "../src/lib/jobs.ts";

const names = (type: string, state: string) => jobActions({ type, state }).map((action) => action.action);

test("local jobs offer every action their state allows", () => {
  assert.deepEqual(names("copy_local", "running"), ["pause", "cancel"]);
  assert.deepEqual(names("copy_local", "paused"), ["resume", "cancel"]);
  assert.deepEqual(names("delete", "failed"), ["retry"]);
  assert.equal(canRevalidate({ type: "upload" }), true);
});

test("jobs between nodes never offer resume or retry, which the Control Tower refuses", () => {
  assert.deepEqual(names("transfer_pull_directory", "running"), ["pause", "cancel"]);
  assert.deepEqual(names("transfer_pull", "paused"), ["cancel"]);
  assert.deepEqual(names("transfer_pull", "failed"), []);
  assert.equal(canRevalidate({ type: "transfer_pull" }), false);
});

test("state variants follow the outcome", () => {
  assert.equal(stateVariant("completed"), "success");
  assert.equal(stateVariant("canceled"), "destructive");
  assert.equal(stateVariant("waiting_user_decision"), "warning");
  assert.equal(stateVariant("queued"), "default");
  assert.equal(stateVariant("waiting_peer"), "secondary");
});

test("updates are ordered by instant, whatever the fractional digits", () => {
  assert.equal(isOlderUpdate("2026-11-05T12:00:01Z", "2026-11-05T12:00:01.9Z"), true);
  assert.equal(isOlderUpdate("2026-11-05T12:00:01.9Z", "2026-11-05T12:00:01Z"), false);
  assert.equal(isOlderUpdate("2026-11-05T12:00:01.95Z", "2026-11-05T12:00:01.9Z"), false);
  assert.equal(isOlderUpdate("2026-11-05T12:00:01.9Z", "2026-11-05T12:00:01.95Z"), true);
  assert.equal(isOlderUpdate("2026-11-05T12:00:01.123456788Z", "2026-11-05T12:00:01.123456789Z"), true);
  assert.equal(isOlderUpdate("2026-11-05T09:00:02-03:00", "2026-11-05T12:00:01Z"), false);
  assert.equal(isOlderUpdate("2026-11-05T12:00:01Z", "2026-11-05T12:00:01Z"), false);
});

test("an update whose time cannot be compared is applied", () => {
  assert.equal(isOlderUpdate(undefined, "2026-11-05T12:00:01Z"), false);
  assert.equal(isOlderUpdate("2026-11-05T12:00:01Z", undefined), false);
  assert.equal(isOlderUpdate("ontem", "2026-11-05T12:00:01Z"), false);
});
