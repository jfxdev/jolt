import assert from "node:assert/strict";
import { test } from "node:test";
import { withoutNested } from "../src/lib/paths.ts";

test("entries inside a selected folder are left to the folder", () => {
  const entries = [
    { path: "a", type: "directory" },
    { path: "a/b.txt", type: "file" },
    { path: "a/c", type: "directory" },
    { path: "a/c/d.txt", type: "file" },
    { path: "ab.txt", type: "file" },
    { path: "x/a/e.txt", type: "file" },
  ];
  assert.deepEqual(withoutNested(entries).map((entry) => entry.path), ["a", "ab.txt", "x/a/e.txt"]);
});

test("a file sharing a folder's name prefix is kept", () => {
  assert.deepEqual(withoutNested([{ path: "fotos", type: "directory" }, { path: "fotos-2024.zip", type: "file" }]).length, 2);
});
