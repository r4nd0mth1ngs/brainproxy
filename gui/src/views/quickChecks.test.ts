import { test } from "node:test";
import assert from "node:assert/strict";
import { findQuickChecks, isExploited, quickScanArgs, sortQuickChecks, type QuickCheck } from "./quickChecks.ts";

const c = (id: string, severity: string, tags: string[] = []): QuickCheck => ({ id, name: `Check ${id}`, severity, tags });

test("the most serious quick checks come first", () => {
  const list = [c("b", "info"), c("z", "critical"), c("odd", "unknown"), c("a", "critical"), c("m", "high")];
  assert.deepEqual(sortQuickChecks(list).map((x) => x.id), ["a", "z", "m", "b", "odd"]);
});

test("the search looks at names, ids and tags, every word", () => {
  const list = [c("bp-one", "high", ["iis", "kev"]), c("bp-two", "high", ["drupal"])];
  assert.deepEqual(findQuickChecks(list, "IIS check").map((x) => x.id), ["bp-one"]);
  assert.equal(findQuickChecks(list, "").length, 2);
  assert.equal(findQuickChecks(list, "iis drupal").length, 0);
  assert.deepEqual(list.map(isExploited), [true, false]);
});

test("nothing picked runs every quick check", () => {
  assert.deepEqual(quickScanArgs(["https://a.test"], [], ""), ["scan", "active", "https://a.test", "--no-rules", "--quick-checks", "--background"]);
  assert.deepEqual(quickScanArgs(["https://a.test"], ["x", "y"], "app").slice(5), ["--check-ids=x,y", "--auth=app", "--background"]);
});
