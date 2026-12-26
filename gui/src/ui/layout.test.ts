// The layout rules that keep a view inside the window (default 1440 px wide, 960 at least).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

const css = readFileSync(join(import.meta.dirname, "../styles.css"), "utf8");

/** The declarations of the first rule with exactly this selector. */
const rule = (selector: string) => css.split(`\n${selector} {`)[1]?.split("}")[0] ?? "";

test("a wide toolbar wraps instead of stretching the view past the window", () => {
  assert.match(rule(".view"), /min-width: 0;/);
  assert.match(rule(".toolbar"), /flex-wrap: wrap;/);
});

test("an input above a long list keeps its height", () => {
  assert.match(rule(".detail > .input"), /flex-shrink: 0;/);
});
