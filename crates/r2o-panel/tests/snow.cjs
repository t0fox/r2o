"use strict";
const { test } = require("node:test");
const { strict: assert } = require("node:assert");
const snow = require("../assets/panel-snow.js");

test("снег идёт с 25 декабря по 10 января по местному времени", () => {
  assert.equal(snow.active(new Date(2026, 11, 24, 23, 59, 59)), false);
  assert.equal(snow.active(new Date(2026, 11, 25, 0, 0, 0)), true);
  assert.equal(snow.active(new Date(2026, 11, 31, 23, 59, 59)), true);
  assert.equal(snow.active(new Date(2027, 0, 1, 0, 0, 0)), true);
  assert.equal(snow.active(new Date(2027, 0, 10, 23, 59, 59)), true);
  assert.equal(snow.active(new Date(2027, 0, 11, 0, 0, 0)), false);
  for (const month of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]) {
    assert.equal(snow.active(new Date(2026, month, 15, 12)), false, `месяц ${month + 1}`);
  }
});

function prefs(matching) {
  return {
    navigator: { connection: { saveData: matching.includes("save-data") } },
    matchMedia(text) { return { matches: matching.some((name) => text.includes(name)) }; },
  };
}

test("без явного выбора снег не включается при ограничениях доступности и экономии", () => {
  assert.equal(snow.allowed(prefs([])), true, "обычные настройки разрешают снег");
  assert.equal(snow.allowed(prefs(["prefers-reduced-motion"])), false, "уменьшение движения");
  assert.equal(snow.allowed(prefs(["prefers-contrast"])), false, "повышенная контрастность");
  assert.equal(snow.allowed(prefs(["forced-colors"])), false, "системные цвета");
  assert.equal(snow.allowed(prefs(["save-data"])), false, "экономия трафика");
  assert.equal(snow.allowed({ navigator: {} }), true, "без matchMedia снег разрешён");
});

test("снежные шапки предусмотрены для карточек, кнопок шапки и боковой панели", () => {
  for (const part of [".status-panel", ".card", ".mast .btn", ".mast .snow-toggle", ".rail .index a", ".rail .rail-search"]) {
    assert.ok(snow.SURFACE_SELECTOR.includes(part), part);
  }
});
