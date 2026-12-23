"use strict";
const { strict: assert } = require("node:assert");
const { test } = require("node:test");
const { livePage, adoptCatalogResponse } = require("../assets/panel.js");

const jobs = Array.from({ length: 30 }, (_, i) => ({
  target: "host" + (i + 1) + ".example", family: 4, ip: "192.0.2." + (i + 1), transport: 6, port: 443,
  phase: i >= 22 && i < 28 ? "ожидает безопасного слота замера" : "проверяем выведенный план",
  completed_at: i >= 28 ? "2026-12-12T12:05:07Z" : null
}));
const base = { scope: "all", open: null, query: "", page: 0 };
test("30 поисков пролистываются без дубликатов, не больше шести на страницу", () => {
  const view = livePage(jobs, base);
  assert.deepEqual(view.counts, { all: 30, queue: 6, active: 22, done: 2 });
  assert.equal(view.pages, 5);
  const seen = [];
  for (let page = 0; page < view.pages; ++page) {
    const data = livePage(jobs, { ...base, page });
    assert.equal(data.rows.length, 6);
    seen.push(...data.rows);
  }
  assert.deepEqual(seen, jobs);
});
test("фильтры ищут по всем страницам, включая IPv6 и очереди", () => {
  assert.deepEqual(livePage(jobs, { ...base, query: " HOST30.eXample  ", scope: "done" }).rows, [jobs[29]]);
  assert.deepEqual(livePage(jobs, { ...base, query: "192.0.2.27", scope: "queue" }).rows, [jobs[26]]);
  assert.equal(livePage(jobs, { ...base, scope: "active", page: 3 }).rows.length, 4);
  const v6 = { ...jobs[0], family: 6, ip: "2001:db8::1" };
  assert.deepEqual(livePage([...jobs, v6], { ...base, query: "DB8::1" }).rows, [v6]);
  const view = livePage(jobs, { ...base, query: "нет", page: 4 });
  assert.equal(view.page, 0);
  assert.equal(view.total, 0);
});
test("пустой или неполный каталог не закрепляет ошибочную ревизию", () => {
  const boxes = [{ id: "box-1" }];
  const groups = [{ suffix: "example" }];
  const previous = {
    catalog_revision: "rev1",
    knowledge: { linked: true, boxes, groups, searches: [] },
  };
  const unchanged = {
    catalog_revision: "rev1",
    catalog_unchanged: true,
    knowledge: { boxes: null, groups: null, searches: [{ target: "new.example" }] },
  };
  const adopted = adoptCatalogResponse(previous, unchanged);
  assert.equal(adopted.catalogRevision, "rev1");
  assert.deepEqual(adopted.knowledge.boxes, boxes);
  assert.deepEqual(adopted.knowledge.groups, groups);
  assert.equal(adopted.knowledge.searches[0].target, "new.example");

  const emptyPrevious = {
    catalog_revision: "rev1",
    knowledge: { linked: true, boxes: null, groups: null, searches: [] },
  };
  assert.throws(() => adoptCatalogResponse(emptyPrevious, unchanged), /catalog cache mismatch/);
  assert.throws(
    () => adoptCatalogResponse(previous, { ...unchanged, catalog_revision: "rev2" }),
    /catalog cache mismatch/,
  );
  assert.throws(
    () => adoptCatalogResponse(previous, {
      catalog_revision: "rev2",
      catalog_unchanged: false,
      knowledge: { boxes: null, groups: [], searches: [] },
    }),
    /catalog missing/,
  );
  const fresh = adoptCatalogResponse(previous, {
    catalog_revision: "rev2",
    catalog_unchanged: false,
    knowledge: { boxes: [boxes[0]], groups: [groups[0]], searches: [] },
  });
  assert.equal(fresh.catalogRevision, "rev2");
  assert.equal(fresh.knowledge.boxes.length, 1);
  const monitor = adoptCatalogResponse(previous, {
    snapshot: { monitor_only: true },
    knowledge: { linked: true },
  });
  assert.equal(monitor.catalogRevision, null);
});

test("при изменении количества задач открытая цель остаётся на экране", () => {
  const job = jobs[24];
  const open = JSON.stringify([job.target, job.family, job.transport, job.ip, job.port]);
  const state = { ...base, open, page: 4 };
  assert.equal(livePage(jobs, state).page, 4);
  const shifted = livePage(jobs.slice(1), state);
  assert.equal(shifted.page, 3);
  assert.equal(shifted.rows.at(-1), job);
  assert.equal(shifted.open, open);
  const last = livePage(jobs.slice(0, 7), state);
  assert.equal(last.open, null);
  assert.equal(last.page, 1);
});
