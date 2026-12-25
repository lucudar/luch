import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');

test('report is one shared action on Logs and error Home, without legacy export button', () => {
  const logs = read('../src/pages/Logs.svelte');
  const home = read('../src/pages/Home.svelte');
  const button = read('../src/lib/ReportButton.svelte');
  assert.match(logs, /<ReportButton/);
  assert.doesNotMatch(logs, /Сохранить диагностику|exportDiag/);
  assert.match(home, /s === 'error'.*<ReportButton compact/);
  assert.match(button, /Собрать отчёт для разработчика/);
  assert.match(button, /disabled=\{app.busy.diag\}/);
  assert.match(button, /role="status"/);
  assert.match(button, /Файл сохранён:/);
  assert.match(button, /api.RevealFile\(app.reportPath\)/);
});

test('report progress and reveal are wired in native API and mock', () => {
  for (const file of ['api.ts', 'mock.ts', 'wails.ts']) {
    const source = read(`../src/lib/api/${file}`);
    for (const method of ['ExportDiagnostics', 'GetReportProgress', 'RevealFile']) assert.ok(source.includes(method), `${file} missing ${method}`);
  }
});
