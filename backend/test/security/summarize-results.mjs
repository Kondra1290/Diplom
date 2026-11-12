import { readdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { projectRoot } from './security-test-common.mjs';

const runId = process.argv[2] ?? process.env.SECURITY_TEST_RUN_ID;
if (!runId) {
  throw new Error(
    'Provide the security-test run identifier as the first argument or SECURITY_TEST_RUN_ID.',
  );
}

const reportDirectory = resolve(projectRoot, 'reports', 'security', runId);
const files = (await readdir(reportDirectory)).filter(
  (name) => name.endsWith('.json') && name !== 'summary.json',
);
const scenarios = [];
for (const file of files) {
  const value = JSON.parse(await readFile(resolve(reportDirectory, file), 'utf8'));
  scenarios.push({ file, ...value });
}

const summary = {
  runId,
  generatedAt: new Date().toISOString(),
  scenarioCount: scenarios.length,
  passed: scenarios.length > 0 && scenarios.every((scenario) => scenario.passed),
  scenarios: scenarios.map((scenario) => ({
    scenario: scenario.scenario ?? scenario.file,
    passed: scenario.passed === true,
    checks: Array.isArray(scenario.checks) ? scenario.checks.length : undefined,
    failedChecks: Array.isArray(scenario.checks)
      ? scenario.checks.filter((check) => !check.passed).map((check) => check.name)
      : [],
    file: scenario.file,
  })),
};

await writeFile(
  resolve(reportDirectory, 'summary.json'),
  `${JSON.stringify(summary, null, 2)}\n`,
  'utf8',
);

const rows = summary.scenarios
  .map(
    (scenario) =>
      `| ${scenario.scenario} | ${scenario.passed ? 'Пройден' : 'Не пройден'} | ${scenario.checks ?? '—'} | ${scenario.failedChecks.join('; ') || '—'} | ${scenario.file} |`,
  )
  .join('\n');
const markdown =
  `# Сводка испытаний безопасности\n\n` +
  `Идентификатор запуска: \`${runId}\`.\n\n` +
  `Общий результат: **${summary.passed ? 'пройдено' : 'не пройдено'}**.\n\n` +
  `| Сценарий | Результат | Проверок | Непройденные проверки | Файл |\n` +
  `|---|---:|---:|---|---|\n${rows}\n`;
await writeFile(resolve(reportDirectory, 'summary.md'), markdown, 'utf8');

console.log(
  JSON.stringify(
    {
      summaryJson: resolve(reportDirectory, 'summary.json'),
      summaryMarkdown: resolve(reportDirectory, 'summary.md'),
      passed: summary.passed,
    },
    null,
    2,
  ),
);

