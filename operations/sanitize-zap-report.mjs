import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function sanitizeZapReport(source) {
  return source
    .replace(
      /^(\s*(?:Authorization|Cookie|Set-Cookie):\s*)(.*?)(?=\s*<br\s*\/?>)/gim,
      '$1[REDACTED]',
    )
    .replace(
      /([?&](?:amp;)?(?:token|sessionToken|presenceToken|grant|csrfToken)=)([^&\s"'<>]+)/gi,
      '$1[REDACTED]',
    )
    .replace(
      /^(\s*(?:token|sessionToken|presenceToken|grant|csrfToken)=)([^&\s"'<>]+)/gim,
      '$1[REDACTED]',
    )
    .replace(
      /((?:&quot;|")(?:token|sessionToken|presenceToken|grant|csrfToken)(?:&quot;|")\s*:\s*(?:&quot;|"))([^&\s"'<>}]+)/gi,
      '$1[REDACTED]',
    )
    .replace(
      /(name=(?:&quot;|")(?:token|sessionToken|presenceToken|grant|csrfToken)(?:&quot;|")\s+value=(?:&quot;|"))([^&"'<]+)/gi,
      '$1[REDACTED]',
    )
    .replace(
      /(\bwsToken\s*=\s*(?:&quot;|"))([^&"'<]+)((?:&quot;|"))/gi,
      '$1[REDACTED]$3',
    )
    .replace(
      /^(\s*Sec-WebSocket-Key:\s*)(.*?)(?=\s*<br\s*\/?>)/gim,
      '$1[REDACTED]',
    );
}

async function main() {
  const [, , inputArgument, outputArgument] = process.argv;
  if (!inputArgument || !outputArgument) {
    throw new Error('Usage: node operations/sanitize-zap-report.mjs <input.html> <output.html>');
  }

  const inputPath = resolve(inputArgument);
  const outputPath = resolve(outputArgument);
  if (inputPath === outputPath) {
    throw new Error('Input and output paths must differ so the original evidence is not overwritten.');
  }

  const source = await readFile(inputPath, 'utf8');
  await writeFile(outputPath, sanitizeZapReport(source), {
    encoding: 'utf8',
    mode: 0o600,
  });
  process.stdout.write(`Sanitized ZAP report written to ${outputPath}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
