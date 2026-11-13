import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
  }
  const encoded = JSON.stringify(value);
  if (encoded === undefined) throw new TypeError('Input is not JSON.');
  return encoded;
}

const fixture = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const outcomes = fixture.vectors.map((vector) => {
  const canonical = canonicalize(vector.input);
  const digest = createHash('sha256').update(Buffer.from(canonical, 'utf8')).digest('hex');
  return {
    name: vector.name,
    passed: canonical === vector.canonical_utf8 && digest === vector.sha256,
    canonical_utf8: canonical,
    sha256: digest,
  };
});
process.stdout.write(`${JSON.stringify({ passed: outcomes.every((item) => item.passed), outcomes })}\n`);
if (!outcomes.every((item) => item.passed)) process.exitCode = 1;
