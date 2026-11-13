import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

function numberFromBits(hex) {
  const bytes = Buffer.from(hex, 'hex');
  if (bytes.length !== 8) throw new TypeError(`Expected 8 IEEE754 bytes for ${hex}.`);
  return bytes.readDoubleBE(0);
}

function assertFinite(value, path = '$') {
  if (typeof value === 'number' && !Number.isFinite(value)) {
    throw new TypeError(`Non-finite number at ${path}.`);
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertFinite(item, `${path}[${index}]`));
  } else if (value !== null && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) assertFinite(item, `${path}.${key}`);
  }
}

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
const outcomes = fixture.rfc_vectors.map((vector) => {
  const value = Object.hasOwn(vector, 'ieee754_hex') ? numberFromBits(vector.ieee754_hex) : vector.input;
  if (vector.expected_rejection) {
    let rejected = false;
    try {
      assertFinite(value);
      canonicalize(value);
    } catch {
      rejected = true;
    }
    return { name: vector.name, passed: rejected, rejected };
  }
  assertFinite(value);
  const canonical = canonicalize(value);
  const digest = createHash('sha256').update(Buffer.from(canonical, 'utf8')).digest('hex');
  return {
    name: vector.name,
    passed: canonical === vector.canonical_utf8 && digest === vector.sha256,
    canonical_utf8: canonical,
    sha256: digest,
  };
});
const result = { passed: outcomes.every((item) => item.passed), total: outcomes.length, passed_count: outcomes.filter((item) => item.passed).length, outcomes };
process.stdout.write(`${JSON.stringify(result)}\n`);
if (!result.passed) process.exitCode = 1;
