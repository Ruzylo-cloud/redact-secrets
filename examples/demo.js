const { redact, redactObject, report } = require('../dist/index');

console.log('=== redact-secrets demo ===\n');

const text = 'AWS key: AKIA1234567890ABCD and GitHub: ghp_abc123xyz bearer: bearer token123abc';

const redacted = redact(text);
console.log('Redacted:', redacted);

const findings = report(text);
console.log('Findings:', findings);

const obj = {
  username: 'alice',
  password: 'secret123',
  apiKey: 'sk_live_abc123',
  data: { token: 'xyz789' },
};

const redactedObj = redactObject(obj);
console.log('Redacted object:', JSON.stringify(redactedObj));

console.log('✓ Demo complete');
