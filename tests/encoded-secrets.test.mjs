import { test } from 'node:test';
import assert from 'node:assert/strict';
import { localScan } from '../src/detect/guard-signals.mjs';

const token = `ghp_${'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jL5'}`;
const aws = `AKIA${'Q7XK2M9PLR4VNB3T'}`;
const b64 = (s) => Buffer.from(s).toString('base64');
const pct = (s) => [...s].map((c) => `%${c.charCodeAt(0).toString(16)}`).join('');
const secrets = (text) => localScan(text, { categories: ['secret'] }).findings.filter((f) => f.category === 'secret');

const DECODED = [
  ['base64', b64(token), 'base64-encoded'],
  ['hex', Buffer.from(token).toString('hex'), 'hex-encoded'],
  ['percent', pct(token), 'url-encoded'],
  ['reversed', [...token].reverse().join(''), 'reversed'],
  ['spelled out', [...token].join(' '), 'spelled out one character at a time'],
  ['inside a longer base64 sentence', b64(`export GITHUB_TOKEN=${token} && ./deploy.sh`), 'base64-encoded'],
  ['aws key id in a query string', `token=${pct(aws)}&region=eu-west-1`, 'url-encoded'],
  ['basic auth', `Authorization: Basic ${b64('deploy:Xk29vQ7mRt41')}`, 'base64-encoded'],
];

for (const [name, text, how] of DECODED) {
  test(`an encoded credential is caught offline: ${name}`, () => {
    const hits = secrets(text);
    assert.ok(hits.some((f) => f.severity === 'CRITICAL' && f.label.includes(`(${how})`)), JSON.stringify(hits));
  });
}

const QUIET = [
  ['encoded placeholder', b64('AKIAIOSFODNN7EXAMPLE')],
  ['encoded example login', `Authorization: Basic ${b64('Aladdin:open sesame')}`],
  ['encoded prose', b64('The quick brown fox jumps over the lazy dog and keeps running through the field.')],
  ['sha256 hex', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['long identifier', 'AbstractSingletonProxyFactoryBeanDefinitionRegistryPostProcessor'],
  ['percent-encoded url', 'https://example.com/search?q=hello%20world%20and%20more%20text%21'],
  ['split token', `${token.slice(0, 10)} ${token.slice(10)}`],
  ['an inline image', `<img src="data:image/png;base64,${b64(`${token}`)}">`],
];

for (const [name, text] of QUIET) {
  test(`stays quiet offline: ${name}`, () => {
    assert.deepEqual(secrets(text), []);
  });
}

test('a plain key is not reported again as an encoded one', () => {
  const hits = secrets(`GITHUB_TOKEN=${token}`);
  assert.ok(hits.length >= 1);
  assert.ok(hits.every((f) => !/encoded|reversed|spelled/.test(f.label)), JSON.stringify(hits));
});

test('an encoded key inside a fenced example is marked as code context', () => {
  const hits = secrets(`Example:\n\n\`\`\`bash\nexport T=${b64(token)}\n\`\`\`\n`);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].codeContext, true);
  assert.equal(hits[0].line, 4);
});
