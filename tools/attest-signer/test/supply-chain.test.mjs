// Supply-chain and offline guarantees, checked statically:
// - the lockfile is exactly the reviewed one (45 packages, 7 approved pins,
//   two of them moved to advisory-free patch releases);
// - package.json and .npmrc keep the frozen, script-free install policy;
// - vendored files match the hashes in PROVENANCE.md;
// - fixtures match their pinned hashes and are labelled;
// - source, entry point and vendored code import only allowlisted modules,
//   and never read the environment.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'

import { fx, root } from './helpers.mjs'

const read = (p) => readFileSync(path.join(root, p))
const sha = (p) => createHash('sha256').update(read(p)).digest('hex')

const LOCK_SHA256 = '92c0458c99918d78a16493544417908a598118ef545e701857d4d8d0a42da16f'
const EXPECTED_PACKAGES = `@noble/curves@2.0.1 @noble/ed25519@3.2.0 @noble/hashes@2.0.1 @noble/hashes@2.4.0 @stellar/js-xdr@4.0.0
@stellar/stellar-sdk@16.4.1 agent-base@6.0.2 asynckit@0.4.0 axios@1.20.0 base32.js@0.1.0 base64-js@1.5.1 bignumber.js@11.1.5
buffer@6.0.3 call-bind-apply-helpers@1.0.2 combined-stream@1.0.8 commander@14.0.3 debug@4.4.3 delayed-stream@1.0.0
dunder-proto@1.0.1 es-define-property@1.0.1 es-errors@1.3.0 es-object-atoms@1.1.1 es-set-tostringtag@2.1.0
eventsource-parser@3.1.1 eventsource@4.1.1 feaxios@0.0.23 follow-redirects@1.16.3 form-data@4.0.6 function-bind@1.1.2
get-intrinsic@1.3.0 get-proto@1.0.1 gopd@1.2.0 has-symbols@1.1.0 has-tostringtag@1.0.2 hasown@2.0.4 https-proxy-agent@5.0.1
ieee754@1.2.1 is-retry-allowed@3.0.0 math-intrinsics@1.1.0 mime-db@1.52.0 mime-types@2.1.35 ms@2.1.3 proxy-from-env@2.1.0
smol-toml@1.9.1 uint8array-extras@1.5.0`.split(/\s+/)
// D2 (approved 2026-12-15, subject to advisory review): upstream-lockfile parity pins.
// Scoped remediation (Option B, 2026-12-15): smol-toml 1.8.0 -> 1.9.1 (GHSA-r4xh-jqrq-34v2)
// and follow-redirects 1.16.0 -> 1.16.3 (GHSA-q3jh-wrc6-jgq8, GHSA-8r9p-f939-6h3c,
// GHSA-mrwp-f3q8-3g9p). Neither package is loaded at runtime (see cli.test.mjs).
const APPROVED_OVERRIDES = {
  '@stellar/stellar-sdk>@noble/hashes': '2.4.0',
  '@stellar/stellar-sdk>@noble/ed25519': '3.2.0',
  'uint8array-extras': '1.5.0',
  'smol-toml': '1.9.1',
  'follow-redirects': '1.16.3',
  'form-data': '4.0.6',
  'es-object-atoms': '1.1.1',
}

test('lockfile is the reviewed lock: 45 packages with sha512 integrity', () => {
  assert.equal(sha('pnpm-lock.yaml'), LOCK_SHA256)
  const lock = read('pnpm-lock.yaml').toString('utf8')
  const section = lock.slice(lock.indexOf('\npackages:\n'), lock.indexOf('\nsnapshots:\n'))
  const names = [...section.matchAll(/^ {2}'?([^\s']+)'?:$/gm)].map((m) => m[1]).sort()
  assert.deepEqual(names, [...EXPECTED_PACKAGES].sort())
  const integrities = [...section.matchAll(/integrity: (sha512-[A-Za-z0-9+/=]+)/g)]
  assert.equal(integrities.length, 45)
  assert.ok(!/(tarball:|git\+|: (file|link):)/.test(lock), 'registry packages only')
})

test('package.json: exact pins, approved overrides, Apache-2.0, no packageManager field', () => {
  const pkg = JSON.parse(read('package.json'))
  assert.equal(pkg.private, true)
  assert.equal(pkg.license, 'Apache-2.0')
  assert.deepEqual(pkg.engines, { node: '24.10.0', pnpm: '10.11.0' })
  assert.equal(pkg.packageManager, undefined, 'a packageManager field makes pnpm download other versions globally')
  assert.deepEqual(pkg.dependencies, { '@noble/curves': '2.0.1', '@noble/hashes': '2.0.1', '@stellar/stellar-sdk': '16.4.1' })
  assert.equal(pkg.devDependencies, undefined)
  assert.deepEqual(pkg.pnpm.overrides, APPROVED_OVERRIDES)
  assert.deepEqual(pkg.pnpm.onlyBuiltDependencies, [])
  for (const k of Object.keys(pkg.scripts)) assert.ok(!/^(pre|post)?install$|^prepare$/.test(k), 'no install hooks')
})

test('.npmrc keeps scripts disabled and engines strict', () => {
  const rc = read('.npmrc').toString('utf8').split('\n')
  for (const l of ['ignore-scripts=true', 'engine-strict=true', 'save-exact=true', 'registry=https://registry.npmjs.org/']) {
    assert.ok(rc.includes(l), l)
  }
})

test('vendored files match PROVENANCE.md', () => {
  const prov = read('vendor/attest-sdk-3.0.0/PROVENANCE.md').toString('utf8')
  const rows = [...prov.matchAll(/^\| `([^`]+)` \| `[^`]+` \| `([0-9a-f]{64})` \| `([0-9a-f]{64})` \|$/gm)]
  assert.equal(rows.length, 5)
  for (const [, file, , vendored] of rows) assert.equal(sha(path.join('vendor/attest-sdk-3.0.0', file)), vendored, file)
  const files = []
  const walk = (d) => readdirSync(path.join(root, d)).forEach((f) => {
    const p = path.join(d, f)
    statSync(path.join(root, p)).isDirectory() ? walk(p) : files.push(path.relative('vendor/attest-sdk-3.0.0', p))
  })
  walk('vendor/attest-sdk-3.0.0')
  assert.deepEqual(files.sort(), ['PROVENANCE.md', ...rows.map((r) => r[1])].sort(), 'no unlisted vendored files')
})

test('fixtures match their pinned hashes and are labelled as public test vectors', () => {
  assert.equal(sha('test/fixtures/attest-delegation-fixture.json'), 'b0ca83cf7984beb3fe910667fc9cc05e5fb54c913d32003385a243d23720ce97')
  assert.equal(sha('test/fixtures/attest-issuance-events.json'), 'f4075dcbdb345b3f601fa0e07a7b41c7116f6072e3e2f8e73bcf8387a6bf2b1f')
  const fx = JSON.parse(read('test/fixtures/attest-delegation-fixture.json'))
  assert.match(fx.key_label, /public test vector key, never for Testnet/)
  const readme = read('test/fixtures/README.md').toString('utf8')
  assert.match(readme, /PUBLIC test-vector/)
  assert.match(readme, /excluded from operational signing/)
})

const ALLOWED_IMPORTS = new Set([
  'node:crypto', 'node:fs', 'node:util', 'node:module',
  '@stellar/stellar-sdk/base', '@noble/curves/bls12-381.js', '@noble/curves/abstract/weierstrass.js',
  '@noble/hashes/sha2.js', '@noble/hashes/sha3.js',
])

function sources() {
  const out = []
  const walk = (d) => readdirSync(path.join(root, d)).forEach((f) => {
    const p = path.join(d, f)
    if (statSync(path.join(root, p)).isDirectory()) walk(p)
    else if (/\.(mjs|ts)$/.test(f)) out.push(p)
  })
  for (const d of ['bin', 'src', 'vendor']) walk(d)
  return out
}

test('static import allowlist: no network client, no process spawning, no environment reads', () => {
  const files = sources()
  assert.ok(files.length >= 13)
  for (const f of files) {
    const text = read(f).toString('utf8')
    const specs = [...text.matchAll(/(?:^|\n)\s*(?:import|export)\s[^'"]*?from\s+['"]([^'"]+)['"]|(?:^|\n)\s*import\s+['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)/g)]
      .map((m) => m[1] ?? m[2] ?? m[3])
    for (const s of specs) {
      assert.ok(ALLOWED_IMPORTS.has(s) || s.startsWith('./') || s.startsWith('../'), `${f}: import ${s}`)
    }
    assert.ok(!/\brequire\s*\(/.test(text), `${f}: require()`)
    assert.ok(!/process\.env/.test(text), `${f}: reads the environment`)
    if (f !== path.join('src', 'net-guard.mjs')) {
      assert.ok(!/process\.(binding|_linkedBinding|dlopen)\b|internalBinding/.test(text), `${f}: low-level binding or native addon API`)
    }
    assert.ok(!/\b(fetch|XMLHttpRequest|WebSocket)\s*\(/.test(text.replace(/registerHooks[\s\S]*$/, '')), `${f}: network API call`)
  }
})

// L-01: the repository's gitleaks exception (.gitleaks.toml at the repository
// root). The actual scanner controls (gitleaks 8.30.1, dir and git modes) are
// recorded in the private review evidence; this test pins the configuration
// shape and evaluates its patterns. Assertion messages never include the
// test-vector value.
test('gitleaks exception: default rules, one rule-targeted AND allowlist bound to the fixture path and the exact published value', () => {
  const cfgPath = path.resolve(root, '../../.gitleaks.toml')
  const cfg = readFileSync(cfgPath, 'utf8')
  const body = cfg.split('\n').filter((l) => !l.startsWith('#')).join('\n')
  assert.match(body, /^\[extend\]\nuseDefault = true$/m)
  assert.equal((body.match(/^\[\[allowlists\]\]$/gm) ?? []).length, 1, 'exactly one [[allowlists]] entry')
  assert.ok(!/^\[allowlist\]$/m.test(body) && !/^\[\[rules\]\]$/m.test(body), 'no global [allowlist] and no custom rules')
  assert.ok(!/stopwords|commits|useDefault = false|disabledRules/i.test(body), 'no stopwords, commit allowlists or disabled rules')
  assert.match(body, /^targetRules = \["generic-api-key"\]$/m, 'rule-targeted: not a global (file-skipping) allowlist')
  assert.match(body, /^condition = "AND"$/m)
  assert.match(body, /^regexTarget = "match"$/m)
  const paths = [...body.matchAll(/^paths = \['''(.+)'''\]$/gm)].map((m) => m[1])
  const regexes = [...body.matchAll(/^regexes = \['''(.+)'''\]$/gm)].map((m) => m[1])
  assert.equal(paths.length, 1)
  assert.equal(regexes.length, 1)
  const pathRe = new RegExp(paths[0])
  const FIXTURE = 'tools/attest-signer/test/fixtures/attest-delegation-fixture.json'
  assert.ok(pathRe.test(FIXTURE))
  for (const p of ['tools/attest-signer/test/fixtures/copy-of-fixture.json', 'tools/attest-signer/test/fixtures/attest-delegation-fixture.json.bak',
    'x/tools/attest-signer/test/fixtures/attest-delegation-fixture.json', 'tools/attest-signer/src/core.mjs']) {
    assert.ok(!pathRe.test(p), `path pattern must not match ${p}`)
  }
  const re = new RegExp(regexes[0])
  const v = fx.bls_private_key_hex
  const other = createHash('sha256').update('replacement').digest('hex')
  assert.ok(re.test(`bls_private_key_hex":"${v}"`), 'the exact published value in its field is exempt (positive control)')
  assert.ok(!re.test(`bls_private_key_hex":"${other}"`), 'a replacement value is not exempt')
  assert.ok(!re.test(`other_secret_key_hex":"${v}"`), 'the same value in another field is not exempt')
  assert.ok(!re.test(`bls_private_key_hex":"${v}0"`) && !re.test(`bls_private_key_hex":"${v.slice(1)}"`), 'no prefix or suffix variants')
  assert.ok(!re.test(`xbls_private_key_hex":"${v}"`), 'anchored at the start')
  // The fixture still carries that value at that field (so the exception is not stale).
  assert.ok(read('test/fixtures/attest-delegation-fixture.json').toString('utf8').includes(`"bls_private_key_hex":"${v}",`))
})
