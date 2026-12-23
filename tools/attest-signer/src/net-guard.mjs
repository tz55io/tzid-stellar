// Application-level, in-process defence in depth for an offline tool.
// Installed by bin/attest-signer.mjs before any other module is loaded:
// - refuses to resolve network, process-spawning and worker modules (a
//   module.registerHooks resolve hook, for import and require alike);
// - replaces the global network APIs with functions that throw;
// - replaces process.binding, process._linkedBinding and process.dlopen with
//   functions that throw (low-level bindings and native addons).
//
// What this is NOT: an operating-system sandbox. It runs inside the same
// process as the code it constrains, so it guards against accidental or
// incidental network use by this tool and its loaded dependencies, not against
// deliberately hostile code (which could, for example, reach other Node
// internals). OS-level isolation, such as running the gated scripts on a host
// or in a sandbox without network access, is a host control.
//
// The supply-chain test separately checks, statically, that no source or
// vendored file imports anything outside an allowlist or references these
// low-level APIs; the CLI test checks the loaded module graph at runtime.

import { registerHooks } from 'node:module'

export const BLOCKED_MODULES = Object.freeze([
  'net', 'tls', 'http', 'https', 'http2', 'dgram', 'dns', 'child_process', 'worker_threads', 'cluster', 'inspector',
])

const blocked = new Set(BLOCKED_MODULES)
const fail = () => {
  throw new Error('attest-signer: network access is disabled')
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    const name = (specifier.startsWith('node:') ? specifier.slice(5) : specifier).split('/')[0]
    if (blocked.has(name)) throw new Error('attest-signer: blocked module')
    return nextResolve(specifier, context)
  },
})

for (const k of ['fetch', 'WebSocket', 'EventSource', 'XMLHttpRequest']) {
  Object.defineProperty(globalThis, k, { value: fail, writable: false, configurable: false, enumerable: false })
}

const failLowLevel = () => {
  throw new Error('attest-signer: low-level bindings are disabled')
}
for (const k of ['binding', '_linkedBinding', 'dlopen']) {
  Object.defineProperty(process, k, { value: failLowLevel, writable: false, configurable: false, enumerable: false })
}
