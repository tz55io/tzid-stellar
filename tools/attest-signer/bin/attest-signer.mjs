#!/usr/bin/env node
// Entry point. The network guard is installed before any other module loads.
import '../src/net-guard.mjs'

const { main } = await import('../src/cli.mjs')
process.exitCode = main(process.argv.slice(2))
