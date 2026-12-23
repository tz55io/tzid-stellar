// Strict JSON reader for every file the tool consumes.
//
// Accepted: objects, arrays and strings only. Numbers, booleans and null are
// refused, so every integer arrives as a decimal string and is parsed to
// BigInt by the validators (never through a JS number). Duplicate keys, a
// byte-order mark, trailing data and deep nesting are refused. Objects are
// created without a prototype.

import { refuse } from './errors.mjs'
import { MAX_JSON_BYTES } from './constants.mjs'

const ESCAPES = new Map([['"', '"'], ['\\', '\\'], ['/', '/'], ['b', '\b'], ['f', '\f'], ['n', '\n'], ['r', '\r'], ['t', '\t']])
const MAX_DEPTH = 3

export function parseStrictJson(text, maxBytes = MAX_JSON_BYTES) {
  if (typeof text !== 'string') refuse('E_JSON', 'input is not text')
  if (Buffer.byteLength(text, 'utf8') > maxBytes) refuse('E_JSON', 'input exceeds the size limit')
  let i = 0
  const bad = () => refuse('E_JSON', 'malformed or unsupported JSON (only objects, arrays and strings are accepted)')
  const ws = () => {
    while (i < text.length && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++
  }

  function str() {
    if (text[i] !== '"') bad()
    i++
    let out = ''
    for (;;) {
      if (i >= text.length) bad()
      const c = text[i++]
      if (c === '"') return out
      if (c === '\\') {
        const e = text[i++]
        if (ESCAPES.has(e)) out += ESCAPES.get(e)
        else if (e === 'u') {
          const h = text.slice(i, i + 4)
          if (!/^[0-9a-fA-F]{4}$/.test(h)) bad()
          out += String.fromCharCode(parseInt(h, 16))
          i += 4
        } else bad()
      } else if (c < ' ') bad()
      else out += c
    }
  }

  function value(depth) {
    if (depth > MAX_DEPTH) bad()
    ws()
    const c = text[i]
    if (c === '"') return str()
    if (c === '{') {
      i++
      const o = Object.create(null)
      ws()
      if (text[i] === '}') { i++; return o }
      for (;;) {
        ws()
        const k = str()
        if (Object.prototype.hasOwnProperty.call(o, k)) refuse('E_JSON', 'duplicate key')
        ws()
        if (text[i++] !== ':') bad()
        o[k] = value(depth + 1)
        ws()
        const d = text[i++]
        if (d === '}') return o
        if (d !== ',') bad()
      }
    }
    if (c === '[') {
      i++
      const a = []
      ws()
      if (text[i] === ']') { i++; return a }
      for (;;) {
        a.push(value(depth + 1))
        ws()
        const d = text[i++]
        if (d === ']') return a
        if (d !== ',') bad()
      }
    }
    return bad()
  }

  const v = value(0)
  ws()
  if (i !== text.length) bad()
  return v
}

export function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === null
}

// Exactly these keys, in any order. Unknown keys are reported without their
// name, because a key could carry arbitrary (possibly secret) text.
export function requireExactKeys(obj, keys, what) {
  if (!isPlainObject(obj)) refuse('E_INPUT', `${what} must be a JSON object`)
  for (const k of keys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) refuse('E_INPUT', `${what}: missing field ${k}`)
  }
  for (const k of Object.keys(obj)) {
    if (!keys.includes(k)) refuse('E_INPUT', `${what}: unexpected field`)
  }
}
