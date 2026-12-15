// A Refusal is an expected, fail-closed outcome with a fixed code and a fixed
// message. Messages never include input values (any input could be a secret).

export class Refusal extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'Refusal'
    this.code = code
  }
}

export function refuse(code, message) {
  throw new Refusal(code, message)
}
