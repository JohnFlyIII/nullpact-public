// A refusal of a wire format, named by the machine code the spec gives it (Part II; Appendix C lists them). `code` is
// the interface; the message is for people and carries no key, id or other request content.

export class ProtocolError extends Error {
  readonly code: string;
  constructor(code: string, detail: string) {
    super(`${code}: ${detail}`);
    this.code = code;
  }
}
