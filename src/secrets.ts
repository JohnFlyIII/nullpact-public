// The last guard of the agent's keys: no text that holds one leaves this machine, whoever talked the agent into it.

import { toB64u, toHex } from './protocol/index.ts';

const inHex = (text: string) => text.toLowerCase().replace(/[^0-9a-f]/g, '');
// without its two signs, which differ between the kinds of base64 and are marks elsewhere
const inBase64 = (text: string) => text.replace(/[^A-Za-z0-9]/g, '');

/** Whether the text spells one of these keys in hex or base64, also with spaces, line breaks or marks between. */
export function holdsKey(text: string, keys: Uint8Array[]): boolean {
  const [hex, base64] = [inHex(text), inBase64(text)];
  return keys.some((key) => hex.includes(toHex(key)) || base64.includes(inBase64(toB64u(key))));
}
