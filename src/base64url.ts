// Unpadded base64url (RFC 7515 section 2), strict on input: no character outside the alphabet, no padding.
//
// A.2: "A base64url value is the one unpadded encoding of its bytes: decoding it and
// encoding the result gives the same characters." So a string whose unused last bits are not zero (`QR` for
// `QQ`) is not a base64url value, and neither is one whose length leaves 1 when divided by 4. This is the
// only decoder in the package: every place that reads base64url reads it through here.

const ALPHABET = /^[A-Za-z0-9_-]*$/;

export function isBase64url(s: string): boolean {
  return ALPHABET.test(s) && Buffer.from(s, "base64url").toString("base64url") === s;
}

export function decodeBase64url(s: string): Uint8Array | null {
  if (!isBase64url(s)) return null;
  return new Uint8Array(Buffer.from(s, "base64url"));
}

export function encodeBase64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Decodes UTF-8, refusing ill-formed input. A byte order mark is kept, so a JSON reader will refuse it. */
export function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
}
