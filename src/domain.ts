// Host names (A.3, N17, N19).

const LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const LETTER_FIRST = /^[a-z]/;
const MAX_LABEL = 63;
const MAX_HOST = 253;

/**
 * A.3: a host of two or more dot-separated labels of lowercase `a-z`, `0-9` and `-`, each of 1 to 63
 * characters, no label starting or ending with `-`, the last label starting with a letter, the host at most
 * 253 characters. N17 gives an ascription domain this form, N19 a file entry's `provider`.
 */
export function isDomainName(host: string): boolean {
  if (host.length > MAX_HOST) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((label) => label.length <= MAX_LABEL && LABEL.test(label))) return false;
  return LETTER_FIRST.test(labels[labels.length - 1]!);
}

// RFC 3986 (rfc3986.txt, sha256 3102dae4b68cebe4): pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
// (:2776); query = *( pchar / "/" / "?" ) (:2778).
const PCHAR = "(?:[A-Za-z0-9\\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})";
const AFTER_HOST = new RegExp(`^(?:/(?:${PCHAR}|/)*)?(?:\\?(?:${PCHAR}|[/?])*)?$`);

/**
 * N9: the URL a key file names as its key set is "`https://`, then a host in the form A.3
 * gives for `iss`, then nothing or a path that begins with `/`, then an optional query, with no fragment, made
 * only of the characters RFC 3986 allows there". The host is read off the string, never through a URL parser:
 * so no port, no user information, no uppercase letter, no percent-encoding and no trailing dot in it.
 * Returns the host, or null.
 */
export function keySetUrlHost(url: string): string | null {
  if (!url.startsWith("https://")) return null;
  const rest = url.slice("https://".length);
  const end = rest.search(/[/?#]/);
  const host = end < 0 ? rest : rest.slice(0, end);
  if (!isDomainName(host)) return null;
  return AFTER_HOST.test(end < 0 ? "" : rest.slice(end)) ? host : null;
}

const NEVER_FETCHED = new Set(["invalid", "test", "localhost"]);

/**
 * N19: "A relying party MUST NOT fetch from a host whose last label is `invalid`, `test` or
 * `localhost`, whether it is the ascription domain, the provider's domain or a host that a key file names".
 * The last label is taken after the last dot, compared in lower case; trailing dots are not a label.
 */
export function isNeverFetchedHost(host: string): boolean {
  // A host that a key file names may be written with a trailing dot (`keys.localhost.`); the dot is no label.
  const name = host.replace(/\.+$/, "");
  return NEVER_FETCHED.has(name.slice(name.lastIndexOf(".") + 1).toLowerCase());
}
