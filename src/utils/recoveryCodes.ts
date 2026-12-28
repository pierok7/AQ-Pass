/**
 * Parses raw text pasted into a recovery-codes textarea into normalized codes.
 *
 * Supports:
 * - `\r\n`, `\n`, `,`, and `;` entry separators
 * - Multi-column layouts separated by tabs (`\t+`) or 2+ spaces (` {2,}`)
 * - Leading numbered prefixes (`1.`, `2)`, `#1`, `10.`) with optional trailing space
 * - Leading bullet prefixes (`-`, `•`, `*`) followed by whitespace (preserving leading `-` on codes)
 * - Preserving single internal spaces (e.g. Google `1111 2222` codes)
 */
export function parseRecoveryCodesText(text: string): string[] {
  const segments = text.split(/\r?\n|[,;]+/);
  const codes: string[] = [];

  for (const segment of segments) {
    const columns = segment.split(/\t+| {2,}/);
    for (const rawToken of columns) {
      const cleaned = rawToken
        .trim()
        .replace(/^(?:#\d+|\d+[.)])\s*/, '')
        .replace(/^[-•*](?:\s+|$)/, '')
        .trim();
      if (cleaned.length > 0) {
        codes.push(cleaned);
      }
    }
  }

  return codes;
}
