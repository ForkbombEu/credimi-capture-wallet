import { createHash, randomBytes } from "node:crypto";
import { SDJwtInstance } from "@sd-jwt/core";
import { editClaims } from "../fcaf/claim-edits.js";
import type { ClaimEdits } from "../types.js";

/**
 * Signs SD-JWT VCs with `@sd-jwt/core` directly. Credo-TS signs through `@sd-jwt/sd-jwt-vc`, which
 * refuses a missing or non-string `vct` and any protected claim in a Disclosure; these are exactly
 * the defects an FCAF case needs to issue, so this path exists only for edits Credo-TS cannot sign
 * (`needsSdJwtCore`). Keys and the certificate chain still come from Credo-TS: the header of the
 * credential Credo-TS signed is reused, and `sign` is Credo's key management.
 */
const hasher = (data: string | ArrayBuffer, alg: string): Uint8Array =>
  createHash(alg.replace("-", ""))
    .update(typeof data === "string" ? data : Buffer.from(data))
    .digest();

/**
 * Re-issues a credential Credo-TS signed, with claim edits applied and the JOSE header replaced by
 * `header`. The holder binding, issuer and every claim not named by an edit are carried over.
 *
 * Only top-level Disclosures survive: the claims are read back fully expanded, so a credential
 * with nested disclosure frames would lose them.
 *
 * @param sign Signs the JWS signing input, returning the base64url signature.
 */
export async function resignSdJwtVc(options: {
  compact: string;
  edits?: ClaimEdits;
  /** Maps the header Credo-TS signed with to the one to sign with; `alg` must stay ES256. */
  header?: (header: Record<string, unknown>) => Record<string, unknown>;
  sign: (signingInput: string) => Promise<string>;
}): Promise<string> {
  const reader = new SDJwtInstance({ hasher });
  const decoded = await reader.decode(options.compact);
  const { _sd_alg: digestAlgorithm, ...claims } = (await reader.getClaims(
    options.compact,
  )) as Record<string, unknown>;
  const signed = decoded.jwt?.header ?? {};
  const header = options.header?.(signed) ?? signed;
  const topLevel = (decoded.disclosures ?? []).flatMap((disclosure) =>
    disclosure.key !== undefined && disclosure.key in claims ? [disclosure.key] : [],
  );
  const edited = editClaims(claims, topLevel, options.edits ?? {});
  const writer = new SDJwtInstance({
    hasher,
    saltGenerator: (length) => randomBytes(length).toString("base64url"),
    hashAlg: typeof digestAlgorithm === "string" ? (digestAlgorithm as "sha-256") : "sha-256",
    signer: options.sign,
    signAlg: String(header.alg),
  });
  // The library types a frame by claim name; a plain `_sd` list of top-level names is valid.
  const frame = (
    edited.selectiveDisclosure ? { _sd: [...edited.disclosed] } : undefined
  ) as Parameters<typeof writer.issue>[1];
  return writer.issue(edited.claims, frame, { header });
}
