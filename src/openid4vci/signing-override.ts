import { generateSigningKey } from "../config/fixture-certificates.js";
import type { AppConfig, JsonRecord, SessionCapture } from "../types.js";
import { generateSigningChain } from "./signing-chain.js";

/**
 * How a session's credential is signed when it is not signed by the issuer certificate's key and
 * header: under a test certificate chain, or through JWT VC Issuer Metadata. Absent means neither.
 */
export interface SigningOverride {
  /** The key that signs, when it is not the issuer's; otherwise the issuer key signs. */
  privateJwk?: JsonRecord;
  /** The JOSE header to sign with, derived from the one Credo-TS signed with. */
  header: (signed: Record<string, unknown>) => Record<string, unknown>;
  /** Records what was generated, once the credentials are signed. */
  record: () => void;
}

export async function signingOverride(
  session: Pick<SessionCapture, "signing_chain" | "jwt_vc_issuer_metadata">,
  issuerConfig: AppConfig,
): Promise<SigningOverride | undefined> {
  const chain = session.signing_chain;
  if (chain) {
    const material = await generateSigningChain(issuerConfig, chain.variant);
    return {
      privateJwk: material.privateJwk,
      header: ({ kid: _kid, ...header }) => ({ ...header, x5c: material.x5c }),
      record: () => {
        chain.certificates = material.certificates;
      },
    };
  }
  const issuer = session.jwt_vc_issuer_metadata;
  if (!issuer) return undefined;
  return {
    ...(issuer.signing_key === "unrelated"
      ? { privateJwk: (await generateSigningKey()).privateJwk }
      : {}),
    // Without `x5c` a Wallet has only the metadata to resolve the key; `kid` selects it from there.
    header: ({ kid: _kid, x5c: _x5c, ...header }) => ({
      ...header,
      ...(issuer.kid_header === undefined ? {} : { kid: issuer.kid_header }),
    }),
    record: () => {},
  };
}
