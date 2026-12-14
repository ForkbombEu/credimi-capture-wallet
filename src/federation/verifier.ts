import { type Agent, JwsService, JwtPayload, Kms } from "@credo-ts/core";
import { loadVerifierFederationKeys } from "../config/key-material.js";
import { VERIFIER_KEY_ID, verifierEntityId } from "../config/verifier-identity.js";
import type { AppConfig } from "../types.js";

export interface VerifierFederation {
  encryptionJwk: Kms.KmsJwkPublicEc;
  responseEncryptionKey: Kms.KmsKeyReference;
  signEntityConfiguration(authorityHints: string[]): Promise<string>;
}

/** Wallet Architectures §6.4: protocol keys belong to the verifier, not the top-level JWKS. */
export async function createVerifierFederation(
  config: AppConfig,
  agent: Agent,
): Promise<VerifierFederation> {
  const { federation, encryption, jwks } = loadVerifierFederationKeys(config);
  const signing = await agent.kms.importKey({ privateJwk: federation });
  const response = await agent.kms.importKey({ privateJwk: encryption });
  const { publicKey } = await agent.kms.getPublicKey({ keyId: VERIFIER_KEY_ID });
  const entityId = verifierEntityId(config);
  const algorithms = agent.kms.supportedJwaSignatureAlgorithms({ operation: "verify" });
  const mdoc = Kms.KnownCoseSignatureAlgorithms;
  const cose = [mdoc.ESP256, mdoc.ES256, mdoc.ESP384, mdoc.ES384, mdoc.Ed25519, mdoc.EdDSA];
  const metadata = {
    openid_credential_verifier: {
      jwks: {
        keys: [
          { ...publicKey, kid: VERIFIER_KEY_ID, use: "sig", alg: "ES256" },
          response.publicJwk,
        ],
      },
      encrypted_response_enc_values_supported: ["A128GCM", "A256GCM", "A128CBC-HS256"],
      vp_formats_supported: {
        "dc+sd-jwt": { "sd-jwt_alg_values": algorithms, "kb-jwt_alg_values": algorithms },
        mso_mdoc: { issuerauth_alg_values: cose, deviceauth_alg_values: cose },
      },
    },
  };
  return {
    encryptionJwk: response.publicJwk,
    responseEncryptionKey: { keyId: response.keyId, kmsBackend: response.backend },
    signEntityConfiguration(authorityHints: string[]) {
      const iat = Math.floor(Date.now() / 1000);
      return new JwsService().createJwsCompact(agent.context, {
        key: { keyId: signing.keyId },
        protectedHeaderOptions: { alg: "ES256", typ: "entity-statement+jwt", kid: signing.keyId },
        payload: new JwtPayload({
          iss: entityId,
          sub: entityId,
          iat,
          exp: iat + 3600,
          additionalClaims: { jwks, authority_hints: authorityHints, metadata },
        }),
      });
    },
  };
}
