import { loadIssuerFederationJwks, loadVerifierFederationJwks } from "../config/key-material.js";
import { verifierEntityId } from "../config/verifier-identity.js";
import type { ResolvedIssuerConfiguration } from "../configurations/types.js";
import type { AppConfig, JsonRecord } from "../types.js";

export function issuerFederationRegistration(issuer: ResolvedIssuerConfiguration): JsonRecord {
  return {
    entity_id: issuer.issuerIdentifier,
    enabled: true,
    entity_types: ["openid_credential_issuer", "oauth_authorization_server"],
    jwks: loadIssuerFederationJwks(issuer),
    constraints: { max_path_length: 0 },
  };
}

export function verifierFederationRegistration(config: AppConfig): JsonRecord {
  return {
    entity_id: verifierEntityId(config),
    enabled: true,
    entity_types: ["openid_credential_verifier"],
    jwks: loadVerifierFederationJwks(config),
    constraints: { max_path_length: 0 },
  };
}
