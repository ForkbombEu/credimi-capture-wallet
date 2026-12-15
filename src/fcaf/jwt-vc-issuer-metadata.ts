import { isRecord } from "../shared/json.js";
import type { JsonRecord, JwtVcIssuerMetadataCapture } from "../types.js";
import {
  type DocumentInput,
  type Variables,
  parseDocuments,
  renderDocuments,
} from "./hosted-documents.js";

const JWT_VC_ISSUER_SIGNING_KEYS = ["issuer", "unrelated"] as const;
const JWT_VC_ISSUER_KIDS = ["match", "mismatch", "omit"] as const;
const DELIVERIES = ["jwks", "jwks_uri"] as const;

/** The `kid` of a credential that names a key the published metadata does not contain. */
const MISMATCHED_KID = "credimi-unknown-kid";

/** A validated `jwt_vc_issuer_metadata` request. */
export interface JwtVcIssuerMetadataInput {
  /** A URL not hosted here, so the Wallet is sent to an address this service does not serve. */
  iss?: string;
  issTrailingSlash: boolean;
  signingKey: (typeof JWT_VC_ISSUER_SIGNING_KEYS)[number];
  kid: (typeof JWT_VC_ISSUER_KIDS)[number];
  delivery: (typeof DELIVERIES)[number];
  documents: Record<string, DocumentInput>;
}

export type JwtVcIssuerMetadataResult =
  | { ok: true; value: JwtVcIssuerMetadataInput | undefined }
  | { ok: false; description: string };

/** The `iss` of a credential whose JWT VC Issuer Metadata this service hosts. */
function hostedIssuer(baseUrl: string, sessionId: string, trailingSlash: boolean): string {
  return `${baseUrl}/jwt-vc-issuers/${sessionId}${trailingSlash ? "/" : ""}`;
}

/**
 * Where the Wallet finds the metadata of `iss` (SD-JWT VC Section 3.5): the well-known segment is
 * inserted between host and path, after any terminating `/` of the path is removed.
 */
function wellKnownUrl(baseUrl: string, sessionId: string): string {
  return `${baseUrl}/.well-known/jwt-vc-issuer/jwt-vc-issuers/${sessionId}`;
}

/** Validates untrusted `jwt_vc_issuer_metadata` input. `{}` selects every default. */
export function parseJwtVcIssuerMetadata(value: unknown): JwtVcIssuerMetadataResult {
  if (value === undefined) return { ok: true, value: undefined };
  if (!isRecord(value)) return refuse("jwt_vc_issuer_metadata must be an object");
  const unknown = Object.keys(value).find(
    (member) =>
      ![
        "iss",
        "iss_trailing_slash",
        "signing_key",
        "kid",
        "metadata_delivery",
        "documents",
      ].includes(member),
  );
  if (unknown) return refuse(`unknown jwt_vc_issuer_metadata member: ${unknown}`);

  const signingKey = JWT_VC_ISSUER_SIGNING_KEYS.find(
    (candidate) => candidate === (value.signing_key ?? "issuer"),
  );
  if (!signingKey)
    return refuse(`signing_key must be one of ${JWT_VC_ISSUER_SIGNING_KEYS.join(", ")}`);
  const kid = JWT_VC_ISSUER_KIDS.find((candidate) => candidate === (value.kid ?? "match"));
  if (!kid) return refuse(`kid must be one of ${JWT_VC_ISSUER_KIDS.join(", ")}`);
  const delivery = DELIVERIES.find(
    (candidate) => candidate === (value.metadata_delivery ?? "jwks"),
  );
  if (!delivery) return refuse(`metadata_delivery must be one of ${DELIVERIES.join(", ")}`);
  if (value.iss_trailing_slash !== undefined && value.iss_trailing_slash !== true) {
    return refuse("iss_trailing_slash may only be true");
  }
  let iss: string | undefined;
  if (value.iss !== undefined) {
    iss = typeof value.iss === "string" ? httpUrlOrUndefined(value.iss) : undefined;
    if (!iss) return refuse("iss must be an absolute http or https URL");
    const hosted = ["iss_trailing_slash", "metadata_delivery", "documents"].find(
      (member) => value[member] !== undefined,
    );
    if (hosted)
      return refuse(`${hosted} describes metadata this service hosts, which a custom iss is not`);
  }
  let documents: Record<string, DocumentInput> = {};
  if (value.documents !== undefined) {
    const parsed = parseDocuments(value.documents);
    if (typeof parsed === "string") return refuse(parsed);
    documents = parsed;
  }
  const input: JwtVcIssuerMetadataInput = {
    ...(iss === undefined ? {} : { iss }),
    issTrailingSlash: value.iss_trailing_slash === true,
    signingKey,
    kid,
    delivery,
    documents,
  };
  try {
    resolveJwtVcIssuerMetadata(input, "validation", "https://validation.invalid", {
      issuerJwk: {},
      unrelatedJwk: {},
    });
  } catch (error) {
    return refuse(error instanceof Error ? error.message : String(error));
  }
  return { ok: true, value: input };
}

function httpUrlOrUndefined(value: string): string | undefined {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:" ? value : undefined;
  } catch {
    return undefined;
  }
}

function refuse(description: string): { ok: false; description: string } {
  return { ok: false, description };
}

/**
 * The credential's `iss`, the `kid` header it carries, and the documents this service hosts. The
 * `metadata` document is served at the well-known URL and is generated unless the test supplies
 * it; when it delivers a `jwks_uri`, the `jwks` document is generated the same way. Test
 * documents may use `{{iss}}`, `{{jwks}}` (the issuer's public key set) and `{{unrelated_jwks}}`
 * (a set of one key that signed nothing).
 */
export function resolveJwtVcIssuerMetadata(
  input: JwtVcIssuerMetadataInput,
  sessionId: string,
  baseUrl: string,
  keys: { issuerJwk: JsonRecord; unrelatedJwk: JsonRecord },
): JwtVcIssuerMetadataCapture {
  const kidHeader =
    input.kid === "match"
      ? keys.issuerJwk.kid
      : input.kid === "mismatch"
        ? MISMATCHED_KID
        : undefined;
  const common = {
    signing_key: input.signingKey,
    kid: input.kid,
    ...(typeof kidHeader === "string" ? { kid_header: kidHeader } : {}),
  };
  if (input.iss !== undefined) return { iss: input.iss, ...common, documents: {} };

  const iss = hostedIssuer(baseUrl, sessionId, input.issTrailingSlash);
  const generated: Record<string, DocumentInput> = {
    metadata: {
      body:
        input.delivery === "jwks"
          ? { issuer: "{{iss}}", jwks: "{{jwks}}" }
          : { issuer: "{{iss}}", jwks_uri: "{{url:jwks}}" },
      status: 200,
      content_type: "application/json",
    },
    ...(input.delivery === "jwks"
      ? {}
      : { jwks: { body: "{{jwks}}", status: 200, content_type: "application/json" } }),
  };
  const variables: Variables = {
    iss,
    jwks: { keys: [keys.issuerJwk] },
    unrelated_jwks: { keys: [keys.unrelatedJwk] },
  };
  const documents = renderDocuments(
    { ...generated, ...input.documents },
    (name) =>
      name === "metadata"
        ? wellKnownUrl(baseUrl, sessionId)
        : `${baseUrl}/jwt-vc-issuers/${sessionId}/${name}`,
    variables,
  );
  return { iss, well_known_url: wellKnownUrl(baseUrl, sessionId), ...common, documents };
}
