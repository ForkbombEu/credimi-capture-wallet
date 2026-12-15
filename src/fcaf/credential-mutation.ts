import { isRecord } from "../shared/json.js";
import type { CredentialDefect, CredentialMutation, JsonRecord } from "../types.js";

export const CREDENTIAL_DEFECTS: readonly CredentialDefect[] = [
  "omit_trailing_tilde",
  "drop_signature",
  "drop_header",
  "alg_none",
  "corrupt_signature",
  "orphan_disclosure",
  "drop_disclosure",
];

// A fixed salt keeps the orphan Disclosure reproducible; its digest is in no `_sd` array.
const ORPHAN_DISCLOSURE = Buffer.from(
  JSON.stringify(["credimi-orphan-salt", "credimi_orphan_claim", "orphan"]),
).toString("base64url");

/**
 * Validates untrusted `credential_mutation` input. Returns `undefined` when absent and `null` when
 * malformed, so an unknown defect or member is refused rather than silently leaving the credential
 * untouched.
 */
export function credentialMutationOrNull(value: unknown): CredentialMutation | null | undefined {
  if (value === undefined) return undefined;
  if (!isRecord(value) || Object.keys(value).some((member) => member !== "defect")) return null;
  const defect = CREDENTIAL_DEFECTS.find((candidate) => candidate === value.defect);
  return defect ? { defect } : null;
}

/**
 * @internal
 *
 * Breaks one compact SD-JWT VC (`<jwt>~<disclosure>~...~`) as a pure string edit, so the defect is
 * the only difference from the credential Credo-TS signed. Returns `null` when the defect has
 * nothing to act on, for example `drop_disclosure` on a credential without Disclosures.
 */
export function mutateSdJwtCompact(compact: string, defect: CredentialDefect): string | null {
  const [jwt = "", ...rest] = compact.split("~");
  const [header = "", payload = "", signature = ""] = jwt.split(".");
  const disclosures = rest.slice(0, -1);
  const tail = rest.at(-1) ?? "";
  const join = (issuerSigned: string, parts: string[] = disclosures) =>
    [issuerSigned, ...parts, tail].join("~");

  switch (defect) {
    case "omit_trailing_tilde":
      return compact.endsWith("~") ? compact.slice(0, -1) : null;
    case "drop_signature":
      return join(`${header}.${payload}`);
    case "drop_header":
      return join(`${payload}.${signature}`);
    case "alg_none": {
      const decoded: unknown = JSON.parse(Buffer.from(header, "base64url").toString("utf8"));
      if (!isRecord(decoded)) return null;
      const noneHeader = Buffer.from(JSON.stringify({ ...decoded, alg: "none" })).toString(
        "base64url",
      );
      return join(`${noneHeader}.${payload}.`);
    }
    case "corrupt_signature": {
      // Replacing a middle character keeps the segment valid base64url, of the same length.
      const middle = Math.floor(signature.length / 2);
      if (signature.length === 0) return null;
      const flipped = signature[middle] === "A" ? "B" : "A";
      return join(
        `${header}.${payload}.${signature.slice(0, middle)}${flipped}${signature.slice(middle + 1)}`,
      );
    }
    case "orphan_disclosure":
      return join(jwt, [...disclosures, ORPHAN_DISCLOSURE]);
    case "drop_disclosure":
      return disclosures.length > 0 ? join(jwt, disclosures.slice(1)) : null;
  }
}

/**
 * Applies the defect to every `credentials[].credential` of a Credential Response body. Anything
 * that is not a JSON Credential Response carrying compact strings is left exactly as it was.
 */
export function mutateCredentialResponseBody(
  body: string,
  defect: CredentialDefect,
): { body: string; mutated: number } {
  let json: unknown;
  try {
    json = JSON.parse(body);
  } catch {
    return { body, mutated: 0 };
  }
  if (!isRecord(json) || !Array.isArray(json.credentials)) return { body, mutated: 0 };
  let mutated = 0;
  const credentials = json.credentials.map((entry: unknown): unknown => {
    if (!isRecord(entry) || typeof entry.credential !== "string") return entry;
    const broken = mutateSdJwtCompact(entry.credential, defect);
    if (broken === null) return entry;
    mutated += 1;
    return { ...(entry as JsonRecord), credential: broken };
  });
  return mutated === 0
    ? { body, mutated }
    : { body: JSON.stringify({ ...json, credentials }), mutated };
}
