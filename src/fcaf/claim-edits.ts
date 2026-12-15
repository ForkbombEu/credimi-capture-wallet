import type { SdJwtVcSignOptions } from "@credo-ts/core";
import { isRecord } from "../shared/json.js";
import type { ClaimEdits, ClaimSetEdit } from "../types.js";

/** Claims `@sd-jwt/sd-jwt-vc` refuses to place in a Disclosure ("Cannot disclose protected field"). */
const PROTECTED_FROM_DISCLOSURE = ["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "status"];
/**
 * Claims Credo-TS or the SD-JWT library write themselves, so an edit would be overwritten, plus
 * `vct`: Credo-TS refuses to issue a credential whose `vct` differs from the one the credential
 * configuration advertises.
 */
const CREDO_OWNED = ["iss", "cnf", "vct", "_sd", "_sd_alg", "..."];
/** Claims Credo-TS refuses to issue without. */
const REQUIRED = ["vct", "iss", "cnf", "iat"];

export type ClaimEditsResult =
  | { ok: true; value: ClaimEdits | undefined }
  | { ok: false; description: string };

/**
 * Validates untrusted `claim_edits` input against what Credo-TS can sign. Credo-TS 0.8 requires the
 * advertised `vct` and refuses to put a protected claim in a Disclosure, so those edits are refused
 * here with a reason rather than accepted and then failing at issuance.
 */
export function parseClaimEdits(value: unknown): ClaimEditsResult {
  if (value === undefined) return { ok: true, value: undefined };
  if (!isRecord(value)) return refuse("claim_edits must be an object");
  const unknown = Object.keys(value).filter(
    (member) => !["set", "omit", "selective_disclosure"].includes(member),
  );
  if (unknown.length > 0) return refuse(`unknown claim_edits member: ${unknown[0]}`);

  const set: ClaimSetEdit[] = [];
  if (value.set !== undefined) {
    if (!Array.isArray(value.set)) return refuse("claim_edits.set must be an array");
    for (const entry of value.set as unknown[]) {
      const edit = parseSetEntry(entry);
      if (typeof edit === "string") return refuse(edit);
      set.push(edit);
    }
  }
  const omit = value.omit;
  if (omit !== undefined && !(Array.isArray(omit) && omit.every(isClaimName))) {
    return refuse("claim_edits.omit must be an array of claim names");
  }
  const omitted: string[] = omit ?? [];
  const required = omitted.find((name) => REQUIRED.includes(name));
  if (required) return refuse(`claim ${required} cannot be omitted: Credo-TS always issues it`);
  const names = [...set.map((edit) => edit.name), ...omitted];
  if (new Set(names).size !== names.length) {
    return refuse("each claim may be named once across claim_edits.set and claim_edits.omit");
  }
  if (value.selective_disclosure !== undefined) {
    if (value.selective_disclosure !== false) {
      return refuse("claim_edits.selective_disclosure may only be false");
    }
    if (set.some((edit) => edit.sd === true)) {
      return refuse("selective_disclosure false cannot be combined with sd true");
    }
  }
  const edits: ClaimEdits = {
    ...(set.length > 0 ? { set } : {}),
    ...(omitted.length > 0 ? { omit: omitted } : {}),
    ...(value.selective_disclosure === false ? { selective_disclosure: false as const } : {}),
  };
  return Object.keys(edits).length === 0
    ? refuse("claim_edits must change something")
    : { ok: true, value: edits };
}

function parseSetEntry(entry: unknown): ClaimSetEdit | string {
  if (!isRecord(entry)) return "claim_edits.set entries must be objects";
  const unknown = Object.keys(entry).filter((member) => !["name", "value", "sd"].includes(member));
  if (unknown.length > 0) return `unknown claim_edits.set member: ${unknown[0]}`;
  const { name, value, sd } = entry;
  if (!isClaimName(name)) return "claim_edits.set entries need a non-empty string name";
  if (value === undefined) return `claim ${name} needs a value`;
  if (sd !== undefined && typeof sd !== "boolean") return `sd of claim ${name} must be a boolean`;
  if (CREDO_OWNED.includes(name)) return `claim ${name} is written by Credo-TS and cannot be set`;
  if (sd === true && PROTECTED_FROM_DISCLOSURE.includes(name)) {
    return `claim ${name} cannot be selectively disclosable: Credo-TS refuses to sign it in a Disclosure`;
  }
  return { name, value, ...(sd === undefined ? {} : { sd }) };
}

function isClaimName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function refuse(description: string): { ok: false; description: string } {
  return { ok: false, description };
}

/** Applies validated edits to Credo sign options. Nested disclosure frames of an edited claim are dropped. */
export function applyClaimEdits(
  options: SdJwtVcSignOptions,
  edits: ClaimEdits,
): SdJwtVcSignOptions {
  const payload: Record<string, unknown> = { ...options.payload };
  const frame: Record<string, unknown> = { ...options.disclosureFrame };
  const disclosed = new Set<unknown>(options.disclosureFrame?._sd ?? []);
  for (const name of edits.omit ?? []) {
    delete payload[name];
    delete frame[name];
    disclosed.delete(name);
  }
  for (const { name, value, sd } of edits.set ?? []) {
    payload[name] = value;
    delete frame[name];
    if (sd === true) disclosed.add(name);
    if (sd === false) disclosed.delete(name);
  }
  const disclosureFrame =
    edits.selective_disclosure === false ? undefined : { ...frame, _sd: [...disclosed] };
  return {
    ...options,
    payload: payload as SdJwtVcSignOptions["payload"],
    disclosureFrame: disclosureFrame as SdJwtVcSignOptions["disclosureFrame"],
  };
}
