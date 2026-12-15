import type { SdJwtVcSignOptions } from "@credo-ts/core";
import { isRecord } from "../shared/json.js";
import type { ClaimEdits, ClaimSetEdit, JsonRecord, SessionCapture } from "../types.js";

/** Claims `@sd-jwt/sd-jwt-vc`, and so Credo-TS, refuses to place in a Disclosure. */
const PROTECTED_FROM_DISCLOSURE = ["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "status"];
/**
 * Claims Credo-TS writes or checks itself: it overwrites `iss` and `cnf`, refuses a missing or
 * non-string `vct`, and refuses to issue a `vct` other than the one the credential configuration
 * advertises. Editing one of them, or omitting `iat`, needs `@sd-jwt/core` (see `needsSdJwtCore`).
 */
const CREDO_CONTROLLED = ["iss", "cnf", "vct"];
/** Written by the SD-JWT library from the disclosure frame; no edit can address them. */
const LIBRARY_RESERVED = ["_sd", "_sd_alg", "..."];

export type ClaimEditsResult =
  | { ok: true; value: ClaimEdits | undefined }
  | { ok: false; description: string };

/**
 * Whether Credo-TS cannot sign these edits. Everything else is applied to Credo's own sign
 * options; only these are signed with `@sd-jwt/core`, which has none of Credo's restrictions.
 */
export function needsSdJwtCore(edits: ClaimEdits | undefined): boolean {
  if (!edits) return false;
  return (
    (edits.set ?? []).some(
      ({ name, sd }) =>
        CREDO_CONTROLLED.includes(name) ||
        (sd === true && PROTECTED_FROM_DISCLOSURE.includes(name)),
    ) || (edits.omit ?? []).some((name) => [...CREDO_CONTROLLED, "iat"].includes(name))
  );
}

/**
 * Validates untrusted `claim_edits` input. Edits Credo-TS cannot sign are accepted too, and signed
 * with `@sd-jwt/core` instead.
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
  const reserved = omitted.find((name) => LIBRARY_RESERVED.includes(name));
  if (reserved) return refuse(`claim ${reserved} is written by the SD-JWT library`);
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
  const unknown = Object.keys(entry).filter(
    (member) => !["name", "value", "merge", "sd"].includes(member),
  );
  if (unknown.length > 0) return `unknown claim_edits.set member: ${unknown[0]}`;
  const { name, value, merge, sd } = entry;
  if (!isClaimName(name)) return "claim_edits.set entries need a non-empty string name";
  if (sd !== undefined && typeof sd !== "boolean") return `sd of claim ${name} must be a boolean`;
  if (LIBRARY_RESERVED.includes(name)) return `claim ${name} is written by the SD-JWT library`;
  if (merge !== undefined && (!isRecord(merge) || Object.keys(merge).length === 0)) {
    return `merge of claim ${name} must be a non-empty object`;
  }
  if (merge !== undefined && value !== undefined) {
    return `claim ${name} cannot have both a value and a merge`;
  }
  if (value === undefined && merge === undefined && sd === undefined) {
    return `claim ${name} needs a value, a merge or sd`;
  }
  return {
    name,
    ...(value === undefined ? {} : { value }),
    ...(merge === undefined ? {} : { merge }),
    ...(sd === undefined ? {} : { sd }),
  };
}

function isClaimName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function refuse(description: string): { ok: false; description: string } {
  return { ok: false, description };
}

/**
 * The claim edits to apply to a session's SD-JWT VC, and who signs them. `type_metadata` becomes
 * `vct` and `vct#integrity` edits and `jwt_vc_issuer_metadata` an `iss` edit here, so all share one
 * signing path.
 */
export function plannedClaimEdits(
  session: Pick<SessionCapture, "claim_edits" | "type_metadata" | "jwt_vc_issuer_metadata">,
): { edits: ClaimEdits; signer: "credo" | "sd-jwt-core" } | undefined {
  const typeMetadata = session.type_metadata;
  const set = [
    ...(session.claim_edits?.set ?? []),
    ...(session.jwt_vc_issuer_metadata
      ? [{ name: "iss", value: session.jwt_vc_issuer_metadata.iss }]
      : []),
    ...(typeMetadata
      ? [
          { name: "vct", value: typeMetadata.vct },
          ...(typeMetadata.vct_integrity
            ? [{ name: "vct#integrity", value: typeMetadata.vct_integrity }]
            : []),
        ]
      : []),
  ];
  const edits: ClaimEdits = withDocumentUrls(
    {
      ...session.claim_edits,
      ...(set.length > 0 ? { set } : {}),
    },
    typeMetadata?.documents ?? {},
  );
  if (Object.keys(edits).length === 0) return undefined;
  return { edits, signer: needsSdJwtCore(edits) ? "sd-jwt-core" : "credo" };
}

function mergeDeep(target: JsonRecord, source: JsonRecord): JsonRecord {
  const merged: JsonRecord = { ...target };
  for (const [key, value] of Object.entries(source)) {
    const current = merged[key];
    merged[key] = isRecord(current) && isRecord(value) ? mergeDeep(current, value) : value;
  }
  return merged;
}

const URL_PLACEHOLDER = /\{\{url:([a-z0-9_-]+)\}\}/g;

/** The `{{url:name}}` placeholders in the values and merges of an edit set. */
export function claimEditPlaceholders(edits: ClaimEdits | undefined): string[] {
  const text = JSON.stringify((edits?.set ?? []).map(({ value, merge }) => [value, merge]));
  return [...text.matchAll(URL_PLACEHOLDER)].map((match) => match[1] as string);
}

/** Replaces each `{{url:name}}` with the URL of the session's Type Metadata document `name`. */
function withDocumentUrls(
  edits: ClaimEdits,
  documents: Record<string, { url: string }>,
): ClaimEdits {
  const replace = (value: unknown): unknown => {
    if (typeof value === "string") {
      return value.replace(
        URL_PLACEHOLDER,
        (_match, name: string) => documents[name]?.url ?? _match,
      );
    }
    if (Array.isArray(value)) return value.map(replace);
    if (isRecord(value)) {
      return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, replace(entry)]));
    }
    return value;
  };
  return {
    ...edits,
    ...(edits.set
      ? {
          set: edits.set.map(({ value, merge, ...rest }) => ({
            ...rest,
            ...(value === undefined ? {} : { value: replace(value) }),
            ...(merge === undefined ? {} : { merge: replace(merge) as JsonRecord }),
          })),
        }
      : {}),
  };
}

interface EditedClaims {
  claims: Record<string, unknown>;
  /** Top-level claims that are selectively disclosable. */
  disclosed: Set<string>;
  /** Names whose own nested disclosure frame was dropped because the claim was edited. */
  edited: Set<string>;
  selectiveDisclosure: boolean;
}

/** Applies validated edits to a claim set. A claim without a `value` keeps the one it has. */
export function editClaims(
  claims: Record<string, unknown>,
  disclosed: Iterable<string>,
  edits: ClaimEdits,
): EditedClaims {
  const result: EditedClaims = {
    claims: { ...claims },
    disclosed: new Set(disclosed),
    edited: new Set(),
    selectiveDisclosure: edits.selective_disclosure !== false,
  };
  for (const name of edits.omit ?? []) {
    delete result.claims[name];
    result.disclosed.delete(name);
    result.edited.add(name);
  }
  for (const { name, value, merge, sd } of edits.set ?? []) {
    if (value !== undefined) result.claims[name] = value;
    else if (!(name in result.claims)) throw new Error(`Claim ${name} is not in the credential`);
    if (merge !== undefined) {
      const current = result.claims[name];
      if (!isRecord(current)) throw new Error(`Claim ${name} is not an object to merge into`);
      result.claims[name] = mergeDeep(current, merge);
    }
    result.edited.add(name);
    if (sd === true) result.disclosed.add(name);
    if (sd === false) result.disclosed.delete(name);
  }
  return result;
}

/** Applies edits Credo-TS can sign to its sign options. */
export function applyClaimEdits(
  options: SdJwtVcSignOptions,
  edits: ClaimEdits,
): SdJwtVcSignOptions {
  const edited = editClaims(
    options.payload,
    (options.disclosureFrame?._sd ?? []).map(String),
    edits,
  );
  const frame: Record<string, unknown> = { ...options.disclosureFrame };
  for (const name of edited.edited) delete frame[name];
  return {
    ...options,
    payload: edited.claims as SdJwtVcSignOptions["payload"],
    disclosureFrame: (edited.selectiveDisclosure
      ? { ...frame, _sd: [...edited.disclosed] }
      : undefined) as SdJwtVcSignOptions["disclosureFrame"],
  };
}
