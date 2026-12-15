import { isRecord } from "../shared/json.js";
import type { MdocKeyAuthorizations } from "../types.js";

export type KeyAuthorizationsResult =
  | { ok: true; value: MdocKeyAuthorizations | undefined }
  | { ok: false; description: string };

/**
 * Validates untrusted `mdoc_key_authorizations` input: the namespaces and data elements the holder
 * key may authenticate in `deviceSigned` (ISO/IEC 18013-5 9.1.2.4). An empty list is meaningful, it
 * authorizes nothing, so only the members themselves are required to be present.
 */
export function parseKeyAuthorizations(value: unknown): KeyAuthorizationsResult {
  if (value === undefined) return { ok: true, value: undefined };
  if (!isRecord(value)) return refuse("mdoc_key_authorizations must be an object");
  const unknown = Object.keys(value).find(
    (member) => !["namespaces", "data_elements"].includes(member),
  );
  if (unknown) return refuse(`unknown mdoc_key_authorizations member: ${unknown}`);
  if (value.namespaces === undefined && value.data_elements === undefined) {
    return refuse("mdoc_key_authorizations needs namespaces or data_elements");
  }
  const authorizations: MdocKeyAuthorizations = {};
  if (value.namespaces !== undefined) {
    if (!isNameList(value.namespaces))
      return refuse("namespaces must be an array of non-empty strings");
    authorizations.namespaces = value.namespaces;
  }
  if (value.data_elements !== undefined) {
    const elements = value.data_elements;
    if (!isRecord(elements) || !Object.values(elements).every(isNameList)) {
      return refuse("data_elements must map each namespace to an array of non-empty strings");
    }
    authorizations.data_elements = elements as Record<string, string[]>;
  }
  return { ok: true, value: authorizations };
}

function isNameList(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((entry) => typeof entry === "string" && entry.length > 0)
  );
}

function refuse(description: string): { ok: false; description: string } {
  return { ok: false, description };
}
