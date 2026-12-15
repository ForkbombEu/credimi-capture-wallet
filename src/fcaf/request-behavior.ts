import { isRecord } from "../shared/json.js";
import type {
  VpMultisignedPlacement,
  VpRequestBehavior,
  VpRequestUriResponseBehavior,
} from "../types.js";

/**
 * Replaces the signature of an already signed Request Object with one that cannot verify, keeping
 * the JWS structurally intact so the Wallet still parses it and rejects it on the signature rather
 * than on the encoding. The valid signature is produced by the normal Credo signing path first, so
 * no second signing implementation exists for this.
 */
export function corruptJwsSignature(jwt: string): string {
  const segments = jwt.split(".");
  if (segments.length !== 3 || segments[2].length === 0) {
    throw new Error("cannot corrupt the signature of a value that is not a compact JWS");
  }
  // Flipping a base64url character is not enough: the final character of an ES256 signature
  // carries padding bits that decode to the same 64 bytes, so the signature would still verify.
  // Inverting the first signature byte changes the value itself while keeping its length.
  const signature = Buffer.from(segments[2], "base64url");
  signature[0] ^= 0xff;
  return [segments[0], segments[1], signature.toString("base64url")].join(".");
}

/**
 * Validates untrusted behaviour input. Returns `undefined` when absent and `null` when malformed,
 * following the existing `clientMetadataOrNull` convention.
 */
export function requestBehaviorOrNull(value: unknown): VpRequestBehavior | null | undefined {
  if (value === undefined) return undefined;
  if (!isRecord(value)) return null;
  const behavior: VpRequestBehavior = {};
  for (const [member, memberValue] of Object.entries(value)) {
    if (member === "signature") {
      if (memberValue !== "corrupt") return null;
      behavior.signature = memberValue;
      continue;
    }
    if (member === "signing_algorithm") {
      if (memberValue !== "PS384") return null;
      behavior.signing_algorithm = memberValue;
      continue;
    }
    if (member === "signing_key") {
      if (memberValue !== "unrelated") return null;
      behavior.signing_key = memberValue;
      continue;
    }
    if (member === "certificate_chain") {
      if (
        memberValue !== "unrelated_self_signed" &&
        memberValue !== "untrusted_root" &&
        memberValue !== "incomplete_chain" &&
        memberValue !== "with_trust_anchor"
      ) {
        return null;
      }
      behavior.certificate_chain = memberValue;
      continue;
    }
    if (member === "multisigned_placement") {
      const placement = multisignedPlacementOrNull(memberValue);
      if (!placement) return null;
      behavior.multisigned_placement = placement;
      continue;
    }
    if (member === "wallet_nonce") {
      if (memberValue !== "echo" && memberValue !== "mismatch" && memberValue !== "omit") {
        return null;
      }
      behavior.wallet_nonce = memberValue;
      continue;
    }
    if (member === "request_uri_response") {
      const requestUriResponse = requestUriResponseOrNull(memberValue);
      if (!requestUriResponse) return null;
      behavior.request_uri_response = requestUriResponse;
      continue;
    }
    if (member === "request_object_encryption") {
      if (memberValue !== "none") return null;
      behavior.request_object_encryption = memberValue;
      continue;
    }
    return null;
  }
  return Object.keys(behavior).length === 0 ? null : behavior;
}

const MULTISIGNED_PLACEMENTS = {
  client_id: "payload",
  verifier_info: "payload",
  nonce: "protected_header",
} as const;

function multisignedPlacementOrNull(value: unknown): VpMultisignedPlacement | null {
  if (!isRecord(value)) return null;
  const placement: Record<string, string> = {};
  for (const [member, memberValue] of Object.entries(value)) {
    const allowed = MULTISIGNED_PLACEMENTS[member as keyof typeof MULTISIGNED_PLACEMENTS];
    if (allowed === undefined || memberValue !== allowed) return null;
    placement[member] = allowed;
  }
  return Object.keys(placement).length === 0 ? null : (placement as VpMultisignedPlacement);
}

function requestUriResponseOrNull(value: unknown): VpRequestUriResponseBehavior | null {
  if (!isRecord(value)) return null;
  const response: VpRequestUriResponseBehavior = {};
  for (const [member, memberValue] of Object.entries(value)) {
    if (member === "status") {
      if (!Number.isInteger(memberValue) || (memberValue as number) < 100) return null;
      if ((memberValue as number) > 599) return null;
      response.status = memberValue as number;
      continue;
    }
    if (member === "content_type" || member === "body") {
      if (typeof memberValue !== "string") return null;
      response[member] = memberValue;
      continue;
    }
    return null;
  }
  return Object.keys(response).length === 0 ? null : response;
}
