import { createHash } from "node:crypto";
import { isRecord } from "../shared/json.js";
import type { TypeMetadataCapture, TypeMetadataDocument } from "../types.js";

const VCT_INTEGRITY_MODES = ["valid", "invalid", "malformed", "omit"] as const;
type VctIntegrityMode = (typeof VCT_INTEGRITY_MODES)[number];

const DOCUMENT_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;
/** `{{url:name}}` is a document's URL, `{{integrity:name}}` the subresource integrity of its bytes. */
const PLACEHOLDER = /\{\{(url|integrity):([a-z0-9_-]+)\}\}/g;

interface DocumentInput {
  body: string;
  status: number;
  content_type: string;
  cache_control?: string;
}

/** A validated `type_metadata` request: documents to serve, or a session whose documents to reuse. */
export type TypeMetadataInput =
  | {
      kind: "documents";
      vct: string;
      vct_integrity: VctIntegrityMode;
      documents: Record<string, DocumentInput>;
    }
  | { kind: "reuse"; capture: TypeMetadataCapture; sessionId: string };

export type TypeMetadataResult =
  | { ok: true; value: TypeMetadataInput | undefined }
  | { ok: false; description: string };

/** @internal */
export function integrityOf(text: string): string {
  return `sha256-${createHash("sha256").update(text).digest("base64")}`;
}

/**
 * Validates untrusted `type_metadata` input. `reusedCapture` looks up the Type Metadata of another
 * session, so a second credential can carry the same `vct` and a Wallet's cache can be observed.
 */
export function parseTypeMetadata(
  value: unknown,
  reusedCapture: (sessionId: string) => TypeMetadataCapture | undefined,
): TypeMetadataResult {
  if (value === undefined) return { ok: true, value: undefined };
  if (!isRecord(value)) return refuse("type_metadata must be an object");
  const unknown = Object.keys(value).find(
    (member) => !["documents", "vct", "vct_integrity", "reuse_session"].includes(member),
  );
  if (unknown) return refuse(`unknown type_metadata member: ${unknown}`);

  if (value.reuse_session !== undefined) {
    if (typeof value.reuse_session !== "string") return refuse("reuse_session must be a string");
    if (Object.keys(value).length > 1)
      return refuse("reuse_session cannot be combined with other members");
    const capture = reusedCapture(value.reuse_session);
    if (!capture || capture.reused_from) {
      return refuse("reuse_session must name a session that serves its own Type Metadata");
    }
    return { ok: true, value: { kind: "reuse", capture, sessionId: value.reuse_session } };
  }

  if (!isRecord(value.documents) || Object.keys(value.documents).length === 0) {
    return refuse("type_metadata needs documents or reuse_session");
  }
  const documents: Record<string, DocumentInput> = {};
  for (const [name, entry] of Object.entries(value.documents)) {
    if (!DOCUMENT_NAME.test(name))
      return refuse(`document name ${name} must match ${DOCUMENT_NAME}`);
    const document = parseDocument(name, entry);
    if (typeof document === "string") return refuse(document);
    documents[name] = document;
  }
  const vct = value.vct ?? Object.keys(documents)[0];
  if (typeof vct !== "string" || !(vct in documents)) {
    return refuse("vct must name one of the documents");
  }
  const vctIntegrity = value.vct_integrity ?? "valid";
  const mode = VCT_INTEGRITY_MODES.find((candidate) => candidate === vctIntegrity);
  if (!mode) return refuse(`vct_integrity must be one of ${VCT_INTEGRITY_MODES.join(", ")}`);
  const input: TypeMetadataInput = { kind: "documents", vct, vct_integrity: mode, documents };
  try {
    resolveTypeMetadata(input, "validation", "https://validation.invalid");
  } catch (error) {
    return refuse(error instanceof Error ? error.message : String(error));
  }
  return { ok: true, value: input };
}

function parseDocument(name: string, entry: unknown): DocumentInput | string {
  if (!isRecord(entry)) return `document ${name} must be an object`;
  const unknown = Object.keys(entry).find(
    (member) => !["body", "status", "content_type", "cache_control"].includes(member),
  );
  if (unknown) return `unknown member of document ${name}: ${unknown}`;
  if (entry.body === undefined) return `document ${name} needs a body`;
  const status = entry.status ?? 200;
  if (!Number.isInteger(status) || (status as number) < 100 || (status as number) > 599) {
    return `status of document ${name} must be an HTTP status`;
  }
  for (const member of ["content_type", "cache_control"] as const) {
    if (
      entry[member] !== undefined &&
      (typeof entry[member] !== "string" || entry[member] === "")
    ) {
      return `${member} of document ${name} must be a non-empty string`;
    }
  }
  return {
    body: typeof entry.body === "string" ? entry.body : JSON.stringify(entry.body),
    status: status as number,
    content_type: (entry.content_type as string | undefined) ?? "application/json",
    ...(entry.cache_control === undefined ? {} : { cache_control: entry.cache_control as string }),
  };
}

function refuse(description: string): { ok: false; description: string } {
  return { ok: false, description };
}

/**
 * The documents a session serves and the `vct` and `vct#integrity` its credential carries.
 * Placeholders are substituted in dependency order, so a document may embed the integrity of one it
 * references; an unknown name or a circular integrity reference throws.
 */
export function resolveTypeMetadata(
  input: TypeMetadataInput,
  sessionId: string,
  baseUrl: string,
): TypeMetadataCapture {
  if (input.kind === "reuse")
    return { ...input.capture, documents: {}, reused_from: input.sessionId };
  const urlOf = (name: string) => `${baseUrl}/type-metadata/${sessionId}/${name}`;
  const rendered = new Map<string, string>();
  const rendering = new Set<string>();
  const render = (name: string): string => {
    const cached = rendered.get(name);
    if (cached !== undefined) return cached;
    const document = input.documents[name];
    if (!document) throw new Error(`placeholder names unknown document ${name}`);
    if (rendering.has(name)) throw new Error(`document ${name} embeds its own integrity`);
    rendering.add(name);
    const text = document.body.replace(PLACEHOLDER, (_match, kind: string, reference: string) =>
      kind === "url" ? checkedUrl(reference) : integrityOf(render(reference)),
    );
    rendering.delete(name);
    rendered.set(name, text);
    return text;
  };
  const checkedUrl = (name: string): string => {
    if (!input.documents[name]) throw new Error(`placeholder names unknown document ${name}`);
    return urlOf(name);
  };
  const documents: Record<string, TypeMetadataDocument> = {};
  for (const [name, document] of Object.entries(input.documents)) {
    const body = render(name);
    documents[name] = {
      url: urlOf(name),
      status: document.status,
      content_type: document.content_type,
      ...(document.cache_control === undefined ? {} : { cache_control: document.cache_control }),
      body,
      integrity: integrityOf(body),
    };
  }
  const primary = documents[input.vct];
  if (!primary) throw new Error(`vct names unknown document ${input.vct}`);
  const integrity: Record<VctIntegrityMode, string | undefined> = {
    valid: primary.integrity,
    invalid: integrityOf("credimi-invalid-integrity"),
    malformed: "credimi-not-an-integrity-value",
    omit: undefined,
  };
  const vctIntegrity = integrity[input.vct_integrity];
  return {
    vct: primary.url,
    ...(vctIntegrity === undefined ? {} : { vct_integrity: vctIntegrity }),
    documents,
  };
}
