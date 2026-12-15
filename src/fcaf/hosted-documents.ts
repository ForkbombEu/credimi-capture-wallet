import { createHash } from "node:crypto";
import { isRecord } from "../shared/json.js";
import type { HostedDocument } from "../types.js";

/** A document name is part of its URL path. */
const DOCUMENT_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/**
 * `{{url:name}}` is another document's URL, `{{integrity:name}}` the subresource integrity of its
 * final bytes, and `{{name}}` a variable the feature defines.
 */
const PLACEHOLDER = /\{\{(?:(url|integrity):([a-z0-9_-]+)|([a-z_]+))\}\}/g;

/** A validated document: what to serve, before placeholders are substituted. */
export interface DocumentInput {
  /** A JSON value, or a string served verbatim. */
  body: unknown;
  status: number;
  content_type: string;
  cache_control?: string;
}

export type Variables = Record<string, string | JsonObject>;
type JsonObject = Record<string, unknown>;

/** @internal */
export function integrityOf(text: string): string {
  return `sha256-${createHash("sha256").update(text).digest("base64")}`;
}

/** A description of what is wrong, or the documents. */
export function parseDocuments(value: unknown): Record<string, DocumentInput> | string {
  if (!isRecord(value)) return "documents must be an object";
  const documents: Record<string, DocumentInput> = {};
  for (const [name, entry] of Object.entries(value)) {
    if (!DOCUMENT_NAME.test(name)) return `document name ${name} must match ${DOCUMENT_NAME}`;
    const document = parseDocument(name, entry);
    if (typeof document === "string") return document;
    documents[name] = document;
  }
  return documents;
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
    body: entry.body,
    status: status as number,
    content_type: (entry.content_type as string | undefined) ?? "application/json",
    ...(entry.cache_control === undefined ? {} : { cache_control: entry.cache_control as string }),
  };
}

/**
 * Substitutes placeholders and serializes every document. Integrity placeholders are resolved in
 * dependency order, so a document may embed the integrity of one it references; an unknown name or
 * variable, or a circular integrity reference, throws.
 *
 * A variable whose value is an object replaces a JSON string that is exactly its placeholder with
 * the object, and is inserted as JSON text elsewhere; a string variable is inserted as text.
 */
export function renderDocuments(
  inputs: Record<string, DocumentInput>,
  urlOf: (name: string) => string,
  variables: Variables = {},
): Record<string, HostedDocument> {
  const rendered = new Map<string, string>();
  const rendering = new Set<string>();
  const known = (name: string) => {
    if (!inputs[name]) throw new Error(`placeholder names unknown document ${name}`);
  };
  const render = (name: string): string => {
    const cached = rendered.get(name);
    if (cached !== undefined) return cached;
    const document = inputs[name];
    if (!document) throw new Error(`placeholder names unknown document ${name}`);
    if (rendering.has(name)) throw new Error(`document ${name} embeds its own integrity`);
    rendering.add(name);
    const serialized =
      typeof document.body === "string"
        ? document.body
        : JSON.stringify(withObjectVariables(document.body, variables));
    const text = serialized.replace(
      PLACEHOLDER,
      (_match, kind: string | undefined, reference: string | undefined, variable?: string) => {
        if (kind === "url" && reference) {
          known(reference);
          return urlOf(reference);
        }
        if (kind === "integrity" && reference) return integrityOf(render(reference));
        const value = variable === undefined ? undefined : variables[variable];
        if (value === undefined) throw new Error(`unknown placeholder ${variable}`);
        return typeof value === "string" ? value : JSON.stringify(value);
      },
    );
    rendering.delete(name);
    rendered.set(name, text);
    return text;
  };
  const documents: Record<string, HostedDocument> = {};
  for (const [name, document] of Object.entries(inputs)) {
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
  return documents;
}

function withObjectVariables(value: unknown, variables: Variables): unknown {
  if (typeof value === "string") {
    const exact = /^\{\{([a-z_]+)\}\}$/.exec(value)?.[1];
    const variable = exact === undefined ? undefined : variables[exact];
    return typeof variable === "object" ? variable : value;
  }
  if (Array.isArray(value)) return value.map((entry) => withObjectVariables(entry, variables));
  if (isRecord(value)) {
    return Object.fromEntries(
      Object.entries(value).map(([key, entry]) => [key, withObjectVariables(entry, variables)]),
    );
  }
  return value;
}
