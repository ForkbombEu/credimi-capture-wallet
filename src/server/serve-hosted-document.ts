import type { Response } from "express";
import type { HostedDocument } from "../types.js";

/**
 * Sends a hosted document exactly as configured: its status, `Content-Type` and `Cache-Control`,
 * and no other validator header. `end` rather than `send`, which would add an ETag and turn a
 * repeat fetch into a 304.
 */
export function serveHostedDocument(res: Response, document: HostedDocument): Response {
  res.status(document.status).setHeader("Content-Type", document.content_type);
  if (document.cache_control) res.set("Cache-Control", document.cache_control);
  res.end(document.body);
  return res;
}
