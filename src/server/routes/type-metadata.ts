import type { Express } from "express";
import type { ServerContext } from "../context.js";

/**
 * Serves the Type Metadata documents of a session's `type_metadata` exactly as configured: the
 * status, `Content-Type` and `Cache-Control` the test chose, and no other validator header. The
 * Wallet's requests are recorded as the session's OpenID4VCI requests.
 */
export function registerTypeMetadataRoutes(app: Express, ctx: ServerContext): void {
  app.get("/type-metadata/:sessionId/:name", (req, res) => {
    const document = ctx.store.getSession(req.params.sessionId)?.type_metadata?.documents[
      req.params.name
    ];
    if (!document) return res.status(404).json({ error: "type_metadata_not_found" });
    res.status(document.status).setHeader("Content-Type", document.content_type);
    if (document.cache_control) res.set("Cache-Control", document.cache_control);
    // `end` rather than `send`, which would add an ETag and turn a repeat fetch into a 304.
    return res.end(document.body);
  });
}
