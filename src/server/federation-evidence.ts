import type { Request } from "express";
import type { CaptureStore } from "../state.js";
import { requestUriHttpCapture } from "./vp-request-uri.js";

/**
 * How long after a federation session was created a fetch of the verifier's entity configuration
 * is taken to belong to it. A Wallet may resolve the Trust Chain before or after it retrieves the
 * Request Object, so creation, not retrieval, starts the window.
 */
const FEDERATION_FETCH_WINDOW_MS = 120_000;

/**
 * A Wallet fetches the entity configuration by entity identifier, not by session, so the request
 * names no session. It is recorded on every OpenID Federation session created inside the window,
 * with how many that was, instead of guessing one: when only one session is plausible the count
 * says so, and a fetch is never lost to an ambiguous attribution.
 */
export function recordEntityConfigurationFetch(
  store: CaptureStore,
  req: Request,
  now = Date.now(),
): void {
  const candidates = [...store.vpSessions.values()].filter(
    (session) =>
      String(session.authorization_request.client_id).startsWith("openid_federation:") &&
      now - Date.parse(session.events[0]?.at ?? "") <= FEDERATION_FETCH_WINDOW_MS,
  );
  for (const session of candidates) {
    store.addEvent(session, "vp_federation_entity_configuration_retrieved", {
      candidate_sessions: candidates.length,
      request: { ...requestUriHttpCapture(req) },
    });
  }
}
