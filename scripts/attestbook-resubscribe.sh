#!/usr/bin/env bash
# Re-registers the Attestbook webhook after the public URL changes, for a Coolify deployment:
# subscribe, store the one-time secrets, set ATTESTBOOK_WEBHOOK_SECRET, restart, verify.
# Each run creates a new Attestbook subscription; run it once per URL change, not per deploy.
set -euo pipefail

: "${AB:?Attestbook origin, e.g. https://attestbook.example}"
: "${RULEBOOK:?Attestbook rulebook id}"
: "${PUBLIC:?public HTTPS origin of this service}"
: "${COOLIFY:?Coolify API base, e.g. https://coolify.example/api/v1}"
: "${COOLIFY_TOKEN:?Coolify API token}"
: "${APP_UUID:?Coolify application uuid}"
OUT="${OUT:-attestbook-subscription-$(date +%s).json}"

sub=$(curl -sS --fail-with-body -X POST "$AB/api/v1/rulebooks/$RULEBOOK/subscriptions" \
  -H 'content-type: application/json' \
  -d "$(jq -n --arg url "$PUBLIC/integrations/attestbook/webhook" '{callbackUrl: $url}')")
# Attestbook returns managementToken and webhookSecret exactly once.
(umask 077 && jq .data <<<"$sub" >"$OUT")
echo "subscription secrets written to $OUT" >&2
id=$(jq -r .data.id <<<"$sub")
mgmt=$(jq -r .data.managementToken <<<"$sub")
secret=$(jq -r .data.webhookSecret <<<"$sub")

curl -sS --fail-with-body -X PATCH "$COOLIFY/applications/$APP_UUID/envs" \
  -H "Authorization: Bearer $COOLIFY_TOKEN" -H 'content-type: application/json' \
  -d "$(jq -n --arg v "$secret" '{key: "ATTESTBOOK_WEBHOOK_SECRET", value: $v}')" >/dev/null
curl -sS --fail-with-body -X POST "$COOLIFY/applications/$APP_UUID/restart" \
  -H "Authorization: Bearer $COOLIFY_TOKEN" >/dev/null

# Give the restart time to take the old container down before polling health.
sleep 15
until curl -fsS "$PUBLIC/healthz" >/dev/null 2>&1; do sleep 5; done

curl -sS --fail-with-body -X POST "$AB/api/v1/subscriptions/$id/verify" \
  -H "Authorization: Bearer $mgmt" >/dev/null
curl -sS --fail-with-body "$AB/api/v1/subscriptions/$id" -H "Authorization: Bearer $mgmt" | jq .data
