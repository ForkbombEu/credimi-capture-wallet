import type { AttestbookIssuerSummary } from "../attestbook/types.js";
import type { ResolvedIssuerConfiguration } from "../configurations/types.js";
import type { SupportedCredential } from "../credentials/catalogue.js";
import type { JsonRecord } from "../types.js";
import { API_DOCS_URL, OPENAPI_URL, REPOSITORY_URL, escapeHtml, htmlPage } from "./html.js";
import { launcherScript } from "./scripts.js";
import {
  type IssuanceParameterValues,
  type PresentationParameterValues,
  advancedSettingsHtml,
  issuanceParameterGroups,
  parameterGroupsHtml,
  presentationParameterGroups,
  statusListOptionHtml,
} from "./session-parameters.js";

const REGULATION_2026_1731_URL =
  "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ%3AL_202601731";
export const VERIFIER_PAGE_PATH = "/openid4vp";

export interface IssuerCredentialGroup {
  issuer: ResolvedIssuerConfiguration;
  credentials: readonly SupportedCredential[];
  /** Present for an issuer that imports Attestbook credentials. */
  attestbook?: AttestbookIssuerSummary;
}

/** A credential an issuer serves, with the DCQL query the verifier requests it with. */
interface CredentialChoice {
  readonly credential: SupportedCredential;
  readonly dcqlQuery: JsonRecord;
}

export interface IssuerCredentialChoices {
  readonly issuer: ResolvedIssuerConfiguration;
  readonly credentials: readonly CredentialChoice[];
  /** Present for an issuer that imports Attestbook credentials. */
  readonly attestbook?: AttestbookIssuerSummary;
}

export interface IndexPageOptions {
  readonly groups: readonly IssuerCredentialChoices[];
  readonly fcafScenariosEnabled: boolean;
  readonly issuanceParameters: IssuanceParameterValues;
  readonly presentationParameters: PresentationParameterValues;
  /** Absent when OpenID Federation is disabled. */
  readonly federationEntityConfigurationUrl?: (issuer: ResolvedIssuerConfiguration) => string;
  /** Absent when OpenID Federation is disabled. */
  readonly verifierFederationEntityConfigurationUrl?: string;
}

export function indexPage(options: IndexPageOptions): string {
  return htmlPage({
    title: "EUDI test Issuer/Verifier",
    body: [
      launcherTopbarHtml(),
      "<main>",
      launcherHeroHtml(),
      '<section class="page-section" id="launcher" aria-labelledby="launcher-title">',
      '<div class="container">',
      sectionIntroHtml({
        tag: "h2",
        id: "launcher-title",
        title: "Issue and verify",
        paragraphsHtml: [
          "Choose a flow and a credential, then start a session. Advanced follows the flow and the credential you choose.",
        ],
      }),
      sessionLauncherHtml(options),
      "</div>",
      "</section>",
      capturedValuesHtml(),
      "</main>",
      "<script>",
      launcherScript(),
      "</script>",
    ].join(""),
  });
}

/**
 * One form for both flows. The flow switch picks the endpoint and which settings apply: the other
 * flow's settings are hidden, disabled fieldsets, so they are never sent. An issuance takes its
 * issuer and credential configuration from the selected option, whose issuer's links are shown.
 */
function sessionLauncherHtml(options: IndexPageOptions): string {
  const {
    groups,
    fcafScenariosEnabled,
    issuanceParameters,
    presentationParameters,
    verifierFederationEntityConfigurationUrl,
  } = options;
  const empty = groups.every((group) => group.credentials.length === 0);
  return [
    '<form class="launcher-form session-launcher" novalidate>',
    launcherRowHtml(
      [
        '<div class="form-field">',
        '<span class="subsection-heading" id="flow-label">Flow</span>',
        '<div class="segmented" role="radiogroup" aria-labelledby="flow-label">',
        flowChoiceHtml("issuance", "Issue", "/sessions", "/ui/sessions/", true),
        flowChoiceHtml("presentation", "Present", "/openid4vp/sessions", "/ui/openid4vp/sessions/"),
        "</div>",
        "</div>",
        '<label class="form-field form-field-grow">',
        '<span class="subsection-heading">Credential</span>',
        // The first credential is preselected, so Start always has a target.
        '<select data-credential-picker autocomplete="off">',
        empty
          ? '<option value="">No credentials available</option>'
          : groups.map(credentialGroupHtml).join(""),
        "</select>",
        "</label>",
      ].join(""),
      "Start",
      empty,
    ),
    advancedSettingsHtml(
      [
        '<fieldset class="flow-settings" data-flow="issuance">',
        '<input type="hidden" data-param="issuer_configuration_id" data-type="string" data-option="issuer">',
        '<input type="hidden" data-param="credential_configuration_id" data-type="string" data-option="credential">',
        statusListOptionHtml(),
        parameterGroupsHtml(issuanceParameterGroups(issuanceParameters, fcafScenariosEnabled)),
        issuerLinksGroupHtml(options),
        "</fieldset>",
        '<fieldset class="flow-settings" data-flow="presentation" hidden disabled>',
        parameterGroupsHtml(
          presentationParameterGroups(presentationParameters, fcafScenariosEnabled),
        ),
        '<div class="parameter-group">',
        '<p class="parameter-group-title">Verifier information</p>',
        '<nav class="link-cards" aria-label="Verifier links">',
        linkCardHtml("Verifier page", VERIFIER_PAGE_PATH),
        verifierFederationEntityConfigurationUrl
          ? linkCardHtml(
              "OpenID Federation entity configuration",
              verifierFederationEntityConfigurationUrl,
            )
          : "",
        "</nav>",
        "</div>",
        "</fieldset>",
      ].join(""),
    ),
    "</form>",
  ].join("");
}

/**
 * The selected credential's issuer, last in the issuance settings: its page and the documents it
 * publishes. Each issuer has its own set of cards, and only the selected credential's issuer's is
 * shown.
 */
function issuerLinksGroupHtml({
  groups,
  federationEntityConfigurationUrl,
}: IndexPageOptions): string {
  if (groups.length === 0) return "";
  return [
    '<div class="parameter-group">',
    '<p class="parameter-group-title">Issuer information</p>',
    groups
      .map(({ issuer, attestbook }, index) =>
        [
          `<nav class="link-cards" data-issuer-links="${escapeHtml(issuer.id)}" aria-label="`,
          escapeHtml(`${issuerLabel(issuer)} links`),
          index === 0 ? '">' : '" hidden>',
          issuerMetadataCardsHtml(issuer, {
            issuerPage: true,
            federationEntityConfigurationUrl: federationEntityConfigurationUrl?.(issuer),
            attestbook: attestbook !== undefined,
          }),
          "</nav>",
        ].join(""),
      )
      .join(""),
    "</div>",
  ].join("");
}

function flowChoiceHtml(
  flow: "issuance" | "presentation",
  label: string,
  endpoint: string,
  sessionPage: string,
  checked = false,
): string {
  return [
    `<label><input type="radio" name="session-flow" value="${flow}" data-flow-choice`,
    ` data-endpoint="${endpoint}" data-session-page="${sessionPage}" autocomplete="off"`,
    checked ? " checked" : "",
    `><span>${label}</span></label>`,
  ].join("");
}

/** Lucide icons (ISC) for the hero's flow cards, inlined so the page loads no icon font. */
const LUCIDE_ICON_PATHS = {
  idCard:
    '<path d="M13 19a4 4 0 00-8 0"/><path d="M16 10h2"/><path d="M16 14h2"/><circle cx="9" cy="12" r="3"/><rect x="2" y="5" width="20" height="14" rx="2"/>',
  shieldCheck:
    '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  fileSearch:
    '<path d="M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z"/><path d="M14 2v5a1 1 0 0 0 1 1h5"/><circle cx="11.5" cy="14.5" r="2.5"/><path d="M13.3 16.3 15 18"/>',
} as const;

function heroFlowCardHtml(
  role: "issuer" | "verifier" | "wallet",
  icon: keyof typeof LUCIDE_ICON_PATHS,
  title: string,
  detail: string,
): string {
  return [
    `<li class="hero-flow-${role}">`,
    '<span class="hero-flow-icon" aria-hidden="true">',
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">',
    LUCIDE_ICON_PATHS[icon],
    "</svg>",
    "</span>",
    `<div><p class="hero-flow-title">${title}</p><p class="hero-flow-detail">${detail}</p></div>`,
    "</li>",
  ].join("");
}

/**
 * The launcher's hero band, the landing page's full layout: the intro with its actions and meta
 * line beside the flow cards (issue, present, inspect), then the fact strip under both.
 */
function launcherHeroHtml(): string {
  return [
    '<section class="hero-band" aria-labelledby="hero-title">',
    '<div class="container">',
    '<div class="hero-grid">',
    "<div>",
    sectionIntroHtml({
      tag: "h1",
      id: "hero-title",
      title: "EUDI test Issuer/Verifier",
      paragraphsHtml: [
        "Issue a credential to a wallet, ask for it back, and inspect everything the wallet sent on the way: identifiers, callbacks, proof keys, and its presentation response.",
      ],
    }),
    '<div class="action-row">',
    '<a class="btn btn-lg btn-on-primary" href="#launcher">Start a session</a>',
    `<a class="btn btn-lg btn-outline-on-primary" href="${API_DOCS_URL}">Read the API docs</a>`,
    "</div>",
    `<p class="hero-meta">Open source · Apache-2.0 · <a href="${REPOSITORY_URL}" target="_blank" rel="noreferrer">Source on GitHub</a></p>`,
    "</div>",
    '<ol class="hero-flow" aria-label="How it works">',
    heroFlowCardHtml("issuer", "idCard", "Issue a credential", "OpenID4VCI 1.0 · SD-JWT VC · mdoc"),
    heroFlowCardHtml("verifier", "shieldCheck", "Present it back", "OpenID4VP 1.0 · DCQL"),
    heroFlowCardHtml(
      "wallet",
      "fileSearch",
      "Inspect the wallet",
      "Identifiers · keys · requests · responses",
    ),
    "</ol>",
    "</div>",
    '<dl class="hero-facts">',
    "<div><dt>Protocols</dt><dd>OpenID4VCI 1.0 · OpenID4VP 1.0</dd></div>",
    "<div><dt>Credential formats</dt><dd>SD-JWT VC · mdoc</dd></div>",
    "<div><dt>Captured</dt><dd>Every wallet request, raw and decoded</dd></div>",
    "<div><dt>Interfaces</dt><dd>Web UI · REST API</dd></div>",
    "</dl>",
    "</div>",
    "</section>",
  ].join("");
}

/** The page's opening section: the brand-blue band with its title and description. */
export function heroSectionHtml(options: {
  id: string;
  title: string;
  paragraphsHtml: readonly string[];
}): string {
  return [
    `<section class="hero-band" aria-labelledby="${options.id}">`,
    '<div class="hero-inner">',
    sectionIntroHtml({ tag: "h1", ...options }),
    "</div>",
    "</section>",
  ].join("");
}

/** Every page section opens the same way: its title over a rule, then its description. */
export function sectionIntroHtml(options: {
  tag: "h1" | "h2";
  id: string;
  title: string;
  /** Shown at the end of the title row, such as a count. */
  aside?: string;
  /** Each paragraph's content as HTML, so it may carry links and code; escape any dynamic text. */
  paragraphsHtml: readonly string[];
}): string {
  const { tag, id, title, aside, paragraphsHtml } = options;
  return [
    '<header class="section-intro">',
    '<div class="section-intro-heading">',
    `<${tag} class="section-intro-title" id="${id}">${escapeHtml(title)}</${tag}>`,
    aside ?? "",
    "</div>",
    '<div class="section-intro-description">',
    paragraphsHtml.map((paragraph) => `<p>${paragraph}</p>`).join(""),
    "</div>",
    "</header>",
  ].join("");
}

/** The documents an issuer publishes as cards; with `issuerPage`, its operator page comes first. */
export function issuerMetadataCardsHtml(
  issuer: ResolvedIssuerConfiguration,
  options: {
    issuerPage?: boolean;
    federationEntityConfigurationUrl?: string | undefined;
    attestbook: boolean;
  },
): string {
  return [
    options.issuerPage ? linkCardHtml("Issuer page", issuer.issuerIdentifier) : "",
    linkCardHtml("Authorization server metadata", issuer.authorizationServerMetadataUrl),
    linkCardHtml("OpenID4VCI credential issuer metadata", issuer.issuerMetadataUrl),
    options.federationEntityConfigurationUrl
      ? linkCardHtml(
          "OpenID Federation entity configuration",
          options.federationEntityConfigurationUrl,
        )
      : "",
    options.attestbook ? linkCardHtml("Attestbook status", "/integrations/attestbook/status") : "",
  ].join("");
}

/** A card that opens `href` in a new tab; a target that is not a safe URL leaves it inert. */
export function linkCardHtml(label: string, href: string): string {
  const body = `<h3>${escapeHtml(label)}</h3><p class="link-card-url">${escapeHtml(href)}</p>`;
  return isSafeHref(href)
    ? `<a class="link-card" href="${escapeHtml(href)}" target="_blank" rel="noreferrer">${body}</a>`
    : `<article class="link-card">${body}</article>`;
}

/** One captured value: its name on the session page, what it is, where from, and its record field. */
interface CapturedValueRow {
  readonly name: string;
  /** HTML, so it may carry code; no dynamic text. */
  readonly meaningHtml: string;
  readonly sourceHtml: string;
  readonly field: string;
}

const OPENID4VCI_CAPTURED_VALUES: readonly CapturedValueRow[] = [
  {
    name: "client_id",
    meaningHtml: "The wallet’s OAuth client identifier.",
    sourceHtml: "Pushed Authorization Request body",
    field: "observed.client_id",
  },
  {
    name: "redirect_uri",
    meaningHtml: "Where the wallet asks to be sent back after authorization.",
    sourceHtml: "Pushed Authorization Request body",
    field: "observed.redirect_uri",
  },
  {
    name: "wallet_jwks",
    meaningHtml:
      "The public keys the credential is bound to, as Credo-TS verified them, and which proof header fields carried them.",
    sourceHtml: "Credential Request proofs: <code>jwt</code> or <code>attestation</code>",
    field: "observed.wallet_jwks",
  },
  {
    name: "dpop_jwk",
    meaningHtml:
      "The key the wallet binds its tokens to, with its thumbprint. Stays pending when the wallet does not use DPoP.",
    sourceHtml: "<code>DPoP</code> header of the wallet’s requests",
    field: "observed.dpop_jwk",
  },
  {
    name: "wallet_notification",
    meaningHtml:
      "The outcome the wallet reports for the issued credential: <code>credential_accepted</code>, <code>credential_failure</code>, or <code>credential_deleted</code>. Sending it is optional for the wallet.",
    sourceHtml: "Notification Request",
    field: "notifications",
  },
];

const OPENID4VP_CAPTURED_VALUES: readonly CapturedValueRow[] = [
  {
    name: "authorization_request",
    meaningHtml:
      "The Request Object the verifier sends the wallet: its DCQL query, nonce, and response mode. The verifier’s side, shown so the wallet’s answer can be read against it.",
    sourceHtml: "Built when the session starts",
    field: "authorization_request",
  },
  {
    name: "request_uri_payload",
    meaningHtml:
      "What the wallet posts when it fetches the request: its <code>wallet_metadata</code> and <code>wallet_nonce</code>. A Digital Credentials API session shows <code>dc_api</code> instead.",
    sourceHtml: "Request URI, when <code>request_uri_method</code> is <code>post</code>",
    field: "observed.request_uri_payload",
  },
  {
    name: "wallet_response",
    meaningHtml:
      "The Authorization Response exactly as the wallet sent it, with its <code>vp_token</code>, encrypted when the response mode asks for it.",
    sourceHtml: "Authorization Response",
    field: "observed.wallet_response",
  },
  {
    name: "presentation_response_decrypted",
    meaningHtml: "The same response after the verifier decrypted it.",
    sourceHtml: "Encrypted response modes",
    field: "raw.presentation_response_decrypted",
  },
  {
    name: "decoded_presentations",
    meaningHtml: "The claims each verified presentation disclosed, decoded by Credo-TS.",
    sourceHtml: "Verified <code>vp_token</code>",
    field: "decoded_presentations",
  },
  {
    name: "presentation_validation",
    meaningHtml:
      "The verifier’s checks: <code>vp_token</code> format, nonce, holder binding, DCQL match, transaction data, and the errors found.",
    sourceHtml: "Verifier checks",
    field: "checks",
  },
];

function capturedValuesTableHtml(protocol: string, rows: readonly CapturedValueRow[]): string {
  return [
    `<section class="capture-group" aria-label="${protocol} captured values">`,
    `<h3 class="subsection-heading">${protocol}</h3>`,
    '<div class="test-table-wrap">',
    '<table class="test-table capture-table">',
    "<thead><tr><th>Value</th><th>What it is</th><th>Captured from</th><th>Session record field</th></tr></thead>",
    "<tbody>",
    rows
      .map(
        (row) =>
          `<tr><td><code>${row.name}</code></td><td>${row.meaningHtml}</td><td>${row.sourceHtml}</td><td><code>${row.field}</code></td></tr>`,
      )
      .join(""),
    "</tbody>",
    "</table>",
    "</div>",
    "</section>",
  ].join("");
}

/**
 * The values each session page shows beside its QR code, then what a session records beyond them;
 * the last section. The fields named here are the session pages' and the session records'.
 */
function capturedValuesHtml(): string {
  return [
    '<section class="page-section page-section-white" aria-labelledby="captured-values-title">',
    '<div class="container">',
    sectionIntroHtml({
      tag: "h2",
      id: "captured-values-title",
      title: "Captured values",
      aside: `<span class="count-chip">${OPENID4VCI_CAPTURED_VALUES.length + OPENID4VP_CAPTURED_VALUES.length}</span>`,
      paragraphsHtml: [
        "While a session runs, its page shows these values live beside the QR code, each one as soon as the wallet sends it, so you can see what a wallet sends without reading logs. A value the wallet has not sent yet reads <code>pending</code>.",
        "Each one is also a field of the session’s record, named in the last column. The record holds the whole flow; what it adds is listed under Also recorded.",
      ],
    }),
    '<div class="capture-groups">',
    capturedValuesTableHtml("OpenID4VCI", OPENID4VCI_CAPTURED_VALUES),
    capturedValuesTableHtml("OpenID4VP", OPENID4VP_CAPTURED_VALUES),
    "</div>",
    '<section class="capture-more" aria-labelledby="capture-more-title">',
    '<h3 class="subsection-heading" id="capture-more-title">Also recorded</h3>',
    '<p class="capture-more-intro">Read a session’s full record from <code>GET /sessions/{sessionId}</code> or <code>GET /openid4vp/sessions/{sessionId}</code>, and every request an issuer received from <code>GET /sessions/{sessionId}/requests</code>. Secrets such as tokens and codes stay redacted.</p>',
    '<div class="capture-more-groups">',
    '<section class="capture-group" aria-label="Also recorded for OpenID4VCI">',
    '<h3 class="subsection-heading">OpenID4VCI</h3>',
    '<ul class="capture-more-list">',
    "<li>Every HTTP request the wallet sends to the issuer: PAR, authorization, token, nonce, credential, and notification, with headers and body</li>",
    "<li>Client authentication: the Wallet Attestation and its proof of possession, or <code>private_key_jwt</code></li>",
    "<li>Credential Request proofs and key attestations, with checks for PKCE, state, nonce, and key attestation</li>",
    "<li>The Token Status List reference of each issued credential, and every later status change</li>",
    "<li>A timeline of the session’s events</li>",
    "</ul>",
    "</section>",
    '<section class="capture-group" aria-label="Also recorded for OpenID4VP">',
    '<h3 class="subsection-heading">OpenID4VP</h3>',
    '<ul class="capture-more-list">',
    "<li>The request object as signed, and encrypted when asked, and the deeplink parameters delivered</li>",
    "<li>Request URI retrieval, including the <code>wallet_metadata</code> and <code>wallet_nonce</code> of a POST</li>",
    "<li>The raw and decrypted Authorization Response, and the HTTP reply the wallet received</li>",
    "<li>Verification checks: nonce, holder binding, DCQL match, and transaction data</li>",
    "<li>Redirect URI visits, Digital Credentials API invocations, and a timeline of the session’s events</li>",
    "</ul>",
    "</section>",
    "</div>",
    "</section>",
    "</div>",
    "</section>",
  ].join("");
}
export function launcherTopbarHtml(): string {
  return [
    '<header class="topbar">',
    '<div class="topbar-inner">',
    '<a class="topbar-brand" href="/">',
    '<img class="topbar-logo" src="/assets/credimi_logo.svg" alt="Credimi">',
    '<span class="topbar-project-title">EUDI test Issuer/Verifier</span>',
    "</a>",
    '<div class="topbar-actions">',
    '<span class="status-chip status-issuer">ISSUER READY</span>',
    '<span class="status-chip status-wallet">VERIFIER READY</span>',
    '<a class="btn btn-outline btn-md" href="',
    API_DOCS_URL,
    '">API docs</a>',
    '<a class="btn btn-outline btn-md" href="',
    OPENAPI_URL,
    '" download="openapi.json">OpenAPI</a>',
    '<a class="btn btn-outline btn-md" href="',
    REPOSITORY_URL,
    '" target="_blank" rel="noreferrer">Repository</a>',
    "</div>",
    "</div>",
    "</header>",
  ].join("");
}
export function issuerLabel(issuer: ResolvedIssuerConfiguration): string {
  return issuer.compliance === "deliberately-nonconforming"
    ? `${issuer.display.name} — deliberately non-conforming`
    : issuer.display.name;
}

function credentialGroupHtml({ issuer, credentials }: IssuerCredentialChoices): string {
  return [
    '<optgroup label="',
    escapeHtml(issuerLabel(issuer)),
    '">',
    credentials.map((choice) => credentialOptionHtml(issuer, choice)).join(""),
    "</optgroup>",
  ].join("");
}

/** Everything the form needs from the selected credential, carried by the option itself. */
function credentialOptionHtml(
  issuer: ResolvedIssuerConfiguration,
  { credential, dcqlQuery }: CredentialChoice,
): string {
  return [
    '<option value="',
    escapeHtml(credential.id),
    '" data-issuer="',
    escapeHtml(issuer.id),
    '" data-dcql="',
    escapeHtml(JSON.stringify(dcqlQuery)),
    '"',
    // The API refuses a Token Status List for an imported Attestbook credential.
    credential.attestbook ? ' data-imported="true"' : "",
    // An mdoc has no SD-JWT disclosure digest.
    ' data-format="',
    escapeHtml(credential.format),
    '">',
    escapeHtml(credentialLabel(credential)),
    "</option>",
  ].join("");
}

/** The active rulebook version and the last synchronization's outcome, as one sentence. */
export function attestbookSummaryText(summary: AttestbookIssuerSummary): string {
  const active =
    summary.activeVersion && summary.activeContentDigest
      ? `Attestbook rulebook version ${summary.activeVersion} (sha-256 ${summary.activeContentDigest.slice(0, 12)}…) is active`
      : "No Attestbook rulebook version is active";
  const sync = summary.failureStage
    ? `last synchronization failed at the ${summary.failureStage} stage`
    : `synchronization ${summary.syncState}`;
  return `${active}; ${sync}.`;
}

export function issuerDescriptionHtml(issuer: ResolvedIssuerConfiguration): string {
  if (issuer.compliance !== "eudi-pid-device-bound") {
    return escapeHtml(issuer.display.description);
  }

  return [
    "Conformant to ",
    `<a href="${REGULATION_2026_1731_URL}" target="_blank" rel="noreferrer">Commission Implementing Regulation (EU) 2026/1731</a>`,
    ", in particular <code>TR_KA-4</code>: both <code>jwt</code> and ",
    "<code>attestation</code> proof types are present and both include ",
    "<code>key_attestations_required</code>.",
  ].join("");
}

/** Only HTTP(S) URLs and same-origin paths become link targets; `javascript:` and the like never. */
function isSafeHref(value: string): boolean {
  if (value.startsWith("/")) return true;
  try {
    const protocol = new URL(value).protocol;
    return protocol === "http:" || protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * A form's first row: its pickers, then the submit button on the right, then the box the API's
 * refusal is shown in.
 */
export function launcherRowHtml(pickersHtml: string, label: string, disabled: boolean): string {
  return [
    '<div class="form-row">',
    pickersHtml,
    `<button class="btn btn-primary btn-lg" type="submit" autocomplete="off"${disabled ? " disabled" : ""}>`,
    escapeHtml(label),
    "</button>",
    "</div>",
    '<pre class="launcher-error" role="alert" data-launcher-error hidden></pre>',
  ].join("");
}

export function credentialLabel(credential: SupportedCredential): string {
  return credential.attestbook
    ? `${credential.displayName} (Attestbook ${credential.attestbook.version})`
    : credential.displayName;
}
