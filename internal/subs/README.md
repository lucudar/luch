# Subscription retrieval

`Fetch(ctx, subscription, hwid)` retrieves the subscription. Requires
`luch/internal/model`, `luch/internal/links`, and central `luch/internal/brand`; all other dependencies are Go's
standard library.

## Explicit client-format choice

Default retrieval is one request using the existing Luch User-Agent. There is no
automatic retry under another app's name, response merge, or guessed `/json`
suffix. `UserAgentForClient("luch"|"happ")` is for an explicit human choice;
`ClientForUserAgent` classifies persisted values without changing custom ones.
Happ mode sends `Happ/1.63.1 (compatible; Luch/<version>)`, a source-documented
Marzban JSON compatibility threshold, not a claim that Happ is installed.
It also satisfies Remnawave's case-sensitive `^Happ/` matcher. Its Accept header
allows JSON and text, never HTML. The same opt-in HWID is used for either choice.
Callers must fetch with the candidate UA before saving it: a failed or empty
response must preserve the prior list and stored UA. A successful response
replaces the list; it is not merged with a response for another client.

`Summary(servers)` returns per-protocol counts, including retained unsupported
rows and fixed rejection categories. It never prints server names, addresses,
links, outbound JSON or raw rejection text, even if a stored row is corrupted.
Call it for every refresh, including a zero-server failure; log the separate
safe Fetch error for a failed envelope. Server rows retain their detailed reason.

Public-source evidence checked 2026-12-24:

* [Remnawave client matchers](https://github.com/remnawave/backend/blob/6853666801d6d1925b6aec55824106100485777a/src/modules/subscription-template/constants/extended-clients.ts)
  and [response selection](https://github.com/remnawave/backend/blob/6853666801d6d1925b6aec55824106100485777a/src/modules/subscription/subscription.service.ts#L249-L265):
  optional JSON fallback for Happ/INCY; hosts can be excluded per format. HY2
  raw-link generation itself is not restricted to known clients.
* [Marzban subscription handler](https://github.com/Gozargah/Marzban/blob/7f396db3e703d71a28060bc9ce4a532ec64cb1f4/app/routers/subscription.py#L49-L143):
  JSON threshold Happ 1.63.1; upstream's protocol enum has no Hysteria.
* [3x-ui subscription handler](https://github.com/MHSanaei/3x-ui/blob/10b8dc2800e1d4260ff88a77a94007b17246a24c/internal/sub/controller.go#L580-L615):
  configurable format detection, no built-in Happ-only Hysteria filter.
* [Marzneshin response selection](https://github.com/marzneshin/marzneshin/blob/d3b25e23c4977c63eacc6aca591e0cdf0c2bcd68/app/routes/subscription.py#L50-L125):
  configurable ordered UA rules. Its pinned v2share emits HY2 as links/Sing-box,
  but not Xray JSON, so forcing JSON can also remove Hysteria.

These are source findings, not proof of any particular provider's admin rules or
the contents of a person's subscription.

## Safety and limits

* HTTP/HTTPS only; normal system TLS verification, no HTTPS→HTTP redirect.
* 25-second deadline over the complete operation, including routing downloads;
  caller cancellation/deadline is honored.
* At most 8 MiB per response (also after HTTP decompression), five HTTP requests
  per redirect chain, eight advertised routing profiles, four deep-link layers,
  one outer subscription base64 layer. Profiles never recursively import URLs.
* `X-Hwid` is sent only when the caller passes a nonempty value. It is retained
  on same-origin redirects and permanently removed from the redirect chain on
  an origin change. Routing requests never receive HWID.
* Only subscription URLs, HTTP redirects and explicitly advertised routing URLs
  are requested. Support/homepage links and provider APIs are never visited.
* Returned errors and `LastError` contain neither URL nor response/parser text.
  Subscription URLs and profile SourceURLs remain sensitive model data; do not log
  the returned objects.

## Metadata

HTTP metadata has priority over `#key: value` body metadata, including aliases.
Supports `profile-title` / `subscription-name`, content-disposition filename
fallback, `subscription-userinfo`, `profile-update-interval`, `announce`,
`support-url`, `profile-web-page-url` / `homepage`, `routing`, `autorouting`.
Title and announce accept `base64:` text. Malformed numeric metadata is ignored;
nonpositive / greater-than-one-year update intervals retain the prior setting.
The shared model has no separate announce URL, description, geo-update interval,
or automatic-routing enable setting; none of these trigger any network action.

Routing accepts inline JSON objects, base64 (standard or URL-safe, with or without
padding), Happ/INCY `routing` / `autorouting` add/onadd forms, and remote HTTP/HTTPS.
Body routing commands are removed before invoking `links.Parse`.
Remote profiles retain `SourceURL`, including one-shot routing imports.
Profiles are returned in documented preference order: autorouting first, then
one-off routing; an HTTP header overrides body values within its family.

**Partial success:** a routing failure returns the parsed servers and all
profiles (failed remote profiles retain `SourceURL` with empty Raw), along with
an error and `subscription.LastError`. Callers should retain those results if they
want to offer retry. Fatal subscription failures return no servers/profiles.
`UpdatedAt` marks successful subscription parsing even when routing failed.

Plain `happ://add/https://…`, `incy://add/https://…` and
`incy://add/?url=<escaped URL>` are accepted. Encrypted/obfuscated `crypt*` deep
links are explicitly unsupported; ask the provider for the ordinary subscription
URL. No decryptor or provider decryption request is implemented.

IDs are opaque SHA-256-derived identifiers, deterministic for a subscription URL
(when no ID was assigned), and subscription-scoped server content. Identical
servers are deduplicated; renaming or changing server content changes its ID.
Remote routing IDs are derived from the advertised source, inline IDs from their
encoded content.
