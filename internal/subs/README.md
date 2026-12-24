# Subscription retrieval

`Fetch(ctx, subscription, hwid)` is the only exported interface. Requires
`luch/internal/model`, `luch/internal/links`, and central `luch/internal/brand`; all other dependencies are Go's
standard library.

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
