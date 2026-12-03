# Web Bot Auth

Verify AI agents and bots that sign their requests, on the site itself.

## Table of contents

- Introduction
- Requirements
- Installation
- Configuration
- Usage
- API
- Architecture
- Standards implemented
- Troubleshooting
- FAQ
- Maintainers

## Introduction

A User-Agent string can be copied by anyone, and IP lists change under you.
The IETF Web Bot Auth protocol replaces both with cryptography: an agent signs
each request with HTTP Message Signatures (RFC 9421) and names, in a
`Signature-Agent` header, the URL where its public keys are published. The
site fetches that key directory once, checks the signature, and knows which
agent it is talking to.

This module does that verification in Drupal, without a third-party
service:

- Parses `Signature-Input`, `Signature` and `Signature-Agent` strictly, and
  enforces the Web Bot Auth profile: the `web-bot-auth` tag, `created` and
  `expires` within a clock skew, coverage of `@authority` (or `@target-uri`)
  and of the agent's own `Signature-Agent` member, and a JWK thumbprint as
  `keyid`.
- Verifies Ed25519, RSASSA-PSS (SHA-512), RSASSA-PKCS1-v1_5 (SHA-256) and
  ECDSA (P-256 and P-384) signatures. Shared-secret HMAC is refused, as the
  protocol requires.
- Fetches key directories defensively: https only, public addresses only
  (resolved once with a deadline, checked, then connected to by address, so
  DNS rebinding has nothing to rebind), no redirects, bounded in
  time, size and key count, rate limited per client and site-wide, cached
  for their HTTP lifetime within bounds, and kept through outages.
- Checks the directory's own response signature when it has one, which
  binds well-known keys to their domain.
- Records each request as verified, invalid or unverified (kept distinct, as
  the protocol advises), tags or refuses requests by policy, and counts
  traffic per agent per day without storing addresses.
- Exposes the result to other code: a service, an event, a cache context, a
  condition plugin, a route requirement and flood-control exemptions.

- Project page: https://www.drupal.org/project/web_bot_auth
- Issue queue: https://www.drupal.org/project/issues/web_bot_auth

## Requirements

- Drupal 11.3 or later, or Drupal 12.
- PHP 8.3 or later with the sodium, openssl, curl and mbstring extensions
  (all standard). curl is required so that directory fetches connect to
  the address that was checked and nowhere else.
- No other modules. Drush 13.7 or later is optional, for the commands.
- Any database Drupal supports: MySQL or MariaDB, PostgreSQL and SQLite.
  Storage goes through Drupal's database API only, and tests run on each.
- Any host. Nothing depends on a hosting platform, a CDN, an environment
  variable or a writable file system; the only site-specific setup is
  Drupal's own settings.php (see *Behind a reverse proxy or CDN*).

## Installation

Install as you would normally install a contributed Drupal module:

```sh
composer require drupal/web_bot_auth
drush pm:install web_bot_auth
```

For further information, see
[Installing Drupal Modules](https://www.drupal.org/docs/extending-drupal/installing-drupal-modules).

Verification starts at once with safe defaults: every agent is verified,
nothing is refused except agents you deny, and failures are logged once per
kind per day.

## Configuration

Settings live at **Configuration > Web services > Web Bot Auth**
(`/admin/config/services/web-bot-auth`) and need the *Administer Web Bot
Auth* permission, which is marked as restricted.

- **Verification.** Clock skew (default 60 seconds), the longest signature
  lifetime accepted (default one hour; the protocol allows 24; 0 for no
  limit), nonce replay protection for known agents (off, reject reused
  nonces (the default), or require nonces), extra components every signature
  must cover (a covered `Content-Digest` is checked against the request
  body, so requiring `content-digest` protects the body too; a
  `multipart/form-data` POST, which PHP parses before anyone can read its
  bytes, cannot be checked and does not verify), and two
  testing switches: accepting plain-HTTP signatures and accepting the
  published RFC test keys. Leave both testing switches off in production.
- **Key directories.** Fetch any agent's directory, or only those on the
  known agents list; whether a signed directory response is required; fetch
  timeouts, size and key-count limits; cache lifetimes (shortest, default,
  longest, and how long a known agent's directory survives failed
  refreshes); and fetch
  rate limits per client address (an IPv6 /64), per known agent, and
  site-wide for directories not on the known agents list.
- **Policy.** For invalid signatures, for requests verified as an agent you
  deny, and for requests that use a known agent's User-Agent without its
  signature: *Record* keeps the result for reports and other code; *Refuse*
  answers 403 (400 when the signature fields cannot be parsed at all) with
  an `Accept-Signature` field before the page cache. The
  field names everything this site requires (the components listed under
  Verification and, when nonces are required, a nonce to sign with), so an
  agent that signs as asked is accepted.
  A signature whose directory could not be fetched is never the reason for
  a refusal, and the User-Agent check gives it the benefit of the doubt
  when it names the claimed agent's own directory (see below). Also the
  flood event names that verified, exempt agents bypass.
- **Logging and report.** Log nothing, the first failure of each kind per
  day, or every signed request; whether to count traffic; how many days of
  counts to keep. Log entries name the agent and the reason. They carry no
  client address, URL or referrer: Drupal adds those to every other log
  entry (the *Hostname* and *Location* of the database log), and this
  module's entries are written without them.

**Known agents** (`/admin/config/services/web-bot-auth/agents`) name agents
by identifier. Each can be allowed or denied, exempted from the listed flood
events, and given the User-Agent substrings it sends so impostors can be
caught. Entering `https://agent.example` stores the identifier the verifier
uses for it,
`https://agent.example/.well-known/http-message-signatures-directory`. A
query or fragment is left out of the identifier, as the protocol says; a
site's front page with one (`https://agent.example/?v=2`) is not accepted
here, because without it the URL is the bare origin again.
Cron keeps allowed known agents' directories cached, so their first request
after a deploy cleared the caches still verifies.

The User-Agent check treats a request as an impostor when it carries no
signature from that agent, or only invalid ones, whatever the policy for
invalid signatures says. A valid signature from some other agent does not
change that: anyone can publish keys and sign as an agent of their own. A
signature from the agent that could not be checked because its directory is
unavailable gets the benefit of the doubt. That means the directory itself,
at the identifier stored for the known agent; the same URL with a query
added counts as the same agent once it verifies, but a failure to fetch it
says nothing about the agent's directory, and earns no such benefit. When a
User-Agent holds the strings of two known agents (`AcmeBot` and
`AcmeBot-Images`), a signature from either makes it genuine. The whole
header is examined, whatever its length. Switching verification off
switches this check off too: with nothing verified, every request of the
agents it protects would look like an impostor.
List only strings of at least six characters that the agent sends on
requests it always signs: a vendor that signs one product's traffic but not
another's under a similar User-Agent would otherwise have the unsigned
product refused.

The deny list applies once a signature has verified as that agent (draft
section 4.1 forbids acting on an unverified claim). When any agent may be
verified, a denied operator can always sign as a new agent of its own
making: the deny list identifies, it cannot exclude.

**Check a directory** (`/admin/config/services/web-bot-auth/check`) fetches
any agent's key directory on demand, through the same address checks, and
shows its keys, their validity and whether the directory response was
signed.

**settings.php** holds two options that are deliberately not in
configuration, so they cannot be changed from the UI or by a configuration
import. Address ranges that may serve key directories despite being
private, for example an agent on your own network:

```php
$settings['web_bot_auth_allowed_ip_ranges'] = ['10.20.0.0/16'];
```

And the recursive resolvers to ask for key directory hosts, when the ones in
`/etc/resolv.conf` should not be used, or there is no such file:

```php
$settings['web_bot_auth_resolvers'] = ['192.0.2.53', '[2001:db8::53]:53'];
```

The module asks them directly, with a deadline, because PHP's own lookup
functions follow the system resolver's retry schedule, which a hostile
nameserver can stretch to tens of seconds. With neither the setting nor a
readable `/etc/resolv.conf`, lookups fall back to the system resolver
without a time bound, and the status report says so. Names listed only in
`/etc/hosts` are not found: key directories are public by definition.

Set `$settings['trusted_host_patterns']` too. A signature covers the host
name it was made for; without trusted host patterns a site that answers to
several host names would accept a signature made for any of them.

### Behind a reverse proxy or CDN

A signature covers the host (`@authority`) and often the scheme the agent
used, so Drupal must see those, not the hop between the proxy and the
origin. The module runs after core's reverse proxy handling and uses only
what it decides, so configure that as for any Drupal site behind a proxy:

```php
$settings['reverse_proxy'] = TRUE;
$settings['reverse_proxy_addresses'] = ['192.0.2.20'];
```

Then `@scheme`, `@authority` and `@target-uri` come from the trusted
`X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Port` (or
`Forwarded`) fields, and the per-client directory fetch limit uses the real
client address. What the proxy, CDN or load balancer must do:

- Pass `Signature-Input`, `Signature` and `Signature-Agent` through
  unchanged.
- Send the host the agent asked for, as `Host` or as `X-Forwarded-Host`. A
  proxy that replaces the host without forwarding the original makes every
  signature fail with "Signature does not verify", which is the protection
  working.
- Say when it terminated TLS (`X-Forwarded-Proto: https`); otherwise
  every signature is treated as sent over plain HTTP and not accepted.
- Leave the path and query alone if agents sign `@path`, `@query` or
  `@target-uri` (most sign only `@authority`). Path rewriting, and URL
  normalization that changes percent-encoding, change what was signed.

Edge caches (a CDN, Varnish) answer cached pages without asking Drupal, so
those requests are not verified, counted or refused. Responses that depend
on the result are sent as `Cache-Control: private`, so no shared cache
stores them. To verify, count or refuse every signed request, let requests
carrying `Signature-Input` through to the origin: in Varnish or Fastly VCL,
`if (req.http.Signature-Input) { return (pass); }` in `vcl_recv`; elsewhere,
a cache rule that bypasses the cache when that header is present. A CDN that
verifies Web Bot Auth itself can stay in front: the module checks what
reaches the origin, and sees an unsigned request if the edge removed the
signature fields.

## Usage

### The traffic report

**Reports > Web Bot Auth traffic** (`/admin/reports/web-bot-auth`, permission
*View the Web Bot Auth traffic report*) shows requests per agent and per
outcome and reason, for today or the last 7, 30 or 90 days. Rows hold a day,
an agent identifier, an outcome, a reason and a count; never an address or a
User-Agent. Each request is counted once, under one outcome: a request
that borrows a known agent's User-Agent is counted as an impostor, unless
it also carries an invalid signature, which is the stronger evidence and is
counted instead. Failed signatures are shown against an agent only when
they claim a known agent, and unknown verified agents are capped at 500 per
day, so a client cannot flood the table with made-up identifiers.

### Using the result

A verified signature proves which key directory the agent controls. It
does not prove the agent is benign or entitled to anything (draft section
4.1), and anyone can publish a key directory on a domain they own in a few
minutes. So the options below match **known agents** unless you choose
otherwise:

- **Block visibility and other conditions:** the *Verified agent (Web Bot
  Auth)* condition matches every allowed known agent, chosen known agents,
  or only domain-bound keys. *Any verified agent* is a separate, explicit
  choice, labelled as including agents anyone can create.
- **Routes:** the requirement `_web_bot_auth_agent: 'TRUE'` (or `'known'`)
  admits any allowed known agent; a comma-separated list of known agent IDs
  admits those; `'any'` admits any verified agent, known or not.
- **Code:** see the API section.

**Replay.** The protocol's minimum signature covers the host and the agent's
directory, not the method, path or body. Anyone who sees one signed request
(a CDN, a log pipeline, a TLS-terminating proxy) can replay it to any route
until it expires. Wherever verification grants access or a flood
exemption: require `@method` and `@path` under *Components every signature
must cover*, keep nonce checks on, and keep the longest lifetime short. The
status report warns when a route uses the requirement, or flood exemptions
are configured, while signatures need not cover the method and path. A POST
that carries `X-HTTP-Method-Override` is routed by Drupal as the method that
field names, so a signature covering `@method` does not verify on one. Nonces
are remembered for known agents only, so that anyone publishing keys
cannot fill the table; agents not on the list are identified, not
protected against replay.

### Rate limiters

Mark a known agent *exempt*, then list the flood event names to exempt under
Policy. Requests verified as that agent pass those `flood` checks; every
other event, including core's login and contact limits unless you list them,
is untouched. Never list login or password-reset events.

Rate limiters with their own counters (such as Crawler Rate Limit, which
uses its own middleware, or Facet Bot Blocker, which checks a permission)
have no extension point for this today. They can read the result through
`web_bot_auth.agent_context`, or from the `_web_bot_auth` request attribute
in a middleware that runs after this module's (priority below 270); see the
API section. Adapters for both are planned as merge requests to those
projects rather than as code here that their next release could break.

### Drush

- `drush web-bot-auth:directory https://agent.example` fetches a directory
  and lists its keys (`--cached` shows the cached copy).
- `drush web-bot-auth:verify request.txt` verifies a captured HTTP/1.1
  request, exactly as the site would, and says why it fails if it does.
- `drush web-bot-auth:report --days=30` prints the traffic counts.
- `drush web-bot-auth:clear-cache` forgets every cached directory.

Tables take `--format=json` (or yaml, csv and the other Drush formats).

## API

- `Drupal\web_bot_auth\AgentContextInterface` (service
  `web_bot_auth.agent_context`): the result for the current request:
  `getVerification()`, `isVerified()`, `isKnownAgent()`.
- `Drupal\web_bot_auth\Verification\RequestVerification`: the outcome
  (verified, invalid, unverified or none), one result per signature, the
  verified agent identifiers, the known agents matched, whether a key is
  domain-bound, and any User-Agent impersonation.
- `Drupal\web_bot_auth\Event\RequestVerifiedEvent`: dispatched for signed
  requests, before the page cache; a subscriber may set a response.
- `Drupal\web_bot_auth\Verification\RequestVerifierInterface` (service
  `web_bot_auth.verifier`): verify any request yourself.
- Cache context `web_bot_auth_agent`; condition plugin `web_bot_auth_agent`;
  route requirement `_web_bot_auth_agent`; request attribute
  `_web_bot_auth`.

`web_bot_auth.api.php` has examples.

**Caching rule:** output that depends on the result must carry the
`web_bot_auth_agent` cache context. Drupal's anonymous page cache keys on
the URL alone and ignores cache contexts and max-age, so this module keeps
any response with that context, and any response to a verified request, out
of the page cache. Output that reads the result without the context would be
cached for whoever asks next.

## Architecture

The request path, in order:

1. **Middleware** (`WebBotAuthMiddleware`, priority 270): after Drupal's
   reverse proxy handling, so host, scheme and client address are the real
   ones, and before every rate limiter and the page cache. A request without
   `Signature-Input` costs one header lookup (a lone `Signature` field, such
   as ActivityPub's draft-cavage signatures, is ignored). The User-Agent
   impostor check, when configured, is a substring scan against patterns
   compiled into the service container, so it reads no configuration, cache
   or database. Nothing else runs; the verifier is a lazy service closure.
2. **Header parsing** (`StructuredField\Parser`): RFC 9651, written from the
   RFC's algorithms and run against the full httpwg conformance suite
   (2,160 cases). Fields are size-capped first (8 KB for the signature
   fields, 4 KB for `Signature-Agent`, 8 signatures, 32 components each and
   64 in all). A field that is not readable and carries nothing of Web Bot
   Auth (no `tag="web-bot-auth"`, no `Signature-Agent`) is another
   application's and is ignored.
3. **Profile checks** (`RequestVerifier`): tag, created, expires, lifetime,
   keyid, coverage, chained coverage, required components, allow-list mode
   and test keys; then the **signature base** is built
   (`HttpSignature\SignatureBaseBuilder`, RFC 9421 section 2.5). Everything
   that needs no network happens first, so a malformed or misdirected
   signature never causes an outbound request. Each field is parsed at most
   once per request however many signatures cover it, and `sf` or `key` is
   refused on fields over 8 KB.
4. **Key directory** (`Directory\KeyDirectoryRepository`): from cache when
   fresh; otherwise, unless a recent failure of the URL or its host is being
   backed off, this request has used its one fetch, a fetch limit is
   reached, or another request is fetching from the same host, a fetch
   through `Directory\DirectoryFetcher`. None of those waits: the stale copy
   is used if there is one, and otherwise the signature is unverified. A
   failed refresh keeps serving a known agent's cached directory (an
   agent's outage must not revoke its keys everywhere); a successful one
   replaces it (which is
   how removed keys stop working). Keys are looked up within the directory
   for that URL only, never by keyid alone.
5. **Cryptography** (`Crypto\SignatureVerifier`): sodium for Ed25519;
   OpenSSL for RSA and ECDSA, with RSASSA-PSS (EMSA-PSS-VERIFY from RFC 8017)
   implemented here because PHP's OpenSSL binding has no PSS verification.
   The deny list applies after this, to verified identities only. Nonces,
   when enabled, are recorded only after a signature verifies, and only for
   known agents.
6. **Policy** (`RequestPolicy`): the event first, then the configured
   refusals; the result is stored on the request. The refusal text goes
   through Interface Translation, in the site's default language (language
   negotiation has not run yet).
7. **After the response** (`TerminateSubscriber`): traffic counts and logs,
   so neither delays a response. Core's front controller dispatches
   `kernel.terminate` for page cache hits and this module's own refusals
   too, although they never reach the kernel; for front controllers that
   do not, the middleware also registers a shutdown function for those
   requests. Whichever runs first counts the request, and each request is
   counted once.

Directory fetch limits, from draft section 6.7:

- https on port 443 only; no credentials in the URL.
- The host is canonicalized before anything else (lowercase, no trailing
  dot, ASCII only, no numeric last label such as `127.1` or `0x1`), and the
  URL that is fetched is rebuilt from that canonical host, never passed on
  as sent.
- The name is resolved once, by the module's own stub resolver, within the
  connect timeout. Every address must be public unicast (private, loopback,
  link-local, CGNAT, documentation, multicast, reserved, local-use NAT64,
  and IPv6 forms that embed such IPv4 addresses are all refused).
- The connection goes to one of those addresses by address, with
  `CURLOPT_CONNECT_TO` matching every host and port, so cURL never resolves
  the name itself. On PHP 8.4 and later `CURLOPT_PREREQFUNCTION` refuses to
  send the request over any other connection, and after the transfer the
  connected address is compared with the checked one.
- No redirects. `Accept-Encoding: identity`, and any content coding is
  refused, so the 64 KB default limit applies to what is parsed and the
  `Content-Digest` can be checked. The size limit is enforced while
  reading, not only from `Content-Length`. At most 32 keys; JSON
  depth-limited.
- One wall-clock deadline (3 seconds by default) covers the lookup, the
  connection and the transfer.
- At most one fetch per request; one fetch per host at a time; no request
  ever waits for another's fetch. When a request's User-Agent claims a known
  agent, a signature naming that agent's directory gets the fetch first,
  wherever it stands among the request's signatures.
- Per minute by default: 10 fetches per client address (an IPv6 /64; an
  IPv4 address written as `::ffff:a.b.c.d` is that IPv4 address), 60
  site-wide for directories not on the known agents list, and 10 per known
  agent, counted separately so that made-up directories cannot use up a
  known agent's. A known agent's counter is for its directory at the stored
  identifier: the same URL with a query added is the same identifier (draft
  section 5.5 leaves the query out of it) but another URL to fetch, and is
  charged to the client that sent it. The flood identifiers are keyed with
  the site's hash salt, so they do not reveal addresses.

**Worst case added to a request.** One directory fetch, bounded by the
fetch timeout (3 seconds by default) for lookup, connection and transfer
together, plus the CPU of at most 8 signatures and 64 components with each
field parsed once. A request whose signatures name further uncached
directories gets them as unverified (`fetch_deferred`), at no further cost.
Tests prove the bounds by counting fetches, lookups and parses per request.

Caching of directories honors `Cache-Control` (`max-age`, `Age`,
`no-store`, `no-cache`) and `Expires`, clamped to between 5 minutes and 24
hours by default: a year-long `max-age` would keep a removed, possibly
compromised key valid for a year, and `no-store` taken literally would mean
an outbound fetch per signed request. Failures are cached negatively for at
most five minutes (longer if `Retry-After` asks, up to that cap), per URL,
and per host when the host could not be reached at all (DNS, connection,
TLS and blocked-address failures), so random paths on one failing host cost
one fetch. A transfer that fails after the host answered, such as one URL
that is slow to respond, is held against that URL only: otherwise naming a
slow page on an agent's host would keep its directory from being refreshed.

Only a known agent's own directory (at its stored identifier) is kept past
its freshness, for the stale lifetime (24 hours by default), while
refreshes fail. Any other directory, including a known agent's URL with a
query added, is dropped once it is no longer fresh, so the cache holds at
most what the site-wide fetch limit lets in during the longest cache
lifetime: by default 60 fetches a minute for 24 hours, about 86,400
directories. Each holds only the parsed keys, a few kilobytes for typical
keys and never more than the 64 KB size limit, so about 5.5 GB at the very
worst; lower the longest cache lifetime or the site-wide fetch limit to
lower it. Before 1.0.2 such directories were kept for the stale lifetime
too, which doubled that.

Storage: a cache bin (`cache_web_bot_auth`) for directories, on whatever
cache backend the site uses; tables `web_bot_auth_traffic` (daily counts,
keyed by a SHA-256 of the agent identifier, so identifiers of any length
stay distinct whatever the database's collation) and `web_bot_auth_nonce`
(nonces until their signatures expire); configuration
`web_bot_auth.settings` and known agent entities. Days are UTC days whatever
the site's time zone. Uninstalling removes all of it. Cron purges old counts
and expired nonces.

## Standards implemented

- RFC 9421, HTTP Message Signatures (February 2024): signature base creation
  and verification for requests, and for the directory responses that
  carry a signature. Every RFC 9421 appendix B vector verifies, except the
  HMAC one, which is refused by design. A covered `@query-param` must also
  be the value PHP, and so Drupal, reads for that name: PHP folds names such
  as ` id`, `id[]` and `a.b` onto `id`, `id` and `a_b`, so a second
  parameter under such a name makes the signature fail rather than let an
  unsigned value through.
- RFC 9651, Structured Field Values for HTTP (September 2024).
- RFC 7638 (JWK thumbprints) and RFC 8037 (Ed25519 JWKs).
- RFC 9530, Digest Fields: `Content-Digest` with sha-256 and sha-512.
- **draft-ietf-webbotauth-httpsig-protocol-01** (29 October 2026),
  HTTP Message Signatures for automated traffic. Every appendix E vector
  verifies, including the signed directory response. This revision folded
  in the separate key directory draft
  (draft-meunier-webbotauth-httpsig-directory-00), which is therefore not
  implemented separately.

Compatibility choices, where deployed agents and the draft differ:

- Draft -01 fetches a `Signature-Agent` URL directly as a JWK Set. Agents
  deployed at the time of writing send a bare origin (for example
  `"https://agent.example"`) meaning the directory at that origin's
  well-known URI, as draft -00 did. A bare origin (no path, or `/`, and no
  query) is resolved that way here; any other URL is fetched as sent. Both
  produce the URL actually fetched as the identifier.
- The legacy `Signature-Agent` form, a bare String rather than a Dictionary,
  is accepted, as section 5.2.1 allows.
- Dictionary members with parameters (draft -00's `type=`) are ignored, as
  draft -01 requires.
- JWK `nbf` and `exp` are honored. Values that would be past the year 5000
  as seconds are read as milliseconds, which one deployed directory uses.
<!-- cspell:ignore HNMM Mrio Wntdz -->
- The key in the draft's section 5.5.1 example has `kid`
  `NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw`, which is not that key's RFC
  7638 thumbprint; appendix E uses the correct one
  (`poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U`). A directory at the
  well-known URI whose `kid` is not the thumbprint has that key skipped.

Not implemented, deliberately: response signing and `Accept-Signature`
negotiation beyond the 403 refusal (the protocol does not need them),
session credentials (section 5.6, out of the draft's scope), redistributed
key material and registries (section 5.5.3), and trailer fields (PHP does
not expose request trailers, so a signature covering one cannot verify).

## Troubleshooting

- **Every signed request is "Signed request arrived over plain HTTP".**
  The site is behind a TLS-terminating proxy that Drupal does not know
  about. Configure `reverse_proxy` and `reverse_proxy_addresses` in
  settings.php so Drupal sees the original scheme. The status report warns
  when this happens.
- **Valid-looking signatures fail with "Signature does not verify".** The
  host name the agent signed for must be the one Drupal sees. Behind a proxy
  that rewrites `Host`, configure the reverse proxy settings so Drupal uses
  the forwarded host. Capture the request headers and run
  `drush web-bot-auth:verify` to see the reason.
- **"Key is a published test key".** The request is signed with an RFC
  example key, which anyone can use. Only accept these on a test site.
- **"Directory has the wrong media type".** At the well-known URI the
  directory must be served as
  `application/http-message-signatures-directory+json`; the agent's
  operator needs to fix that. Use **Check a directory** to see the response.
- **Directory errors in the status report.** These requests were left
  unverified, not refused. The traffic report lists the reasons; fetch the
  directory with `drush web-bot-auth:directory` to see the details.
- **"Directory host did not resolve within N seconds".** The resolvers in
  `/etc/resolv.conf` (or `$settings['web_bot_auth_resolvers']`) did not
  answer in time. Check that PHP can reach them; the lookup is bounded by
  the connect timeout.
- **"Directory not fetched: one fetch per request".** The request named more
  than one directory that was not cached. Only the first is fetched; the
  others are verified on later requests, once cached.

## FAQ

**Q: Does this slow down ordinary visitors?**

A: No. Requests without a `Signature-Input` field pass after one header
lookup, measured at about 0.2 microseconds. The optional User-Agent impostor
check adds one regular expression match on that header, against patterns
compiled into the container: under a microsecond with 40 patterns.

**Q: Can a verified agent bypass my access control?**

A: Only where you say so: the condition plugin, the route requirement, the
flood exemptions you list, or your own code. A verified agent is still an
anonymous user to Drupal.

**Q: Does a verified signature mean the agent is well behaved?**

A: No. It proves that whoever controls the key directory URL signed the
request. What that agent may do is your policy.

**Q: What happens when an agent's key directory is down?**

A: Requests are recorded as unverified, never as invalid or refused, and a
known agent's directory fetched before keeps working for a day
(configurable) while refreshes fail. Directories of agents not on the
known agents list are not kept past their cache lifetime.

**Q: Is the agent URL in the report trustworthy?**

A: Verified rows are. Requests that only claimed a known agent (failed
signatures, and User-Agents without the signature) have rows of their own,
marked "Claimed, not verified". Claims naming agents that are not known
are counted as unattributed.

**Q: Why is a key in my directory skipped with "kid is not its JWK
thumbprint"?**

A: At the well-known URI, draft -01 section 5.5 requires each key's `kid`
to be its RFC 7638 thumbprint, and a key labelled otherwise is not
trusted. The draft's own example in section 5.5.1 has this mistake (its
appendix E uses the right value), so a directory copied from it shows the
note. Remove the `kid` or set it to the thumbprint the directory check
shows.

**Q: Can someone flooding the site with signed requests stop my known
agents from verifying?**

A: No. Each request may start one directory fetch at most, never waits for
another request's fetch, and fetches for made-up directories are counted
apart from those for known agents. Cron also refreshes known agents'
directories before they expire. A known agent can still be unverified while
its own directory is down, and unverified is never refused.

## Maintainers

- Dane Petersen - [deadnorth](https://www.drupal.org/u/deadnorth)
