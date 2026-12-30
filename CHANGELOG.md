# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.16.3

**Deploy web-eid v0.5.0 first, or with this.** A refused card is told by the code its engine gives it
(`err:webeid:<reason>`); with an older engine a refused card is answered as one that could not be checked. Nothing to set.

### Fixed

- **A card that could not be checked is no longer answered as a wrong card.** The sign-in page asks to check the card
  only when the engine answers `400`, `401` or `422` with a code of its own verdicts (`err:webeid:...`). Anything else
  (no answer within 15 seconds, a `5xx` such as a failed revocation check or an engine that trusts no certificate yet,
  the service token refused by the token endpoint or by the engine, `403`, `404`, `408`, `429`) is answered `503`: the
  card could not be checked just now. Nobody is signed in either way. The log line `the card could not be checked` names
  the status and the engine's code; the security event is a failed login with the reason `web eid token not checked`.

### Changed

- **A call to the engine no longer waits without end**: it is given up after 15 seconds at most.
- **go-authbyte v0.58.0** (was v0.55.0), **go-gdpr-audit v1.6.0** and **go-sec-events v1.6.0** (both were v1.5.0),
  **pgx v5.14.1** (was v5.13.0). An access record given while the service stops, or kept in
  `ACCESS_AUDIT_OUTBOX_DIR` through a power cut, is no longer lost; a fetch of a provider's signing keys that one
  request gave up no longer holds the others back.

## v0.16.2

**Before you deploy:** nothing must be set in the service. Have the proxy in front send `Strict-Transport-Security` on
the sign-in address; the service does not send it (README, "Behind a reverse proxy"). A program that passes its own
session store (`SetSessionStore`) has to change it: add `RotateRefresh(ctx, key, grant)`, which writes the grant over
the one kept under `key` in one step, keeping its end, and answers what was there (`session.ErrNotFound`, with nothing
written, when there is none); add `SharedApps(ctx, id)`, the shared session's list of app sessions, empty when there is
none, and `DropSharedApp(ctx, id, field, sid)`, which takes one entry out only while it still names `sid`; have
`DeleteSession` answer `session.ErrNotFound` when there was no session to end, so that of two calls at once only one
answers nil; and change `EndShared` to return only an error and to leave the list in place. `TakeRefresh` is
no longer called, and `session.Store` no longer has it.

### Fixed

- **A sign-out that could not end every app session says so, and the next one finishes it.** `GET /logout` answers
  `503` and keeps the cookie while an app session is left to end. Before, it answered as signed out and those sessions
  ran to their own end, with nothing left to try again with.
- **A new sign-in in the browser does not leave those sessions behind.** It ends what an unfinished sign-out left, and
  what another person was signed in to, before the browser gets its new cookie. Where the session store cannot do that,
  or cannot say what the cookie names, the sign-in is not made: it answers `503`, the cookie stays, and signing in
  again finishes it. Before, the new cookie replaced the old one and those sessions ran to their own end.
- **`POST /revoke` still answers `200` where ending more than the app's own session failed.** Another app's session
  that could not be ended stays listed, and the browser's next sign-out or sign-in ends it; where the shared session
  itself could not be ended, it goes on until the browser's next sign-out. Where the reply to the ending of the app's
  own session was lost, the answer is `503` and trying again finds nothing more to end, so the shared session goes on
  until the browser's sign-out, or its end.
- **A refresh grant that cannot be removed no longer stops a `/revoke`**: the app's session is gone, so the grant renews
  nothing, and the shared session and the other apps' sessions are ended as usual. Before, it answered `503` there, and
  trying again ended nothing more.
- **The page of a sign-in the service could not finish says so**, and to start again in a moment, not that the link is
  one it does not know.
- **The recorded end of a shared session counts the app sessions that this sign-out or sign-in itself ended.** Two at
  once count each session once between them, and may record it as two events. Sessions already gone by then are not
  counted.
- **An AI app's renewal answered `503` can be tried again.** The token is spent in one conditional step, and nothing
  after that step refuses the renewal. Before, a session store fault part way through could leave the token spent, so
  that trying again, as `503` asks, was refused or ended the connection. Where the store marked the token used and its
  reply was lost, trying again still ends the connection. A token used a second time ends the connection as before,
  also when the two uses arrive at the same moment.

### Changed

- **The start waits for secret files that are not there yet** (`go-platform-kit` v1.20.0). Every file named by a
  `<NAME>_FILE` variable, `SIGN_IN_OPERATOR_MARK_FILE` among them, has to exist and hold something before the
  configuration is read; the wait is 30 seconds at most, `SECRET_FILE_WAIT` changes it and `0` turns it off. A file
  that never comes is read as not set and the start decides as before, only half a minute later. The `health` command
  never waits.

## v0.16.1

**Before you deploy:** nothing must be set. `/authorize` requests with `prompt=none` now count against their own
limit, `SIGN_IN_QUIET_RATE_LIMIT` (300 per address per `SIGN_IN_RATE_WINDOW`; `0` turns it off), and no longer
against `SIGN_IN_RATE_LIMIT`: where `SIGN_IN_RATE_LIMIT` is `0` or above 300, set the new one to match. A client
that sends a parameter twice at `/authorize` or `/token` is now refused. A program that passes its own session store
(`SetSessionStore`) adds `SharedAppEnded`, and its `PutSharedApp` keeps a replaced app session listed until then.

### Added

- **The page that connects an assistant names the host the answer goes to**, in the page's languages, when the app's
  return address is not the person's own computer.

### Fixed

- **An office behind one address no longer runs into the sign-in limit because its applications ask quietly.** A
  `prompt=none` request over its own limit goes back to the application's registered address with `login_required`.
- **A parameter given more than once is refused** (RFC 6749 §3.1, §3.2), `resource` excepted: `invalid_request` at
  `/authorize` (the cannot-start page, with no redirect, for `client_id` or `redirect_uri`), and at `/token` `422`
  naming the parameter it reads (`parameter` for any other), or `400 invalid_request` to an AI app. Before, the first
  value was read.
- **A browser left holding a replaced sign-in cookie, as when the answers of two sign-ins cross, still signs out.**
  Such a cookie signs nobody in, but it is no longer cleared: `GET /logout` ends the shared session it names, a
  sign-in of the same person carrying it joins that session, bringing along none of the ways proved before, and
  another person's sign-in ends it.
- **A sign-out the session store cannot carry out says so.** `GET /logout` answers `503`, with a page saying the
  sign-out did not finish and a button to try again, and keeps the cookie. Before, it answered as signed out. A store
  that fails between the steps of one sign-out can still leave an app session running to its own end.
- **An AI app's `/revoke` the store cannot answer is `503`**, not `200`, and a proof whose replay check cannot be
  answered is `503` at `/token` and `/revoke`, not `500`.
- **A malformed organisation in a request no longer dates a person's only membership** as signed in; the request is
  refused as before.
- **A session store that cannot answer at the code exchange answers `503 err:upstream:unavailable`**, not the `401`
  of a wrong code, also to an AI app. An unknown or used code is refused as before. The code may be spent when the
  `503` is answered, so the person signs in again.
- **Every refusal of `/token` is logged with its reason**, whatever the grant: one `info` line `a token request was
  refused` with `reason`, `grant` and, for a registered client, `client`. A renewal keeps its line,
  `a renewal was refused`, now with `grant` too; its `client` is written for any registered client, and a request
  with a malformed secret field is now `request` rather than `client`. No answer changes.
- **A store fault while a redeem records the app's session leaves nothing a sign-out misses.** The app's earlier
  session ends only once the new one is recorded, and stays listed until it has ended. A redeem the store cannot
  answer is `503`, and the earlier session goes on.
- **A sign-in through the shared session dates the organisation it names.** The register is told it, so a sign-in
  refused for another organisation no longer dates the person's only membership.
- **The sign-in page draws Latvian and other extended Latin letters** in its own typeface, from a second font file,
  `HankenGrotesk-Variable-LatinExt.woff2`.

### Changed

- **The request log no longer carries a request's query**, nor a referrer's, and a request the server refuses before
  routing it is no longer written with its raw bytes (`go-platform-kit` v1.19.0). A search or alert that reads a query
  from the request log finds nothing. Logs written before still hold what they held.
- The README says that a client registered with membership is a first-party client, told the names of all of a
  person's organisations: never register an outside application so.

## v0.16.0

**Before you deploy:** an AI app's sign-in now makes and joins the browser's shared session, and is answered from one.
A sign-in made through an AI app therefore opens the single sign-on apps with no second sign-in, and another person
signing in through an AI app ends the earlier person's app sessions. `SESSION_TTL` (default `12h`, unchanged) is the
one length for the apps and the AI apps, counted from the first sign-in.

### Changed

- **One sign-in for the apps and the AI apps.** With a live shared session, an AI app's `/authorize` answers the page
  where the assistant is chosen, with no visit to the identity provider. The connection is made only by the person's
  press there. `prompt=none` stays `login_required` for an AI app, and a request that asks for a fresh sign-in
  (`prompt=login`, `select_account`, a `max_age` the shared session cannot meet) or a way the person has not signed in
  with goes to the provider. An AI app's connection is still a session of its own: signing out of an app leaves it,
  and ending it leaves the apps.
- **The page names the person**, *You are signed in as …*, with *Not you? Sign in again*, which asks for a fresh
  sign-in for the same request. The choice is refused if, since the page was shown, the person signed out, the shared
  session ended or another person signed in in that browser.

### Fixed

- **A later sign-in moves the end of a browser's sign-in only in its last hour.** The shared session ends
  `SESSION_TTL` after its first sign-in, and a later sign-in by the same person gives it a whole `SESSION_TTL` again
  only when less than an hour is left.
- **A refused renewal is logged with its reason**, one `info` line `a renewal was refused` with `reason` and, for a
  registered client, `client`. No answer changes.

## v0.15.1

**Before you deploy:** if the discovery document of your `OIDC_UPSTREAM_AUTHORITY_URL` names an `issuer` other than
that address (a terminating slash aside), the service no longer starts. Where the two differ by design, set
`OIDC_UPSTREAM_ISSUER` to that issuer.

### Fixed

- **The request log no longer holds a sign-in's one-time values.** The request lines of `/authorize` and its pages
  held the whole query: `state`, `code_challenge`, the upstream's `code`, the assistant page's `ticket`. With
  go-platform-kit v1.17.0 the values of those and the other sign-in parameters are written as `[REDACTED]`, the names
  stay, in the access log's line, its `url.query`, `url.full` and referrer, and in every other line. Lines already
  written keep what they hold. Nothing to configure.
- **The DPoP nonce challenge of `/token` and `/revoke` is logged at debug level**, not as a `request error` warning;
  every refusal is logged as before. The answer is unchanged: `401`, `DPoP-Nonce` and `use_dpop_nonce`. The same
  challenge on the `/identity` routes is written by go-authbyte and is still a warning.
- **A card program that is slow to start is no longer called missing.** When the browser extension answered and its
  program did not within 5 seconds, as on the first card sign-in after a start of the computer, the page told the person
  to install the ID software. It now says that the program did not answer in time and to try again.
- **A sign-in form over the body limit is refused with `413`.** `POST /authorize`, `/authorize/choice`,
  `/authorize/card` and `/authorize/assistant` read a body of any size. They now hold it to
  `SERVER_MAX_REQUEST_BODY_SIZE` (4 MiB by default), as `/token` does.
- **A provider that answers the code exchange with no token is told as the provider's failure.** An empty body, one
  that is not JSON or one without `access_token` now ends the sign-in `502` `err:upstream:unavailable`. Before, it
  was answered `500`, `401`, or sent on to userinfo with an empty token.
- **A provider that cannot serve a sign-in is told as the provider's failure.** One that is not reached or does not
  answer, answers the code exchange or userinfo with a `5xx` or `429`, or answers userinfo with something that cannot
  be read now ends the sign-in `502` `err:upstream:unavailable`; it was `500`. So does one whose signing keys cannot be
  fetched, which was answered `401` and recorded as a failed sign-in of the person; nothing is recorded now. An ID token
  that does not verify is refused and recorded as before.
- **A stop no longer loses access records of requests still being served.** The audit outbox was flushed and the
  database connections closed before the server had stopped. The server now stops first. A record whose delivery needs
  a new service token from this same instance can still wait in the outbox, so keep `ACCESS_AUDIT_OUTBOX_DIR` set.
- **A service account that is a member but holds no role toward the audience is told so:** `403`
  `err:membership:noRoleForAudience`, naming the audience, and an `authz.denied` security event. It was a bare
  `403` `err:request:forbidden` with no record.
- **Retired signing keys are dropped.** After a rotation without a restart, the old key stayed in the JWKS and in
  memory until the process ended. It now goes once the longest token lifetime, the clock skew leeway and the reload
  interval have passed.
- **Checking a client secret no longer tells by its timing whether the client exists or how long its secret is.**
  Nothing to configure.
- **A discovered issuer must be the authority it was found at** (OpenID Connect Discovery 1.0 §4.3). Before, any
  issuer the document named was taken, and people were kept under it.
- **The card page takes the card's answer only from its own window and origin.** The Web eID library is upstream's 2.2.0 (was 2.1.0). Before, another
  window that could reach the page could answer in the card's place; the page's `Cross-Origin-Opener-Policy` already
  kept others out. Nothing to do.

### Changed

- **go-platform-kit v1.18.0.** A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **go-gdpr-audit v1.5.0.** A record of access to personal data is no longer given up while the access audit is away: it
  is sent again after a wait that grows to 5 minutes, without a maximum. One that the access audit refuses as invalid is
  set aside and logged once.
- **go-authbyte v0.55.0** (was v0.54.0) and **go-platform-kit v1.16.1** (was v1.16.0): the identity API takes only a token typed as
  an access token (`at+jwt`; authbyte types its own so since v0.3.0) and refuses any other with `401`. While the
  authorization server's keys cannot be fetched, a request is answered `503`, no longer `401`. A client error with no
  title of its own carries its status's name instead of "Internal server error".

## v0.15.0

**Before you deploy:** behind a proxy, set `REVERSE_PROXY_TRUSTED_IPS` to the proxy's address or network, or every
sign-in's token request is refused: the proof names the public address and the service sees its own. That proxy must set
or remove `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` itself, never pass on a client's.

### Fixed

- **`/token` and `/revoke` honour `X-Forwarded-Proto` and `X-Forwarded-Host` only from a trusted proxy.** Before, any
  caller could choose the address its DPoP proof had to name. A forwarded scheme other than `http` or `https`, and a
  forwarded host that is not a plain host or host:port (letters, digits, dots and hyphens), are ignored. The `Host`
  header is still the caller's own, as in any HTTP request.
- **The client address in security events is no longer read from a caller's `X-Forwarded-For`.** It is the connection's
  own address, or, behind a trusted proxy, the address that proxy forwards (`X-Real-IP`, else `X-Forwarded-For` read
  from the right; `REVERSE_PROXY_LIMIT` and `REVERSE_PROXY_TRUSTED_HEADERS` apply). Before, it was the header's first
  value, from anyone.
- **Calls to the identity provider and the membership register no longer keep the request's own context**, which the
  server reuses for a later request once the answer is sent. Nothing to configure.

### Changed

- **go-authbyte v0.50.0** (was v0.46.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

## v0.14.0

### Changed

- **A token exchange leaves out an asked scope its client's grant lacks instead of refusing the whole exchange.**
  Before, one asked scope outside the exchanging client's grant toward the audience answered 403 and issued
  nothing, so a box a deployment had not yet granted to an edge stopped every call its holders made through that
  edge. Now the token carries the asked scopes the grant holds, in the order asked, and the others are left out; each
  one left out is logged as a warning naming it, the client and the audience (a scope of no box or level shape, or
  holding anything but printable ASCII, is counted, not named; at most 20 are named; the person is never named). An exchange whose asked scopes are all outside the grant is still
  refused with 403 and issues nothing; it is never answered with the whole grant, which only an exchange that asks
  no scope gets, as before. A service's own sign-in (`client_credentials`) is unchanged: one scope outside its grant
  still refuses the request. A client that relied on the 403 to learn that its registry line lacks a scope now sees
  the token without it, and the warning in this service's log.

### Fixed

- **The token exchange's answer names the scope it issued** (`scope`), as RFC 8693 §2.2.1 requires when the issued
  scope differs from the one asked. It was missing for every exchange, including one whose scopes an AI app's
  assistant narrowed. When nothing is left after the narrowing the answer says `"scope": ""` rather than leaving
  the field out, which would read as the scope asked for. The token's own `scope` claim, which every check reads, is
  unchanged, and so is an AI app's own token answer.
- **Trace spans no longer carry a cache key or a rate-limit key.** The service takes go-platform-kit v1.14.0:
  its cache spans keep their names, attributes and counts without the key (a session id or a one-time code
  could be written into the trace store before), and its rate-limit spans are named by the operation alone,
  never by a client's address or a person's subject. Nothing to configure.

## v0.13.0

### Changed

- **The service runs on Go 1.27.4 and azugo v0.50.2.** Request bodies read through the framework (the token and
  refresh forms, and the person-lines read) are held to its limit: a body over 4 MiB answers 413 in the problem
  envelope, or the limit `SERVER_MAX_REQUEST_BODY_SIZE` sets. A malformed multipart body answers 400. No route
  raises its own limit; every body these routes take is small.

### Added

- **The token answer of a person in several organisations lists them by name.** When the membership register
  answers more than one membership for a person, the answer of the code exchange and of every refresh carries
  `memberships`: one entry for each organisation, in the register's order, with `tenant` (its id) and `name`, whether
  or not one was chosen. An organisation the register gives no name is listed with an empty `name`. This is additive:
  a client that ignores unknown keys is unaffected, `tenants` is unchanged, and a person in one organisation gets the
  answer they got before. A refused answer, a service account's token, an AI app's token and a client that needs no
  membership never carry the list. The names come from the membership register, which must be on the release that
  answers `tenantName`; with an older register every name is empty. Nothing about choosing an organisation changed,
  and no log line, audit event or error gains a name.
- **A person's token can carry scopes that count only on a high sign-in.** Each membership the register answers may now
  list `highScopes` beside `scopes`. A person's token carries them, after the membership's own scopes and without
  repeating one, only when the session's assurance level is `high` **and** the sign-in client the token is issued to
  says `high_scopes: true`, a new setting that is off by default; at any other level, with the setting off, or when
  the level is unknown, they are left out. They are decided again at every refresh from the register's current
  answer and the level the session holds, so a scope the register stops answering leaves with the next refresh. A
  service account's tenant token, an AI app's token and a client that needs no membership never carry them; a
  sign-in client that needs no membership, or an AI app, that says `high_scopes` stops the start. The log line that
  reports what the register answered now also lists each membership's high-only scopes. This needs nothing from the
  register: an older register sends no such list and nothing changes.
- **The scope group `deployment` is reserved to the register.** A client registry document that names a
  `deployment:<level>` scope in a grant's `scopes`, in a grant's `assistant_levels` or in a sign-in client's
  `baseline_scopes` stops the start, naming the client and the scope. A baseline scope must now be a box or a level,
  as a grant's scope already had to be.
- **A scope the register answers that is neither a box nor a level is left out of a token.** A token's scopes are one
  string split on white space where it is read, so a scope holding white space, a no-break space included, would be
  read as two. It is dropped, with one warning naming the tenant and the count, and the issue goes on with the
  others; this holds a service account's tenant token too.

**Deploy:** a deployment that wants its admin application's people to receive the scopes that count only on a high
sign-in sets `high_scopes: true` on that sign-in client in the registry document. Nothing changes for a deployment that
does not. A registry that names a `deployment:` scope, or a baseline scope of no shape, now stops the start.

### Changed

- **The register is told which organisation a token is being issued for.** The lookup of a person's memberships
  carries `{"tenant": "<id>"}` when the sign-in names an organisation, when a refresh continues a session in one, and
  when a service account asks for one, so the register can date the sign-in in that organisation alone. A name that is
  not an organisation's id is not sent, and is answered as a name no membership matches. When none is named the
  request is exactly as before. A register that ignores the body answers as it always did, and the tokens' scopes and
  tenant are unchanged.
- **Built and run on Go 1.27.4.**

### Fixed

- **An app's earlier session now ends when its new sign-in's code is redeemed, not when the code is issued.** Before,
  a sign-in refused at the code exchange (for example `err:membership:notMember`, the person not being in the
  organisation the sign-in named) had already ended the app's earlier session, so its next refresh was refused and
  the person was signed out. Now the earlier session stays recorded under the browser's shared session and keeps
  working, refresh included; the new session is ended on any refused redeem, and a redeem that finds the shared
  session ended is refused.

## v0.12.0

### Added

- **An AI app's connection is named, listed and signed out.** When the app redeems its code the connection gets a
  public name, its time of connecting and a place in its assistant's index; its app tokens state the name as `sid`.
  `GET /identity/connections` lists the apps connected as the caller's own assistants in their workspace, and
  `DELETE /identity/connections/{id}` signs one out; `GET`, `DELETE /identity/assistants/{assistant}/connections[/{id}]`
  do the same for an administrator of the workspace (`membership:admin`), any person's, and end them all. Each takes a
  person's own token only. A sign-out is recorded as a security event (`connection_signed_out`) naming who did it.

### Changed

- **An AI app's token stops at once when its connection ends.** Its exchange is refused, `401 err:connection:ended`,
  unless the connection its `sid` names is live and still its person's, app's and assistant's, though the token has
  not expired; a live one is marked used, at most once a minute. An app token minted before this version names no
  connection and is refused at its next exchange, so an app connected before it signs in again. An exchanging
  client that keeps passes made from app tokens should ask for one at every call (go-authbyte's
  `ExchangeDelegatedToken`), or a kept pass outlives the sign-out.

## v0.11.0

### Changed

- **A token exchanged from an AI app's token carries only the levels the exchanging client's grant names for it.** A
  grant toward an audience now lists them under `assistant_levels`, empty by default; a level of the grant that is not
  named is left out of such an exchange, as is a level the token being exchanged carries. Boxes are narrowed as
  before. So a level of authority, such as administering the membership register, never reaches a person's assistant
  unless a deployment names it. **A deployment running an MCP server through which a service names people must name
  that level**, or the names fail again as under v0.9.0: for flowbyte, `assistant_levels: [membership:people]` on the
  product API's grant toward the register.

### Security

- **A grant's scopes are checked at start.** Each must be a box (`service/feature:act`) or a level (`group:level`: one
  colon, no slash, no whitespace, both halves set), and each named level one the grant holds; anything else stops the
  start with the client, the audience and the entry named. Before, an entry such as `admin`, `*` or two scopes in one
  string loaded as written. A box, an AI app's included, is refused with any whitespace in it, a line break or a
  non-breaking space too, where only a space or a tab was.
- **Two grants toward one audience in one client stop the start.** Only the first was ever read, so the second's
  scopes were ignored unseen.

## v0.10.0

### Changed

- **A token exchanged from an AI app's token lets the exchanging client's levels pass again.** It still carries no
  box (`service/feature:act`) the app token lacks, at every hop. A level of the client's own grant (`group:level`, a
  scope with no slash) now passes as for every other exchange, where v0.8.0 and v0.9.0 removed it. So a service
  serving a person through an assistant can do its own work for them again, such as naming people at the
  membership register with `membership:people`: under v0.9.0 that exchange was given no scope and the register
  refused it. Any other scope with a slash, a malformed one included, is still held to the app token.

### Security

- **Registering a person (`POST /identity/persons`) takes only a service acting as itself**, as the person reads
  already did: a person's token, a token another service obtained by exchange and a service account's token for an
  organisation are refused `403` even when they carry `identity:admin`. The fleet's callers register people with
  their own service token and see no difference.

## v0.9.0

### Added — the eID card through eParaksts' own plugin

- **A sign-in method `legacyEid`**: the eID card in a reader, read on eParaksts' page by eParaksts' own browser
  plugin. It is a method of the eParaksts provider, off unless the deployment names it among the provider's methods
  (`OIDC_UPSTREAM_METHODS_ALLOWED=eparakstsMobile,eidScan,legacyEid`; the setting replaces the profile's set whole).
  A sign-in asking for it sends eParaksts `urn:eparaksts:authentication:flow:sc_plugin` (`EPARAKSTS_ACR_LEGACY_EID`);
  an answer carrying `sc_plugin` or `smartcard` resolves to `legacyEid` at assurance `high`. Discovery's
  `acr_values_supported` lists it where it is on, and the sign-in page names it **eParaksts eID**.
- **Its signing flows**: a `legacyEid` sign-in permits the `legacyEid` and `cscEidPlugin` signing flows, never
  `webEid`; a Web eID sign-in never permits `legacyEid`. A person signed in this way is found by their identity
  code under the eParaksts provider, as with its other methods, and signing out also ends eParaksts' session.

### Changed

- An eParaksts answer naming the plugin card used to resolve to the never-allowed `eid` method and be refused
  (403); it now resolves to `legacyEid`, which is still refused (403) wherever the deployment has not named it.
  Only an unrecognized method resolves to `eid` now. A deployment that changes nothing sees no difference.
- **The sign-in page names the card read on it Web eID** (was **eID**), so it is told apart from eParaksts eID where
  both are offered.

### Security

- **A provider other than eParaksts is no longer read with eParaksts' method words for the assurance level.** With
  no `LOA_POLICY`, the generic provider inherited them, so an answer that happened to carry `mobileid`,
  `mobile-eid`, `smartcard` or `sc_plugin` was raised to `high`. It now counts only an explicit `level:*` word and
  otherwise takes `OIDC_UPSTREAM_LOA_DEFAULT`. The eParaksts profile keeps its words; a deployment that relied on the
  old reading sets `LOA_POLICY` (or `loa_policy` on an Enterprise list entry).
- **Vocabulary tokens of equal length are matched in alphabetical order**, not in a map's random order, so an answer
  carrying `level:low` beside a card word as long resolves `low` on every run.

## v0.8.0

### Added — AI apps, signed in as one of the person's assistants

- **A sign-in client of `kind: ai_app`** connects a person's AI app to one MCP server, as the MCP specification's
  authorization asks: a public client sent back to a loopback or `https` address, its `audience` the server's
  canonical address, its `scopes` the boxes it may ask for. `/authorize` requires that one `resource` (RFC 8707,
  `invalid_target` otherwise) and boxes from the row (`invalid_scope`).
- **After the sign-in, the person chooses which of their own assistants the app is,** on a page listing them by name
  and workspace (`POST /authorize/assistant`); none is a refusal in words and no code. Needs rolebyte v0.3.0's
  `POST /api/v1/sign-in/assistants`, which `ScopeResolver` now asks (`Assistants`).
- **The app's token** is the person's, with the assistant in `act`, the boxes the person and the assistant both hold,
  `login_method` `assistant` and `loa` `low`, for the one resource, as a plain `Bearer` token for `APP_TOKEN_TTL`
  (new, default `5m`): the one token this server issues unbound to a key. The app's code exchange and refreshes take
  no DPoP proof; every other client's still needs one.
- **The app's refresh token is good once,** a used one ending the connection; every refresh asks the register again
  and ends the connection when the assistant is no longer the person's there. The app ends its connection at
  `/revoke` with no key; a connection is never part of the browser's shared session.
- **A token exchanged from an AI app's token carries nothing that token lacks,** a level included, at every hop, whatever the
  exchanging client's grant allows.

## v0.7.0

### Changed — who may name a person by identity code (security)

- **Breaking change: a generic OIDC upstream names nobody by identity code unless it is trusted to.** A person is
  found by their code across every way they sign in, so a provider that sent a code it never verified could sign its
  user in as whoever holds that code. The generic upstream's code claim is now read only with
  `OIDC_UPSTREAM_TRUST_IDENTITY_CODES=true` (new, off by default), for a provider that verified the people it signs
  in; otherwise its people are found by its issuer and their handle, like a directory's. The eParaksts profile is
  trusted, as before. A program composing several providers sets `upstream.Config.TrustIdentityCodes` per provider.
  **A sign-in stored before this release is kept as it is:** where a provider that is now not trusted had its code
  read and was linked to the person holding it, that sign-in still finds that person by the provider and its handle.
  Review such links once after the upgrade: `SELECT c.provider, c.idp_sub, c.person_sub FROM identity.credential c
  JOIN identity.person p ON p.person_sub = c.person_sub WHERE c.provider = '<the provider>' AND
  p.national_id IS NOT NULL` (the provider is `''` for this server's one upstream and a list's holder, the issuer
  for any other), and delete any that should not stand.
- **The start is refused when `OIDC_UPSTREAM_CLAIM_SERIAL` is set and the generic upstream is not trusted with
  codes,** naming both settings, so an upgrade never quietly stops matching people by the code. A deployment whose
  generic provider verifies its people sets `OIDC_UPSTREAM_TRUST_IDENTITY_CODES=true`; one whose provider sends no
  code unsets the claim.
- **The card's sign-ins are kept under a provider of their own, `webeid`,** not the empty provider the deployment's
  first upstream uses, so no provider's handle can name a card holder. The person is still found by the code. Take
  this release with the platform database's identity `V6` (its 2026-11-03 entry), which moves the stored card
  sign-ins and keeps any later card sign-in under `webeid` whichever server version makes it. In either order, the
  card goes on signing its holders in.
- **An upstream whose issuer is `webeid` is refused at the start.**

## v0.6.0

### Added — several upstream providers, for a Go program composing the service

- **`authbytecore.WithUpstreams(entries ...upstream.Entry)`** passes `New` a set of providers in place of the one the
  settings describe; the `OIDC_UPSTREAM_*` and `EPARAKSTS_*` settings are then neither required nor read. Each entry
  names its provider, the path its answers come back on, its button's name, its own words for each method, and
  whether it holds the sign-ins stored before the deployment had several providers (exactly one does). The README's
  "Several providers side by side" says what each means. This server still runs one provider from its settings: it
  has no setting, file or list for more.
- **The start is refused, naming what is wrong,** when two entries claim one name, return path or method, when an
  entry claims `webEid`, allows no method, has no issuer or authority, or returns on one of the service's own routes.
- **Each provider answers only on its own path.** A sign-in records the provider it was sent to; an answer arriving on
  another provider's path is refused before any code is exchanged, with the page that says the sign-in cannot start,
  and recorded as a failed sign-in (RFC 9700 §4.4.2). The page lists the client's ways across every provider, discovery
  offers every provider's methods, a sign-out visits the provider of the method signed in with, and a signing client's
  identities are read from the provider signed in through. A request naming ways of more than one provider in
  `acr_values` is shown the page with those ways.

### Changed

- **An answer that carries `iss` naming another issuer than the provider's is refused** before any code is exchanged
  (RFC 9207 §2.4), in this server too. A provider that sends its own issuer, or none, is answered as before.
- **A sign-in is stored under its provider and its handle,** since a handle is unique only at its provider (OpenID
  Connect Core §5.7). This server, and the card, store under the empty provider exactly as before; several providers
  need the database's identity location at `V5` (the platform database's 2026-11-02 entry). A sign-in whose provider
  sends no name keeps the person's stored name, with that database release.
- **Breaking change for a program embedding the service:** `App.Upstream()` and `App.Resolver()` are replaced by
  `App.Upstreams()`, `Configuration.RedirectURI()` is gone (each entry has its own return path), and `New` and
  `TestApp` take options.
- **A sign-in begun before the upgrade** completes on the path it was sent to, as before.

## v0.5.0

### Removed — the step-up (breaking change)

- **Breaking change: `POST /step-up` and `POST /webeid/login` are gone** (both answer `404`). A session's login method
  and assurance are fixed by its sign-in. A client that needs another proof, such as a signing step that needs a
  certificate the session did not capture, starts a fresh sign-in naming the way it wants in `acr_values`; that makes
  a new session. The card is read on this service's own sign-in page, as before.
- **Breaking change for the client registry: `step_up_methods` is no longer a setting.** The registry refuses unknown
  keys, so a registry that still lists it stops the start, naming the key. Remove the line from every row before
  taking this release.
- **A code exchange always answers a refresh token**, since every code now belongs to a new session.
- **The security events have no step-up any more:** no authentication event carries `kind: step_up`.
- **A step-up begun before the upgrade completes nothing:** its return from the provider is refused with the page that
  says the sign-in cannot start, and a card answer to it shows the sign-in page again. Such a flow lives ten minutes.

### Added — single sign-on: a browser that has signed in signs the next app in without a page

- **Every completed sign-in makes the browser's shared session:** a cookie `__Host-authbyte_sso` (the plain name only
  in development over HTTP), http-only, Secure, `SameSite=Lax`, for the session's whole life. It holds the shared
  session's id and a secret; the cache keeps only the secret's hash, and the secret is replaced at every sign-in, so a
  value the browser held before a sign-in names nothing after it.
- **A client opts in with `single_sign_on: true`** in its registration (off unless set). Such a client's
  `/authorize` is answered straight back to it with a code, and no page, when the browser's shared session fits the
  request: no `prompt=login` or `prompt=select_account`, no `max_age=0` (a `max_age` must cover the way's
  `auth_time`); a way the person signed in with that the client allows, and that `acr_values` names when it names
  any; the identity code where the client's tokens carry it; and, for a client that requires a membership, a
  membership the register already holds for the person (read only; nobody is admitted this way). Anything else goes
  on as before. The answer is a new session of its own: its own refresh token and `sid`, the ID token's `auth_time`
  that of the sign-in it rests on, and an end no later than that sign-in's.
- **`prompt=none`** is answered from the shared session when it fits, and `login_required` at the client otherwise.
- **A client that signs cannot be single sign-on:** the registry refuses `signing: true` with
  `single_sign_on: true` on one row, because a signing session's identities are read from the provider at a sign-in.
- **One person per browser:** another person's sign-in in the same browser ends the earlier shared session and every
  session signed in under it, whose refresh tokens are refused from then on. The same client signing in again in a
  browser ends its own earlier session there.
- **Signing out of one app signs out of every app:** `POST /revoke` of a session ends the shared session it was
  signed in under and, at once, every session signed in under it, of every client (single sign-on or not), with their
  refresh tokens; the browser's `GET /logout` does the same for the shared session its cookie names and clears the
  cookie. Another app open in the browser ends at its next renewal, at the latest when its access token ends
  (`USER_TOKEN_TTL`, 15 minutes by default); until then the access token it holds still works. A revoke says nothing
  of why, so a session an app discards after a failed ID token check ends the others too. An app answered from the
  shared session at the moment it is ended is not answered, and is shown the page. Nothing is sent to the apps
  themselves (no back-channel sign-out yet), and discovery still advertises no `end_session_endpoint`.
- **Security events:** authentication events of kind `shared_session_created`, `shared_session_reused` (naming the
  client), `shared_session_refused` (naming the client and why: way, age, identity, membership, register) and
  `shared_session_ended` (why: another person, sign-out; and `sessions`, how many sessions ended with it, once per
  end). None names the identity code or a name.
- **New cache keys:** `shared:{id}` and `shared-apps:{id}` (see the state table in the README).

### Fixed

- **`secret_ref: file:/path` reads the secret from the file at that path**, as the settings table says. It used to
  read a variable named after the text, found nothing, and fell through to the derived name.

## v0.4.0

### Changed — the ID card is read on this service's own sign-in page

- **The card is a way on the sign-in page**, as **eID**, where the deployment reads cards (`WEBEID_ENGINE_URL`) and
  the client's registration lists `webEid`, in the registration's order. A request naming `webEid` in `acr_values`
  is shown the page with the ways it names; the card is read when the person presses its button.
- **The page reads the card itself:** it is shown with a challenge tied to the browser; its own script
  (`/signin/card.js`) has the Web eID library (`/signin/web-eid.js`, 2.1.0, MIT, its licence in its header) ask the
  card to sign it, and posts the answer to the new `POST /authorize/card`, which needs the browser's binding cookie,
  the page's token and this service's `Origin`, has the engine check the token, and sends the browser back to the
  client with a code. Missing card software, a card that does not complete, and a browser running no script each get
  their message on the page.
- **A window that opened the page cannot reach it:** the page is answered with `Cross-Origin-Opener-Policy:
  same-origin`. The card's library takes its answer from any message the page receives, so a site that opened the
  page could otherwise post a forged one into it.
- **The policy allows script from this service's own files:** `script-src 'self'`; nothing inline.
  On a page that carries the card, `form-action` also names the origin of the client's `redirect_uri`: the card's
  answer returns there with a redirect, which Chromium and WebKit refuse to follow from a form whose policy does not
  name it.
- **Removed: `GET /webeid/challenge`**, the server-to-server start of a card sign-in. **`POST /webeid/login`** now
  completes a card step-up only; a sign-in flow is refused there.
- **Callers to move:** an application that read the card on its own page starts a redirect sign-in naming `webEid`
  instead. The web-eid engine's `WEBEID_ORIGIN` names this service's own public origin.

## v0.3.0

### Added — this service's own sign-in page, for a request that names no way in

- **A request to `/authorize` without `acr_values` is shown this service's sign-in page** instead of being sent
  straight to the provider: *Sign in to {client}*, one button per method the client's registration lists that the
  provider can start, in English or Latvian, under this service's name. The person's pick is sent to the provider with
  that method's own code. A request that names a way, or `prompt=none`, never sees it. A client allowed no such method
  is told on the page, where it used to get `unmet_authentication_requirements` at its address.
- **Every sign-in is tied to the browser that started it** by an http-only cookie (`__Host-authbyte_signin` over TLS
  and outside development): the provider's answer, code or error, is refused in any other browser before its code is
  exchanged, and the page's choice needs the cookie, a token derived from it and this service's own `Origin`.
- **A cancel or a provider failure** of a sign-in begun on the page brings the person back to the page, saying what
  happened; one whose client named the way is answered at the client as before.
- **A request this service cannot place** (an unknown client, an unregistered `redirect_uri`, a provider return it
  does not know) gets a page saying so when it asks for HTML; other callers get the same error answers as before.
- **`POST /authorize`** takes the request as a form, as OpenID Connect requires of an authorization endpoint. A post
  that arrives without the browser's binding cookie (any post from another site, which the cookie's `SameSite=Lax`
  keeps it from) sets none: it is answered `303` to the same request as a `GET`, so a browser keeps the binding it
  holds and its sign-ins under way in other tabs still finish.
- **Rate limit** on `/authorize` and the page's choice: `SIGN_IN_RATE_LIMIT` (60) per client address per
  `SIGN_IN_RATE_WINDOW` (one minute), `429` with `Retry-After` past it; `0` turns it off.
- **New settings:** `OIDC_UPSTREAM_DISPLAY_NAME` (the generic provider's button), `SIGN_IN_OPERATOR_NAME` and
  `SIGN_IN_OPERATOR_MARK_FILE` (the page's foot line), and the two above. Discovery lists `ui_locales_supported`.
- **Callers to move:** an application whose sign-in names no way now shows the page in between; one that should go
  straight to its provider sends its way in `acr_values`.

### Added — OpenID Connect sign-ins: an ID token, the client's nonce, `prompt`, `max_age`, and the issuer on every return

- **An ID token for a sign-in that asks `scope=openid`**, answered at its code exchange (by redirect or by card): `iss`,
  `sub`, `aud` (the client alone), `iat`, `exp`, the client's `nonce`, `auth_time` when it is known, `acr` (the sign-in
  method met), `amr` (registered means only: a card's are `hwk`, `mfa`, `pin`, `sc`) and `sid`, a public session name
  of its own. Nothing personal beyond the subject; no `azp`. Signed with the deployment's key, ES256 only (the standard
  asks RS256 be supported too; every client this release serves checks ES256). A refresh, a step-up's exchange, client
  credentials and token exchange answer none.
- **`prompt`:** `none` is answered `login_required` (this server holds no browser session yet); `none` beside another
  value `invalid_request`; `consent` `consent_required` (no consent page); `login` and `select_account` are passed to the
  provider; other values are ignored. **`max_age`** asks the provider to sign the person in again, is passed on, and a
  sign-in older than it is refused with `unmet_authentication_requirements`; a malformed one is `invalid_request`.
  A sign-in the provider was made to repeat (`prompt=login` or any `max_age`) whose own time is from before the
  request is refused the same way: the provider answered from its own session.
- **Refused rather than ignored:** `request` (`request_not_supported`), `request_uri` (`request_uri_not_supported`),
  `id_token_hint` and a nonce over 512 characters (`invalid_request`). `display` and `ui_locales` cause no error, and
  `ui_locales` is passed to the provider.
- **Every return to the client through the browser names this issuer** (`iss`), code and error alike. The card
  door's code answer is `Cache-Control: no-store`.
- **One issuer value:** a trailing slash on `AUTH_ISSUER_URL` is dropped when the configuration loads, so discovery,
  the browser's `iss` and every token name the same string.
- **Discovery** lists the ID token's settings, the method names `acr_values` takes, the claims, and
  `authorization_response_iss_parameter_supported: true`; it says `request_uri_parameter_supported: false`.

### Changed — `acr_values` speaks this server's method names

**Breaking for every client that names a method:** `acr_values` takes this server's own method names
(`eparakstsMobile`, `eidScan`, `upstream`, as a client's registry row lists them), exactly as written. A provider's own
code, such as an eParaksts flow URN, is now refused with `unmet_authentication_requirements`; the server sends the
provider its own code for each method named.

### Fixed

- **`/token` and `/identity` answers carry `Cache-Control: no-store` and `Pragma: no-cache`.** They carried no cache
  header.
- **Access tokens are typed `at+jwt`**, so a reader can tell them from ID tokens signed with the same key; a token
  exchange refuses a subject token of any other type. **A registry row whose `client_id` is also an audience** is
  refused at the start, since its ID tokens would be accepted there.

### Changed — each sign-in client is a registry row of its own, so one deployment serves several products

**Breaking for every deployment: the client registry takes a new shape, and the start refuses the old one by name.**
What was one setting for the whole deployment, or written in the code, is now each sign-in client's own. Move a
registry like this:
- `public_clients` becomes **`sign_in_clients`**, and `allowed_redirect_uris` becomes **`redirect_uris`**.
- Every row gains **`type`**: `public` (no secret, PKCE alone) or `confidential` with a **`secret_ref`** resolved like
  a service client's.
- Every row gains **`audience`**, the `aud` of its user tokens. **`AUTH_USER_AUDIENCE` is no longer read**: put its
  value on each row that used it.
- Sign-out landings move from `redirect_uris` to **`post_logout_redirect_uris`**. `/logout` accepts only those: a
  sign-in return is no longer a sign-out landing.
- A row lists what its people get, and gets nothing it does not list:
  - **`baseline_scopes`**: the scopes minted where no membership is asked. The signing scopes are no longer written
    in the service. A row whose people need a membership, explicitly or because a register is wired and it leaves
    `membership_required` unset, may not list any: the start is refused.
  - **`claims`**: which of `name`, `given_name`, `family_name` and `serial_number` its tokens carry. The national
    identity code goes only where it is listed. The session still keeps it, so a step-up still compares the person.
  - **`methods`**: the sign-in methods it allows. **`step_up_methods`**: those it may step up to, a subset; none
    means no step-up.
  - **`signing`**: whether `/identity` tells its tokens the signing flows, and whether its sign-ins capture the
    person's signing identities and certificates.
- **`client_name`**, **`logo_uri`** and **`backchannel_logout_uri`** are kept for later use; nothing shows or calls
  them yet.

The start is also refused for a confidential row without a secret, a public row with one, a step-up method outside
the row's methods, an unknown claim, one id under both sections, a `logo_uri` that is not `https`, and an address
that is not absolute or carries a fragment. A sign-out or back-channel address may use `http` only for a
confidential client. A row none of whose methods the deployment offers starts with a warning.

### Changed — a token carries its client's audience, scopes and personal claims

- A user token's `aud` is its client's `audience`, at the code exchange and at refresh, and the audit's token-issued
  record names it. A user token now carries **`client_id`**, the client it was issued to ([RFC 9068 §2.2]).
- A refresh after the client was disabled or removed is refused `401`.
- `/identity` accepts a token for any enabled sign-in client's audience, and no other. It answers `permitted_flows`
  only to a token of a client whose row says `signing: true`.

### Changed — the sign-in methods are the client's

- `/authorize`: `acr_values` naming a method the client is not allowed is answered at the client's address with
  `error=unmet_authentication_requirements`, as a method nobody offers was. A request naming none may complete only
  with a method the client allows that the provider offers, and a client allowed none of those gets the same answer.
- `GET /webeid/challenge` answers `403` to a client not allowed `webEid`, before any flow is stored.
- `POST /step-up` accepts a `method` only from the client's `step_up_methods`. Another answers `422`, as a method
  outside the fixed list did.

### Added — a confidential client proves itself at the token endpoint

- At every grant a confidential client sends its secret by HTTP Basic (`client_secret_basic`, the id and secret each
  form-encoded first, [RFC 6749 §2.3.1]) or in the form (`client_secret_post`). Both in one request is refused
  ([RFC 6749 §2.3]). A public client that sends a secret is refused.
- The code exchange checks the client before the code is spent, so a stolen code is useless without the secret.
- `/revoke` needs the secret too ([RFC 7009 §2.1]), and `POST /step-up` takes it as `client_secret` in its body,
  since its `Authorization` header carries the person's token.
- A missing secret at `client_credentials` or token exchange now answers `401` where it answered `400`.
- Discovery lists `client_secret_basic`, `client_secret_post` and `none` for the token and revocation endpoints.

### Fixed — a service that registers a person is recorded as a service

The access audit's record of `POST /identity/persons` names a caller whose id begins `svc:` as a service, on the
`background` channel. It recorded every caller as a person, on the `interactive` channel.

### Changed — dependencies, again

go-authbyte v0.35.0 (from v0.32.0: the audience list the identity door's check needs) and pgx v5.12.0.

### Changed — the refresh token is a value of its own, bound to its client

**Breaking for every client.** The `refresh_token` a code exchange answers used to be the session's internal id,
and the sign-out address carried it in the browser. Now:
- **The first code exchange of a session answers a new random refresh token.** The session's internal id never leaves
  the service, and the store keeps the token only as a hash. A step-up's code exchange answers no `refresh_token`:
  keep the one you hold.
- **A refresh names its client.** `grant_type=refresh_token` requires `client_id`, and only the client the token was
  issued to may use it, with the same DPoP key as before. Another client's use is refused `401`, like a token that is
  gone, and the session goes on for its own client.
- **`POST /step-up` names the session by `refresh_token`** (it was `session_id`) together with the `client_id` the token
  was issued to:

  ```json
  {"refresh_token": "…", "client_id": "portal-spa", "method": "webEid", "code_challenge": "…", "redirect_uri": "…"}
  ```

### Changed — sign-out ends the session server to server; the browser's address names no session

**Breaking for every client that signs out.** `GET /logout` no longer reads `sid` and ends no session: a refresh
token in a browser address is kept in history and logs. Sign out in two legs:
1. **`POST /revoke`** ([RFC 7009]), server to server, with a DPoP proof of the session's key:

   ```
   token=<the refresh token>&token_type_hint=refresh_token&client_id=portal-spa
   ```

   `200` when the session is ended, and also when the token is unknown; `401` for another client's token or a proof of
   another key (the session goes on); `503` when the store cannot be read. The ending is recorded as a security event
   (`session_ended`) naming the person and the login method.
2. **`GET /logout?client_id=…&redirect_uri=…&login_method=…`** as before, for the browser: it passes through the
   identity provider's logout for a federated method.

A client that still sends only the browser leg leaves the session alive until its lifetime ends. The discovery
document names the endpoint: `revocation_endpoint` and `revocation_endpoint_auth_methods_supported: ["none"]`.

### Fixed — a session's lifetime is counted from its sign-in

Every save of a session used to restart its twelve hours, so a step-up or a code exchange extended it. A session now
ends `SESSION_TTL` (new setting, default `12h`) after its sign-in, whatever is saved on it later, and a save that
lands after the session has ended does not bring it back.

### Changed — sessions live in the application's cache (`CACHE_*`)

**Breaking for every deployment.** `REDIS_URL` and `REDIS_URL_FILE` are gone. Login flows, application codes,
sessions, refresh grants and the DPoP replay guard live in the shared cache, configured by azugo's settings:

```
CACHE_TYPE=redis
CACHE_CONNECTION=rediss://valkey.example:6380/0
CACHE_PASSWORD_FILE=/run/secrets/cache-password
```

- **The service refuses to start on `CACHE_TYPE=memory`, or with `CACHE_TYPE` unset, in every environment.** With two
  instances a login begun on one would be unknown to the other, and each would accept a replayed DPoP proof once.
- A `CACHE_PASSWORD_FILE` that is missing or empty stops the start, instead of connecting without the password.
- Client-side caching is off by default (`CACHE_CLIENT_CACHE=false`).
- A cache span in a trace is named by its operation and instance (`GET sessions`), never by its key.
- **Taking this version signs everyone out once:** sessions and logins in progress are kept under a new key layout,
  and the old one is not read.

### Changed — dependencies

go-gdpr-audit v1.1.8 (a queued access record keeps the resource of its own request) and go-platform-kit v1.11.6 (the
correlation id is copied before it outlives its request).

### Fixed — a sign-in completes only with a method the request asked for

A request's `acr_values` used to be passed to the provider and then forgotten, so a provider that answered with
another method (its own session still live for it, say) produced a session the client never asked for.
- **At `/authorize`**, each value in `acr_values` must name a method the provider offers, read with the provider's own
  vocabulary. A request naming any other value is answered at the client's registered address with
  `error=unmet_authentication_requirements` and the client's `state`, before a flow is stored or the browser is sent
  on.
- **At completion**, at the provider callback and at the card door alike, the method achieved must be one of those
  asked for. Otherwise no code is issued, nothing is written to the identity store, the failure is recorded with the
  method achieved, and the provider callback sends the browser to the client with
  `error=unmet_authentication_requirements` and its `state` (the card door answers `401`).
- A request that names no method accepts any method the provider allows, as before.

### Fixed — a step-up must be completed by the person the session belongs to

A step-up used to check only the login method, so another person's card, or another person's sign-in at the
provider, could raise a session's assurance level. Now the step-up is refused, at the provider callback and at the
card door alike, unless:
- for a session whose login carried an identity code, the step-up's login carries the same code;
- for a session without one (a directory sign-in), the step-up's login is the same credential at the same provider.

A login with a code never raises a session without one, or the other way round, because nothing links the two yet.
The refusal answers `401` like the other step-up refusals and is recorded as a step-up failure with its own reason.
The session is left as it was. Sessions now keep the login's provider handle and provider, so a directory session
signed in before this version cannot be stepped up; signing in again fixes it.

### Changed — a token exchange checks where the subject token came from

**Breaking for every deployment whose edges exchange a person's token.** Add `act_from` to each such client in the
client registry before taking this version, or its exchanges are refused.
- **A client exchanges only a subject token issued for itself or for an audience it lists under `act_from`.** A
  product's edge lists the product's user audience (`AUTH_USER_AUDIENCE`), for example `act_from: [portal-api]`. A
  token addressed to the client itself needs no entry, so a service passing on what was delegated to it keeps working
  unchanged. A subject token with no audience is refused.
- **The refusal** answers `403`, as a refused delegation already does, and is recorded as a delegation refusal with
  its own reason.
- **The registry refuses unknown keys.** A misspelled key used to load as if it were absent; now the service refuses
  to start and names the line. Check a registry before deploying: one that carried keys this service never read will
  stop the start.

### Changed — PKCE is S256 only, and discovery advertises no ID token

**Breaking for a client that sends `code_challenge_method=plain` or no method at all.** Such a client gets a refusal
where it used to be let through with the weaker form.
- **`/authorize`** takes PKCE only with `code_challenge_method=S256`. An absent method means `plain` (RFC 7636 §4.3),
  so it is refused too, as is a missing `code_challenge`. The refusal is an authorization error response: the browser
  goes back to the client's registered `redirect_uri` with `error=invalid_request` and the client's `state`, before
  any login flow is stored. The `redirect_uri` is checked first, so the refusal never goes anywhere else. A missing
  `code_challenge` used to be answered with a `400` page.
- **`/webeid/challenge`** refuses the same requests with a `422`.
- **The token endpoint** verifies a code only against an S256 challenge.
- **The discovery document** no longer lists `id_token_signing_alg_values_supported`, because no ID token is issued.
  It now lists `none` beside `client_secret_post` in `token_endpoint_auth_methods_supported`, because a browser
  client proves PKCE at `/token` instead of presenting a secret.

### Added — the store's address can come from a file

`REDIS_URL_FILE`: the address of the store that holds flows, sessions and replay guards carries the store's password,
so it can now be read from a file (for example one a secrets agent writes). `REDIS_URL`, when set, still wins, so an
existing deployment changes nothing. A missing or empty file leaves the address unset, and the service refuses to
start because the address is required.

### Changed — the register is asked only about the person being signed in

**Breaking, together with the register.** Release it with the register version that serves the sign-in doors, and in
the same deployment change: point `ROLEBYTE_URL` at the register's sign-in listener (`http://rolebyte:8081` in the
stacks), set the register's `SIGN_IN_CLIENT` to this service's `AUDIT_CLIENT_ID`, and remove every registry grant of
`membership:claim` or `membership:resolve`.

- **Each call to the register carries a token minted for it, naming the person.** At token issue this service mints, in
  its own process, a short-lived token for each sign-in door call: the person (or service account) being signed in as
  `sub`, this service as the acting client (`act`), the door's one scope, bound to the outbound client's DPoP key. It
  sends it to the register's sign-in listener: `POST /api/v1/sign-in/claims`, then `POST /api/v1/sign-in/memberships`,
  and `POST /api/v1/sign-in/directory-admissions` for a directory login. The requests name nobody; the register answers
  for the token's subject alone. No token endpoint and no registry grant are involved any more.
  The token lives one minute and is always bound to the outbound key: a mint without a key thumbprint is refused.
- **An answer about another person is a security event.** It already minted nothing and failed the issue closed
  (`502`); it now also emits `authz.denied` with `kind: sign-in`, which a healthy deployment never produces.
- **Built on go-authbyte's `Client.DoWithToken` and `Client.Thumbprint`** (the release after v0.31.2).

### Changed — built with Go 1.27.3

The service is built with Go 1.27.3 (`go.mod` and the image). Go 1.27.2's `crypto/x509` still trusts
certificates issued by intermediates since found compromised, and the vulnerability checker reports it as
reachable from any call over TLS; under 1.27.3 it reports none. Nothing about the configuration changes.

### Added — a directory sign-in keeps the person's email address

A person who signs in through an organisation's own directory now has the email address the
directory sends kept with their record. The address is read from the verified id_token where it
carries one, otherwise from userinfo, and trimmed. The identity store keeps it only when it is
address-shaped, and keeps none for a person who holds a national identity code. A login is never
refused over it, and a card login sends none. An address carrying a control character, a line or
paragraph separator, or an invisible formatting character (a direction override, a zero-width
character) is dropped and the sign-in goes on. `OIDC_UPSTREAM_CLAIM_EMAIL` names the claim
(default `email`); set it where a provider uses another name.

### Added — two service-only reads of how a person signs in

Both sit beside `POST /identity/persons`, answer `Cache-Control: no-store`, and are for a **service
acting as itself** only: a person's token is refused even when it carries the scope, and so are a
token another service obtained by exchange to act for someone and a service account's token for an
organisation. The two scope levels are
separate, so a grant to read the lines never reaches a code. Neither echoes a value it was sent in
a refusal.

`POST /identity/persons/lines` needs `identity:lines`. It answers, for up to 500 people, whether
each can sign in, the email kept for them (only when there is one) and, for a person holding a
national identity code, its country and the length of the code as a person is shown it. The code
itself is never in the answer. A person the platform does not know is left out.

```
POST /identity/persons/lines      Authorization: DPoP <service token carrying identity:lines>
{"subjects": ["sub:01J8X2K4M9N7P3Q5R6S8T0V1W2", "sub:01J8X2K4M9N7P3Q5R6S8T0V1W3"]}

200 {"lines": [
      {"subject": "sub:01J8X2K4M9N7P3Q5R6S8T0V1W2", "signsIn": true, "country": "LV", "length": 12},
      {"subject": "sub:01J8X2K4M9N7P3Q5R6S8T0V1W3", "signsIn": false, "email": "person@example.org"}]}
422 err:identity:invalid    more than 500, an empty or non-list body, or a subject that is not "sub:" and a 26-character id
403 err:identity:forbidden  not a service acting as itself, or the identity:lines scope is missing
```

`GET /identity/persons/{personSub}/code` needs `identity:code`, takes the bare 26-character person
id and answers the person's national identity code the way a person is shown it, with its country.
Each code answered is recorded with the access audit as a read of that person's identity record by
the calling service (`identity.read`, marked `identityCode`; the code is never in the record). The
record is a routine one: an access audit that is down does not stop the answer, and the caller
records the disclosure it makes onward, which is the record that gates it.

```
GET /identity/persons/01J8X2K4M9N7P3Q5R6S8T0V1W2/code   Authorization: DPoP <service token carrying identity:code>

200 {"code": "XXXXXX-XXXXX", "country": "LV"}
404 err:identity:not_found  the person is not known, or holds no identity code
422 err:identity:invalid    the id is not a 26-character person id
403 err:identity:forbidden  not a service acting as itself, or the identity:code scope is missing
```

## v0.2.2

A security release.

### Fixed — a token refresh no longer admits anyone through a directory

A person who signs in through an organisation's own directory and holds no membership is offered
to the register's admission door, which makes them a member of the organisation that attached that
directory. Until now a token refresh made the same offer. So a session whose person the register no
longer held, after the register was restored or rebuilt, made that person a member again without
anyone signing in. Admission now happens only at a sign-in. A refresh that resolves to no membership
is refused with `403` `err:membership:notMember`, the same as for anyone else without a membership,
and the person is admitted at their next sign-in. A person removed from an organisation was already
refused at the door, and still is. Nothing about the configuration changes.

### Fixed — a refresh while the session store cannot be read is no longer a refusal

A refresh that could not read the session store was answered `401`, the same as a refresh token
whose session is gone. A caller that ends its own session on that answer ended it for a brief store
outage. Such a refresh now answers `503` `err:upstream:unavailable`, and `401` again means the
session is no longer held.

```http
POST /token   grant_type=refresh_token   (the session store unreachable)
503 {"code": "err:upstream:unavailable", …}
```

## v0.2.1

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, `go-gdpr-audit` → v1.1.6, azugo → v0.40.0, `go-redis` → v9.23.0,
  `fasthttp` → v1.75.0, plus 39 indirect modules with them. The go-authbyte releases in between add
  features this service does not use, with one visible change: when the authorization server refuses
  a token request, the error no longer repeats the server's answer, so a log line built from that
  error stops carrying it (the message is now `the token call responded <status>`). None of azugo
  v0.40.0's behaviour changes reaches this service: it sets no cookies, its redirects (on to the
  identity provider, back to the application, and on logout) all answer GET requests, so the new
  `303` after a non-GET request does not apply to them, it makes no outbound calls through azugo's
  HTTP client and it implements no azugo cache.

### Notes

- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**; `govulncheck` reports **no
  vulnerabilities found**.

## v0.2.0

### Changed — each card login also permits the CSC flow that reads the card its way

A Web eID login (the card in a reader) now permits `cscEidPlugin` besides `webEid`; an eID Scan login (the card
read by a phone) permits `cscEidScan` besides `eidScan`. Neither login reaches the other card route. The
session's `permitted_flows`:

```json
{ "login_method": "webEid",  "permitted_flows": ["webEid", "cscEidPlugin"] }
{ "login_method": "eidScan", "permitted_flows": ["eidScan", "cscEidScan"] }
```

### Changed — an eParaksts Mobile login no longer permits the CSC signing flow

The CSC remote-signing flow authenticates with the eID card only (read by a phone, or in a card reader), so
it is no longer among the flows an eParaksts Mobile login may drive. The single `csc` flow name is also
retired in favour of two, `cscEidScan` and `cscEidPlugin`, named for how the card is read. The session's
`permitted_flows` for an eParaksts Mobile login:

```json
{ "login_method": "eparakstsMobile", "permitted_flows": ["eparakstsMobile", "eparakstsMobileEseal"] }
```

A Web eID or eID Scan login permits the CSC flow that reads its card the same way (above).

## v0.1.2

### Changed — a token is minted only from a register answer about the person who signed in

With a membership register wired, the register's resolve answer now has to name the subject it is
about (`subjectKey`), and it has to be the subject asked about. An answer about anyone else, or one
that names nobody, refuses the token instead of minting its memberships:

```
POST /token   (a user token, register wired)
→ 502 { "code": "err:upstream:unavailable" }   when the register's answer is not about this person
```

Every resolve also writes one info line, `membership resolved`, with the key asked, the key
answered for, and each membership's tenant and scopes. **Upgrade the register first:** a register
that does not yet name its subject makes every login that needs a membership fail this way.


### Changed — signing out no longer ends a directory provider's session

Signing out through `GET /logout` used to send every upstream login on through the provider's
end-session endpoint, ending the session the provider keeps in the browser. That is right for a
provider whose short-lived SSO session on a shared device would otherwise sign the next person in
as the previous one — the eParaksts profile keeps doing it — and wrong for a directory provider,
whose session is the person's whole estate: signing out of this application signed them out of
their mail and documents too, after a page asking which account to sign out of. The generic
connector now signs out **locally by default**: this service's session ends and the browser
returns to `redirect_uri`; the provider's session is left alone. A deployment that wants the
front-channel hop for a generic provider lists the methods:

```
OIDC_UPSTREAM_METHODS_FEDERATED=upstream
```

The logout audit event's `federated` attribute says which of the two happened. Nothing changes for
the eParaksts profile.

### Added — the generic connector verifies the provider's id_token

When the upstream provider publishes a key set — its discovery document names a `jwks_uri`, as
every mainstream provider's does, or `OIDC_UPSTREAM_JWKS_URL` and `OIDC_UPSTREAM_ISSUER` are set
for a provider configured by explicit endpoints — every login must now carry an id_token that
verifies: signed with one of the published keys (RS256 · PS256 · ES256 only), `iss` equal to the
issuer, `aud` containing this client, `exp` and `iat` within `TOKEN_CLOCK_SKEW_LEEWAY`, the `nonce`
this service sent with the authorize request, and a subject equal to userinfo's. A missing or
failing id_token refuses the login — `401`, the reason in the login-failure audit event, no claim
value in it. The id_token's claims win over userinfo's where both carry one, and its `acrs` join
the `amr` list for the `LOA_POLICY` vocabulary. **Without a key set nothing changes**: the eParaksts
profile and any provider with fixed paths and no `jwks_uri` stay userinfo-only.

Two claim maps for an organisation whose people sign in through its own directory:
`OIDC_UPSTREAM_CLAIM_DIRECTORY_ID` (default `sub`; `oid` for Microsoft Entra ID) names the durable
identifier the person's credential is stored under, and `OIDC_UPSTREAM_CLAIM_ACCOUNT_STATUS`
(`acct` for Entra) with `OIDC_UPSTREAM_ACCOUNT_STATUS_GUEST` (default `1`) tells a member of the
directory from a guest in it.

```
OIDC_UPSTREAM_AUTHORITY_URL=https://login.microsoftonline.com/<tenant-id>/v2.0
OIDC_UPSTREAM_SCOPES=openid profile email
OIDC_UPSTREAM_CLAIM_SERIAL=            # empty: a directory carries no identity code
OIDC_UPSTREAM_CLAIM_DIRECTORY_ID=oid
OIDC_UPSTREAM_CLAIM_ACCOUNT_STATUS=acct
OIDC_UPSTREAM_METHOD_DEFAULT=upstream
OIDC_UPSTREAM_METHODS_ALLOWED=upstream
OIDC_UPSTREAM_LOA_DEFAULT=low
```

**A login without an identity code is no longer refused.** The identity store creates the person
without one, resolved by their credential on every later login; such a person stays separate from
the same human's card login until linked by a deliberate act (a later release). Requires the
platform database at `identity/V3` — against an older one the login is refused as before.

### Added — a login through an organisation's directory is admitted into the tenant that attached it

At token issue, a person who came through the upstream provider and holds no membership is offered
to the membership register's admission door (`POST /api/v1/directory-admissions`, on the
`membership:claim` scope this service already holds toward the register — **no registry change**):
the tenant that attached that issuer as its directory admits them as an active member with **no
grants**, and the token is minted for that tenant with an empty scope set — a member who holds
nothing until an administrator assigns a role. A guest in the provider's directory is not offered
and is refused as before (`403 err:membership:notMember`); so is everyone whose issuer no tenant
attached. A person already holding a membership is never offered, so a refresh costs no extra
call. **Requires a register release that exposes the door**: an older register answers `404`, and
the issue fails closed (`502 err:upstream:unavailable`) for exactly the people who would have been
admitted — deploy the register first.

### Changed — two configured upstream families refuse to start

Setting both `OIDC_UPSTREAM_*` and `EPARAKSTS_*` used to select the generic connector silently.
The service now refuses to start: *two upstream identity providers are configured (OIDC_UPSTREAM_*
and EPARAKSTS_*): this service runs exactly one — unset one family*. A deployment that carried
eParaksts placeholders beside a generic connector removes them.

### Changed — the membership register is asked by the person's platform subject, never their identity code

At token issue this service asks the membership register which organisations a person belongs to. It
asked by the person's national identity code, typed `pno:<code>`; it now asks by their **platform
subject** — the stable id the identity store keys the person on, which is the token's own `sub` —
typed **`sub:<person id>`**. A service account is still asked for by its client id (`svc:<client id>`).
No token changes shape: the key is a function of `sub`, and every consumer derives it the same way, so
nothing new is minted and the identity code (`serial_number`) stays on the token for the signing side.

```
register lookup, before:  claim + resolve by "pno:PNOLV-XXXXXXXXXXX"
register lookup, after:   claim + resolve by "sub:01J8X2K4M9N7P3Q5R6S8T0V1W2"   (= "sub:" + the token's sub)
```

**Removed with it:** the refusal *"the login carries no identity code"* (a 502 at token issue). A
session always has a subject, so a login method that supplies no identity code can be issued a token
and resolved against the register like any other.

**Deploy order.** The register's database migration that retires the `pno:` kind comes first, then the
register service and this service together. Against an older register this service's `sub:` keys are
refused by the register's constraint; an older authorization server's `pno:` keys are refused by the
new register at every write door and resolve to nobody. Neither combination runs; migrate, then redeploy.

### Added — `POST /identity/persons`: a person gets a platform subject before their first login

An administrator registering or inviting somebody — or recording a person who will never log in —
needs that person's platform subject to register them under, and until now a subject existed only
once the person had logged in. The new door creates the person row in the identity store with the
canonical identity code and whatever name is known, and **no credential**: a record, not an account.
Nothing can log in as them until a login attaches a credential, and that login lands on this row
because the same canonical code is matched there.

```
POST /identity/persons            Authorization: DPoP <token carrying identity:admin>
{"identityCode": "PNOLV-XXXXXX-XXXXX", "name": "…", "givenName": "…", "familyName": "…"}

201 {"personSub": "01J8X2K4M9N7P3Q5R6S8T0V1W2", "created": true}     the person is new
200 {"personSub": "01J8X2K4M9N7P3Q5R6S8T0V1W2", "created": false}    already known (registered, or logged in before);
                                                                      names are filled only where the row has none
422 err:identity:invalid    the code names no country, or an identity type this platform does not know — never echoed
403 err:identity:forbidden  the token does not carry identity:admin
```

The scope is minted like every other: a role in the membership register grants it to an
administrator; for bring-up a registry client may hold it as a service-token grant. Each registration
is recorded as a GDPR-audit identity write (the administrator as actor, the person as subject), routine
and fail-open like the login path's own record. **Nothing to configure.**

## v0.1.1

### Removed — `OIDC_UPSTREAM_COUNTRY`

The setting is gone. It supplied a country for an identity-code claim that carried none, so that a
bare national code could be stored in the canonical `PNO<CC>-<code>` form. Two things were wrong with
it: the variable was never bound to the configuration in the first place, so setting it had no effect
and produced no warning; and the design was unsound even had it worked, because one value applies to
every person who logs in through the provider. A deployment whose users hold codes from more than one
national register would have filed some of them under another register's country — a perfectly valid
key belonging to the wrong person, with nothing to notice it by.

**If you set it:** nothing changes, because nothing was reading it. No deployment behaviour differs.

**What the service does now:** the claim named by `OIDC_UPSTREAM_CLAIM_SERIAL` must carry an identity
code that states its own country (`PNOLV-XXXXXXXXXXX`). A bare code refuses the login, as it already
did. The remedy is a claim mapping at your identity provider, where the identity **type** can be
stated alongside the country rather than assumed. Card login is unaffected: it takes the country from
the card certificate's own subject attribute, which is a fact about the person holding the card.

### Added — tenant service accounts: a machine that is a member of an organisation

A registered service client can now act **for an organisation** rather than only as itself. At
`POST /token` with `grant_type=client_credentials`, a client that adds `tenant=<id>` is treated as a
**service account**: its membership in that organisation is checked in the membership register (the
register key is the client id itself, e.g. `svc:acme-dms`), the organisation is minted into the token
as `tenant`, and the scopes are what the client's registry grant allows **and** its membership grants.
Not a member of that organisation → `403 err:membership:notMember`; a member with no role toward the
requested audience → `403`; no register configured → `403 err:membership:notMember`; register
unreachable → `502 err:upstream:unavailable`. A client that names no tenant is unchanged: the registry
alone decides, no register is consulted, no tenant is minted. The issue event records the tenant.

```http
POST /token
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…

grant_type=client_credentials&client_id=svc:acme-dms&client_secret=…&audience=svc:signbyte-integration-api&scope=signing-requests:write&tenant=01TENANTACME
```

```http
HTTP/1.1 200 OK
{ "access_token": "eyJ…", "token_type": "DPoP", "expires_in": 300 }
```

The token's claims: `sub` and `client_id` `svc:acme-dms`, `tenant` `01TENANTACME`, `scope`
`signing-requests:write`, `cnf.jkt`.

### Changed — token exchange acts for a service account, never for a platform service

RFC 8693 token exchange admits a **service** subject when its token carries a `tenant` — the token of a
service account, which nothing but a verified membership mints — and carries that tenant into the delegated
token together with the actor chain. A service token without a tenant (a platform service acting as itself)
is refused as before, `403`, and the refusal is now recorded as an authorization-denied security event
naming the requesting client and the subject it asked for. People are exchanged exactly as before.

### Changed — who is asked about membership is decided per browser client

Until now one knob, `ROLEBYTE_URL`, decided that **every** person needs a membership. Each browser client's
registry row can now say it for its own people: `membership_required: false` keeps a client's people on the
baseline scope set with no tenant, and **the register is never asked about them**; `true`, or unset with a
register wired, keeps today's behaviour (no membership → `403 err:membership:notMember`). One deployment can
therefore serve a public portal and a members-only product from one issuer. A row that requires a membership
in a deployment with no register refuses to start. Existing deployments change nothing: the default with a
register wired is "required", without one "baseline".

```yaml
public_clients:
  - client_id: portal-spa
    enabled: true
    membership_required: false
    allowed_redirect_uris: [https://portal.example/api/portal/v1/login/callback]
```

### Changed — several memberships are the person's choice, not a refusal

A person who belongs to several organisations was refused with `409 err:membership:ambiguous`. Their token
is now issued with **no tenant and no scopes** — never the union — and the token response lists the
organisations to choose from in a new `tenants` member. The client shows the choice and repeats the login
with `GET /authorize?tenant=<id>`; the choice rides the login into the token issue, is checked against the
person's memberships (an organisation they do not belong to → `403 err:membership:notMember`) and the chosen
organisation's scopes and `tenant` are minted. The session remembers the choice, so a refresh re-resolves the
same organisation. The `409` is no longer produced.

```http
HTTP/1.1 200 OK
{ "access_token": "eyJ…", "token_type": "DPoP", "expires_in": 900, "refresh_token": "…",
  "tenants": ["01TENANTA", "01TENANTB"] }
```

Sessions established before this release carry no client id; at their next refresh they are treated as a
client that requires a membership. In a deployment whose people are on the baseline, such a session is
refused once and the person signs in again.

### Fixed — a version tag points at the signed image digest again

Publishing a release re-pointed the version tag by rewrapping the image manifest into a new
manifest list, which gave the tag a **different digest from the one the signature covers** — so
verifying the signature on a version tag failed. The retag is now a plain pull, tag and push, which
keeps the digest and therefore keeps the signature valid. Separately, a release published right
after a merge could race the branch build; the job now waits for the image to be published before
tagging.

**A version tag published before this needs one release re-publish** to be re-pointed at the signed
digest. Verifying the rolling `:develop` or `:latest` tag was never affected.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Changed — one identity code per person, whichever way the card or the provider writes it

A person's identity code now reaches every store and every token in **one spelling**: the identity
type, the country, a hyphen, and the national code with its separators removed —
`PNOLV-XXXXXXXXXXX`. The same person's card certificate may write `PNOLV-XXXXXX-XXXXX` and a
provider may send `XXXXXX-XXXXX`; compared as text those were three different people, and documents
signed under one spelling were unreachable from another.

What an integrator sees: the `serial_number` claim in an issued token, and the identity code the
signer-slot match compares against, are now that one spelling.

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=…&client_id=portal-spa&code_verifier=…
```

```json
{ "sub": "01J…", "serial_number": "PNOLV-XXXXXXXXXXX", "scope": "…", "tenant": "…" }
```

Nothing is guessed. A code that already names its country keeps it — a Lithuanian person
authenticating through a Latvian provider stays Lithuanian. A code that names none is keyed under
the country of the **card certificate** it was read from, or the country configured for the
**provider** it came from. A code with no country available anywhere, or with an identity type this
platform does not recognise, **refuses the login** (`401`) and records why, rather than filing the
person under a guess: a wrong identity key is the wrong person's documents.

### Added — `OIDC_UPSTREAM_COUNTRY`, for a provider that sends a bare national code

| Variable | Default | Purpose |
| --- | --- | --- |
| `OIDC_UPSTREAM_COUNTRY` | — | Two-letter country whose register issues this provider's identity codes; used only when the claim carries no country of its own |

Set it for a generic OIDC provider whose identity-code claim is a bare national code — without it,
those logins are refused. A provider whose claim carries `PNO<CC>-` needs nothing: the value wins
either way. The eParaksts profile already carries `LV`, so eParaksts deployments need no change.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1, `go-gdpr-audit` v1.1.5 and `go-sec-events`
v1.2.1. No endpoint, field, error or setting changes with them, nothing in your configuration needs
touching, and this service's own behaviour is unchanged. Two of those cross a release worth naming:
`go-authbyte` v0.23.0 added a way to tell a natural person's identity code from an organisation's,
and `go-sec-events` v1.2.0 allows a security event to be emitted from work with no request behind
it — both additions to the libraries, neither a change here. The Postgres driver `pgx/v5` moves to
v5.11.0 in the same pass.

## v0.1.0 — 2026-09-01

Initial code.

The authbyte authorization server as first released: OAuth2/OIDC with PKCE and DPoP,
Web eID card login, upstream OIDC providers (a generic discovery-driven connector plus the
eParaksts profile), RFC 8693 token exchange issuing delegated service tokens, and structured
audit events. Two supported modes: standalone and register-backed. AGPL-3.0-only.
