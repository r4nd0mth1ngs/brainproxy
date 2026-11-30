# Active rules

`brainproxy scan active` has 75 rules: 68 ported from OWASP ZAP's `ascanrules`, `ascanrulesBeta`, `ascanrulesAlpha` and
`soap` add-ons (and helpers from `commonlib`), https://github.com/zaproxy/zap-extensions, Apache License 2.0, and
brainproxy's own (below).
Each rule file names the ZAP class it came from; alert names, descriptions, solutions,
and references are ZAP's.

Every request a rule sends goes through the engagement scope guard (see the README):
rules can only reach targets the engagement allows, including when following redirects.

## brainproxy's own rules

These use IDs from 100000, so they never clash with ZAP's.

- **100002 PHP2Shell (Suspected)** (CVE-2026-109618, CVE-2026-109619), once per site. It
  looks for PHP: an `X-Powered-By` or `Server` header, a `PHPSESSID` cookie, a `.php` page,
  `/index.php` answering 200, or the PHP-FPM error ("File not found.", "No input file
  specified.") for a random `.php` path. When PHP reports a fixed version it stays quiet;
  when the version is affected or hidden it raises a finding (high risk, low confidence).
  It then sends one small multipart form to the page and notes whether multipart requests
  get through or look filtered (the suggested stop-gap). Nothing it sends triggers the bug.
  The passive rule 100001 flags affected versions seen in any traffic. In the app:
  **Scans › New scan › PHP2Shell check**.
- **100003 HQL Injection**, per parameter: input built into a Hibernate HQL or JPQL
  (EclipseLink, OpenJPA) query. It closes the value and compares a random dotted path
  (`apple' and bp9d8e7f.bp1a2b3c=1 and '1'='1`, also double quoted and numeric). Only an
  ORM's query parser answers "could not resolve property: bp9d8e7f of: com.shop.Product"
  or "Could not interpret path expression", so that confirms it (high confidence), and the
  finding names the entity where the message does; a database would name a table or
  column instead. Failing that, it looks for a query parser error (Hibernate 3 to 6,
  EclipseLink, OpenJPA) that quotes and brackets cause and the original page lacks, and that
  the same attack with a random value in place of the original causes too (medium
  confidence). Both need the error to reach the page, also HTML or JSON escaped. Spring
  Boot 2.3 and later leave the message out of error responses by default, so there, and
  wherever errors are hidden, HQL injection is left to 40018's boolean checks, which
  report it as "SQL Injection". Input used as an ORDER BY or entity name isn't covered.
  Requests per parameter: 3 at LOW, 6 at MEDIUM, 9 at HIGH and INSANE. 40018 no longer
  takes Hibernate's "unexpected token:" for Hypersonic SQL's error.
- **100007 JWT Weaknesses**, per page that sends a JSON Web Token (in a header such as
  `Authorization: Bearer`, a cookie, or a query or body parameter). An HMAC token (HS256,
  HS384, HS512) is first cracked offline against a list of common and default secrets plus
  the host's own name, sending nothing (100007-4, high confidence). The rule then checks the
  page depends on the token: the token as recorded is sent again, and the same request with
  the token taken out (an empty value). The real token has to get a success (below 400) and
  a different answer; otherwise the page is left (2 pages per origin and token place are
  tried at LOW, 3 at MEDIUM, 5 at HIGH, 10 at INSANE), so a page that ignores the token
  costs two requests. (A malformed token is no control: a middleware may fail on one in
  front of a page that never reads the token.) On the first page that depends on it, forged
  tokens follow, each counted as accepted when it gets the real token's answer and not the
  answer without a token:
  - a changed signature (100007-1, *Signature Not Verified*; nothing else is sent after it);
  - the signature removed (100007-3), then `alg: none` without a signature (100007-2; at
    MEDIUM and above also `None`, `NONE`, `nOnE`), which is skipped when the first was
    accepted, as it says nothing more;
  - with the secret cracked and an `exp` in the token: the same token, expired a day ago and
    signed again (100007-5, *Expiry Not Enforced*);
  - MEDIUM and above: a `kid` of `../../../../../../../../dev/null` signed with an empty key
    (100007-6, when the token has a `kid`); for an RS or PS token, HS256 signed with the
    origin's RSA public key as the secret (100007-7, *Algorithm Confusion*). Keys are
    looked for, up to four: PEM public keys in responses recorded from the origin (found
    through history's full-text index, no request); then, with at most 12 requests, the
    `.pem`, `.pub` and JWKS files history requested from the origin, then those it links to
    (up to 3 in all; the links in the directory listings the passive scan raised Directory
    Browsing, 10033, on come before those in other recorded pages, such as Juice Shop's
    `/encryptionkeys` listing's `jwt.pub`), `/.well-known/jwks.json`,
    `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` (and
    their same-origin `jwks_uri`), `/jwks.json`, `/jwt.pub`, `/public.pem`, `/publickey.pem`
    and `/encryptionkeys/jwt.pub`. Only PEM public keys and JWKS keys are read from an
    answer, so a single-page app's page served at each of these paths gives no key, just a
    request. A JWKS key is tried in four PEM forms, a key file as it was found, with and
    without a final newline; and with `oob start`, a `jku` and an `x5u` naming the listener
    (100007-8 when the server calls it).

  The payload is never changed except `exp` in the expiry test, so a forged token claims
  the same user as the real one. The attacks run once per origin, token place, algorithm
  and `kid`. With `--auth`, the session leaves the token's header, cookie or parameter as
  the rule set it. A request recorded with `--auth` carries an auth placeholder
  (`«auth:NAME:token»`, or a cookie's or header's) instead of the token; the rule reads the
  token behind it from the project's session values, as sending does, and keeps the
  placeholder in every request on record. Such a token's signature stays a secret: the
  changed-signature and `jku`/`x5u` tests use a made-up signature instead of the real one,
  and a weak-secret finding doesn't quote the token. A cookie the server sets to a token in
  answer to a forged one (an accepted token handed back) is kept off the rule's later
  requests, so the session doesn't send it with every forged token after. The passive rule
  100008 reports what traffic shows without sending anything.

  A forged token's finding names, in its other info, the history rows of the two answers it
  was judged against (the real token's and the one without a token). `findings verify`
  sends all three again and says whether the forged token still gets the real one's answer
  and the request without a token doesn't; a weak secret, found offline, isn't verified.
- **100010 Host Header Injection**, once per page (method and path, whatever the query; images,
  fonts, audio and video are left out). A made-up host, `bp` and 16 random hex digits under
  `.invalid` (a name that never resolves), is put where an application may read its own host
  from, one request each: `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`,
  `X-Original-Host`, `Forwarded: host=`, an absolute-URI request line
  (`GET http://bp….invalid/path`) with the real Host kept, and a second `Host` after the real
  one. The connection always goes to the scanned host, through the scope guard. Over HTTP/2
  and HTTP/3 the last two are left out, as `:authority` can't say them. Every request carries a
  random cache-buster query parameter (`bp1a2b3c4d=…`), so a cache in front can only keep a
  poisoned answer under a URL nobody else asks for.
  - 100010-1 *Host Header Injection* (medium): the response uses the made-up host as a URL's
    host in a `Location`, `Content-Location`, `Refresh` or `Link` header, or in a page's link,
    form action, `<base>`, script or stylesheet URL or meta refresh (or, outside HTML, an
    absolute URL anywhere in the body, slashes escaped or not), and the baseline doesn't.
    A page that only echoes the header's text isn't building links from it and raises nothing.
  - With `oob start --domain` running, the made-up host is an OOB host instead (one per
    request), and a callback raises 100010-2 *Routing-Based SSRF via Host Header* (high), or on
    a form that may send email 100010-3 *Password Reset Poisoning* (high: a mail scanner or the
    user opening the emailed link is the only sign of it a scan can see). In host mode a
    payload's token is in its path, not its host, so the `.invalid` host is used.
  - A form that may send email (a path naming `reset`, `forgot`, `recover` or a lost password,
    or a parameter whose name has `mail`, `reset` or `forgot` in it) gets only
    `X-Forwarded-Host` below strength HIGH, as each request may email a real user; the
    finding's other info says so. At HIGH and INSANE it gets all of them.

  Requests per page: 7 (5 over HTTP/2 or HTTP/3), with or without OOB; 1 on a form that may
  send email below HIGH. The made-up host isn't in the scope, so through MCP the rule runs only
  with `scan active --host-header-test`; without it the scan leaves the rule out and lists it in
  the summary's `skipped`. From a terminal or the app it runs whenever it is selected.
- **100012 GraphQL Misconfiguration**, once per GraphQL endpoint (origin and path). It runs on
  a request that carries a GraphQL document (a `query` in a JSON body or batch, the URL, a form,
  an `application/graphql` body or a multipart upload's `operations`), or on one answered with a
  JSON object holding `data` or `errors` at a path where history has such a request (a persisted
  query, say). It doesn't look for GraphQL at paths where none was recorded. Every request reads
  `__typename` or the query type's name: no mutation is ever sent, and the base request's own
  operation isn't sent again.
  - 100012-1 *GraphQL Introspection Enabled* (low): `query{__schema{queryType{name}}}`, the
    smallest introspection query, is answered with the type's name. The full introspection query
    is never sent; `import api --graphql` reads the schema when you want it.
  - 100012-2 *GraphQL Field Suggestions Enabled* (low; info when introspection is on anyway): a
    root field the base request selects, misspelt (`userx` for `user`; for a persisted query, a
    key of its answer's `data`), gets "Did you mean" in the errors. Without a root field to
    misspell, this request isn't sent.
  - 100012-3 *GraphQL Batching Allowed*: a JSON array of 10 `{__typename}` queries gets 10
    answers (low), or failing that one query with 10 aliases (`a0:__typename` … `a9:__typename`)
    is answered in full (info: almost every server allows aliases). The batch is always 10, enough
    to show there's no limit, never a load test.
  - 100012-4 *GraphQL Queries Accepted over GET or a Simple POST*: `{__typename}` is answered as a
    GET query parameter, a form-encoded POST or a `text/plain` POST, the requests another site can
    make a browser send without a preflight. These carry only the headers such a request would
    (the cookies, `User-Agent`, `Accept*`; not `Authorization`, a CSRF token or other custom
    headers), and the POSTs a made-up foreign `Origin`. Medium when the base request sends cookies,
    low otherwise. Only a read is sent, so whether mutations go through the same way isn't tried.

  The POSTs go with the base request's headers (and the scan's session) and `Content-Type:
  application/json`; the GET carries a random cache-buster parameter. Requests per endpoint: 7, or
  6 when there is no root field to misspell, at every strength.

## Active script checks

Besides these rules, a scan can run checks a person wrote in JavaScript (`scan script add
--active`, `scan active --scripts`): a script describes requests and judges the answers, and
the scanner builds, checks and sends every request as it does a rule's, through the same scope
guard. They run only in a scan or policy that names them. A person adds them and switches
them on, and that is the consent: an agent's scan may then run them too, named by the agent or
by a policy (its own as well). Opt-in rules below need more: a policy a person saved. See
[MANUAL.md](MANUAL.md#scripts).

## Opt-in rules

Three rules are off unless asked for, because what they send can do harm: **40041 File Upload**
leaves files on the server, **40023 Possible Username Enumeration** sends failed logins for
the `--auth` user, which can lock the account, and **40013 Session Fixation** logs in as that
user outside the scan's session, which can end it. `scan rules --active` marks them `"opt_in": true`.
A scan that names no rules leaves them out, and so does a policy that doesn't turn them on by
name (`scan policy save NAME --enable 40041`, or `"enabled": true` for the rule in its JSON):
"on unless turned off" doesn't cover them. Naming one with `--rules 40041` turns it on. An
agent can't turn one on itself: through MCP, naming one in `--rules` and saving a policy that
turns one on are refused, so an agent runs one only from a policy a person saved (or a copy of
it, `--from`). An opt-in rule left out isn't listed in
the summary's `skipped`, which lists only rules that were asked for and couldn't run.

## Rules that log in

**40013 Session Fixation** and **40023 Possible Username Enumeration** send the `--auth`
profile's login request themselves, so they need a profile with a login URL and a username
whose login is one request (not a browser, OAuth or one-time-code login). Without `--auth`, or
with another kind of profile, the scan leaves them out and lists them in `skipped` with the
reason. Both run once per login, from a target on the login URL's origin, and send their
requests without the scan's session.

## Rules

| ID | Rule | Scope | Max risk | Alert refs |
|---|---|---|---|---|
| 0 | Directory Browsing | page | medium | 0 |
| 6 | Path Traversal | param | high | 6-1, 6-2, 6-3, 6-6, 6-7 |
| 7 | Remote File Inclusion | param | high | 7 |
| 41 | Source Code Disclosure - Git | page | high | 41 |
| 42 | Source Code Disclosure - SVN | page | medium | 42 |
| 10045 | Source Code Disclosure - /WEB-INF Folder | host | high | 10045-1 |
| 10047 | HTTPS Content Available via HTTP | page | low | 10047 |
| 10048 | Remote Code Execution - Shell Shock | param | high | 10048-1, 10048-2 |
| 10051 | Relative Path Confusion | page | medium | 10051 |
| 10058 | GET for POST | page | info | 10058 |
| 10095 | Backup File Disclosure | page | medium | 10095 |
| 10104 | User Agent Fuzzer | page | info | 10104 |
| 10106 | HTTP Only Site | host | medium | 10106 |
| 10107 | Httpoxy - Proxy Header Misuse (needs `oob start` with a domain) | page | high | 10107 |
| 20014 | HTTP Parameter Pollution | page | info | 20014 |
| 20015 | Heartbleed OpenSSL Vulnerability | host | high | 20015 |
| 20017 | Source Code Disclosure - CVE-2012-1823 | page | high | 20017 |
| 20018 | Remote Code Execution - CVE-2012-1823 | page | high | 20018 |
| 20019 | External Redirect | param | high | 20019-1, 20019-2, 20019-3, 20019-4 |
| 30001 | Buffer Overflow | param | medium | 30001 |
| 30002 | Format String Error | param | medium | 30002 |
| 40003 | CRLF Injection | param | medium | 40003 |
| 40008 | Parameter Tampering | param | medium | 40008 |
| 40009 | Server Side Include | param | high | 40009 |
| 40012 | Cross Site Scripting (Reflected) | param | high | 40012 |
| 40013 | Session Fixation (opt-in; needs `--auth` with a login) | host | high | 40013-4 |
| 40014 | Cross Site Scripting (Persistent) | param | high | 40014-1, 40014-2, 40014-3 |
| 40015 | LDAP Injection | param | high | 40015-1, 40015-2 |
| 40016 | Cross Site Scripting (Persistent) - Prime | param | (none) | |
| 40017 | Cross Site Scripting (Persistent) - Spider | page | (none) | |
| 40018 | SQL Injection | param | high | 40018 |
| 40019 | SQL Injection - MySQL (Time Based) | param | high | 40019 |
| 40020 | SQL Injection - Hypersonic SQL (Time Based) | param | high | 40020 |
| 40021 | SQL Injection - Oracle (Time Based) | param | high | 40021 |
| 40022 | SQL Injection - PostgreSQL (Time Based) | param | high | 40022 |
| 40023 | Possible Username Enumeration (opt-in; needs `--auth` with a login) | host | info | 40023 |
| 40024 | SQL Injection - SQLite (Time Based) | param | high | 40024 |
| 40027 | SQL Injection - MsSQL (Time Based) | param | high | 40027 |
| 40028 | ELMAH Information Leak | host | medium | 40028-1 |
| 40029 | Trace.axd Information Leak | page | medium | 40029-1 |
| 40032 | .htaccess Information Leak | page | medium | 40032-1 |
| 40033 | NoSQL Injection - MongoDB | param | high | 40033 |
| 40034 | .env Information Leak | page | medium | 40034-1 |
| 40035 | Hidden File Finder | host | medium | 40035 |
| 40038 | Bypassing 403 | page | medium | 40038 |
| 40040 | CORS Header / CORS Misconfiguration | page | high | 40040-1, 40040-2, 40040-3 |
| 40041 | File Upload (opt-in) | page | high | 40041-1, 40041-2 |
| 40042 | Spring Actuator Information Leak | host | medium | 40042 |
| 40043 | Log4Shell (needs `oob start`) | param | high | 40043-1, 40043-2 |
| 40044 | Exponential Entity Expansion (Billion Laughs Attack) | page | medium | 40044 |
| 40045 | Spring4Shell | page | high | 40045 |
| 40046 | Server Side Request Forgery (needs `oob start`) | param | high | 40046 |
| 40048 | Remote Code Execution (React2Shell) | host | high | 40048 |
| 90017 | XSLT Injection | param | medium | 90017 |
| 90019 | Server Side Code Injection | param | high | 90019-1, 90019-2 |
| 90020 | Remote OS Command Injection | param | high | 90020 |
| 90021 | XPath Injection | param | high | 90021 |
| 90023 | XML External Entity Attack | page | high | 90023 |
| 90024 | Generic Padding Oracle | param | high | 90024 |
| 90025 | Expression Language Injection | param | high | 90025 |
| 90026 | SOAP Action Spoofing (recorded SOAP 1.1 requests; no WSDL, so no spoofing to other operations) | page | info | 90026 |
| 90027 | Cookie Slack Detector | page | low | 90027 |
| 90028 | Insecure HTTP Method | page | medium | 90028-1, 90028-3, 90028-5, 90028-6 |
| 90029 | SOAP XML Injection | param | high | 90029 |
| 90034 | Cloud Metadata Potentially Exposed | host | high | 90034 |
| 90035 | Server Side Template Injection | param | high | 90035 |
| 90036 | Server Side Template Injection (Blind) | param | high | 90036 |
| 90037 | Remote OS Command Injection (Time Based) | param | high | 90037 |
| 90039 | NoSQL Injection - MongoDB (Time Based) | param | high | 90039 |
| 100002 | PHP2Shell PHP Remote Code Execution (Suspected) | host | high | 100002 |
| 100003 | HQL Injection | param | high | 100003 |
| 100006 | Response Differs over HTTP/3 | page | medium | 100006-1, 100006-2 |
| 100007 | JWT Weaknesses | page | high | 100007-1, 100007-2, 100007-3, 100007-4, 100007-5, 100007-6, 100007-7, 100007-8 |
| 100010 | Host Header Injection | page | high | 100010-1, 100010-2, 100010-3 |
| 100012 | GraphQL Misconfiguration | page | medium | 100012-1, 100012-2, 100012-3, 100012-4 |

Scopes: `param` runs once per insertion point (query, form, JSON, XML, multipart; cookies,
headers and URL path segments when enabled; the names of parameters, JSON keys, cookies and
headers at strength high and insane or with `--inject-names`), `page` once per target request,
`host` once per scheme://host:port. On a name point a rule's payload replaces the name and the
value stays; the finding's parameter is `name:` and the name. Rules that rewrite a parameter
their own way (the MongoDB rules' `a[$ne]=` and operator objects) leave names alone.

Every rule in ZAP's `ascanrules` add-on is ported (`zap-sync.json` lists the two
`pscanrules` rules that aren't). From `ascanrulesBeta` so far: CORS (40040), Server Side
Request Forgery (40046), the two MongoDB rules (40033, 90039), Git and SVN source disclosure
(41, 42), Relative Path Confusion (10051), Backup File Disclosure (10095), Httpoxy (10107),
HTTP Parameter Pollution (20014), Bypassing 403 (40038), Expression Language Injection
(90025) and Insecure HTTP Method (90028). From `ascanrulesAlpha`: LDAP Injection (40015),
with its own checks (see below), and SQLite time based SQL injection (40024). From `soap`:
SOAP XML Injection (90029). Each file's header
lists where it differs from ZAP; for example, JSON attacks send a real operator object.
The time based MongoDB rule keeps ZAP's small delay, because `sleep()` runs per document:
the stall stays small, but it only fires on collections of roughly 1,000 documents.

Persistent XSS is three rules, as in ZAP: Prime (40016) stores a unique marker through
every parameter, Spider (40017) re-requests every target and records which pages show
which markers, and 40014 stores XSS payloads through each parameter that has such a sink
page and looks for them there. Rules run in phases (each phase finishes before the next
starts), and selecting 40014 with `--rules` pulls in 40016 and 40017; excluding one of
those skips 40014. Prime and Spider never raise alerts themselves.

## Differences from ZAP

- **Threshold and strength:** each rule's checks follow ZAP's default MEDIUM alert
  threshold; `--strength low|medium|high|insane` maps to ZAP's attack strength and keeps
  ZAP's per-strength request budgets. A scan policy (`scan policy save`, `scan active
  --policy`) gives each rule its own strength, and its own threshold; that threshold is
  applied to the confidence of the findings a rule raises (low: all, medium: medium and high,
  high: high only) rather than changing which checks it runs. See
  [Scan policies](MANUAL.md#scan-policies).
- **No technology filtering:** ZAP can skip checks for technologies a site doesn't use;
  brainproxy runs every check (ZAP's default with all technologies in scope).
- **Out-of-band checks** use brainproxy's own listener (`brainproxy oob start`, see
  [OOB.md](OOB.md)) instead of ZAP's OAST add-on; without a running listener they are
  skipped. Interactions are correlated after the last check (`--oob-wait`) and by
  `oob poll`; the alert has no evidence (repeat callbacks count as hits) and the
  interaction goes to other info. Log4Shell puts the token in the JNDI path instead of
  `abc`, skips the DNS-only patterns in host mode, and has no Java technology filter. XXE's
  check #1 (ZAP's own callback service) is covered by check #2 and not run separately.
- **No third-party hosts in payloads.** The scope guard covers brainproxy's own connections,
  not what a target does with a URL it is sent, so no payload names a host outside the
  engagement for the target to fetch:
  - **Remote File Inclusion (7)** sends the OOB listener's URL instead of ZAP's
    `www.google.com`, and the target fetching it raises the alert; without a listener it
    sends nothing. The listener answers with an empty body, so it shows the URL was fetched,
    not that its content was included, and the same fetch is also SSRF (40046).
  - **External Redirect (20019)** redirects to a random host under `.invalid` (which never
    resolves) instead of ZAP's under `owasp.org`. A browser only has to be sent there, so
    redirects are found as before; an app that checks the host resolves before redirecting
    isn't.
- **Timing rules** port ZAP's TimingUtils regression; the sleep time is fixed at ZAP's
  default of 5 seconds. A passing high/low sequence is run a second time and must pass
  again (all time based rules: SQL 40019-40027, command injection 90037, MongoDB 90039,
  blind SSTI 90036, Shellshock 10048), so jittery latency doesn't line up by chance.
- **Insecure HTTP Method (90028)** reads the page's `OPTIONS` answer (`Allow`, `Public`).
  At medium strength it tests only the methods listed there, at high and insane every
  insecure one, as ZAP. By default it sends only methods that change nothing: TRACE and
  TRACK to a random path, with a made-up cookie an echo would give back (90028-3), and
  PROPFIND with `Depth: 0` to the page (90028-5); ZAP sends TRACE to the page and PROPFIND
  without a depth. PUT and PATCH (to a new random resource next to the page, as ZAP; 90028-6)
  and WebDAV's COPY, LOCK, MKCOL, MOVE, PROPPATCH and UNLOCK go out only when
  `--include-methods` names them (or says `all`). DELETE is never sent: an `Allow` listing it
  is the finding (90028-1). ZAP's CONNECT test tunnels to a third-party site, which no scope
  allows, so it isn't ported, nor are its LOW threshold "unverified" alerts (90028-2).
- **Backup File Disclosure (10095)** keeps ZAP's names and per-strength budgets. For a file
  in a folder below the root (`/app/admin/login.php`) a page costs 18 requests at low, 36 at
  medium, 83 at high and 494 at insane (two of them ask for a made-up file and folder, to
  know this server's answer for a missing one); at the root, without the folder names,
  fewer. Only a 2xx that differs from that answer counts.
- **Source Code Disclosure - Git (41)** reads `.git/index` versions 2 to 4, loose objects
  and pack files (index versions 1 and 2, OFS and REF deltas) with brainproxy's own reader,
  at most 20 Git files per page as in ZAP; an index or pack many pages share is fetched once
  per scan. ZAP's PHP check (`<?php` as a regex) matches any `php`; the literal `<?php` is
  used. **SVN (42)** reads `.svn/text-base/` copies (before SVN 1.7) and `.svn/wc.db` (1.7
  to 1.14), the database opened read-only in a temporary file. ZAP stops at the first 4xx
  or 5xx and never tries the root folder, so it rarely reaches a `wc.db`; here a missing
  file moves on to the folder above, up to the root.
- **Bypassing 403 (40038)** and **Httpoxy (10107)** put a random cache buster on every
  attack, so a cache in front of the site can only keep the answer for a URL nobody else
  asks for. 40038 doesn't follow redirects and doesn't count this host's page for a missing
  path (ZAP does both), and its header tests name the in-scope host's own paths. 10107 names
  the OOB listener in the `Proxy` header instead of a proxy ZAP starts on every local
  address; a proxied request names the site it's for, not the proxy, so only the DNS
  lookup of the listener's name carries the token: it needs `oob start` with a domain.
- **SQLite time based SQL injection (40024)** keeps ZAP's twelve injection contexts but not
  its `randomblob(N)` with N up to 1 GB, which allocates that much on the database server.
  It counts rows in a recursive CTE instead, which holds no memory: it first finds how many
  rows a second the server counts (1 row, then 100,000 and ten times more up to 100 million,
  until the answer is 0.4 s slower), then measures that again with the rows of the longest
  delay. Anything else that delays a counting answer makes the rate look too low, and is a
  smaller part of a longer answer, so the higher of the two rates is used. An answer that
  took less than two thirds of the delay (beyond what one takes without the counting) doesn't
  look like counting and ends it there, so the rate goes up about 1.65 times at most. Then it
  asks for whole seconds of counting and judges the times with the same check as the sleep
  based rules (a tenth more work than asked, so every answer should take at least as long).
  It tries 1, 3, 6 or all 12 contexts by strength (ZAP sends nothing at low), with at most 14
  requests for each, not counting any that are sent again (after a 429, for example). A
  SQLite syntax error a calibration payload provokes is reported as well.
- **HTTP Parameter Pollution (20014)** reports a link or form action on the answer that
  carries the injected parameter decoded (`?q=shoes&bp1a2b3c4d=zaproxy`): the application
  wrote the `&` into a URL unencoded. ZAP looks for the encoded payload as a parameter's
  value, which only an empty input gives, and then shows correctly encoded output. The
  parameter's name is random rather than `zap`.
- **Relative Path Confusion (10051)** needs the made-up path's answer to be a 200 (ZAP also
  judges error pages), and an empty link or one with a scheme (`javascript:`, `mailto:`)
  isn't relative. HTML is read by brainproxy's lenient tokenizer instead of jsoup, so
  `<base>` and `<meta http-equiv>` count anywhere in the page.
- **SOAP XML Injection (90029)** attacks element values in the Body of a recorded SOAP 1.1
  or 1.2 request (an XML insertion point; the request must be a well-formed envelope).
- **SQL Injection (40018)** confirms before it reports, against false positives:
  - a comparison that finds SQL (expression, boolean, ORDER BY) is repeated: the
    original, the value that keeps the original page and the one that changes it are
    sent again, so transient errors, rate limits, clocks and live data that changes
    between requests don't pass (the changed page must not be a 5xx or 429 then);
  - values echoed with the quote escapes frameworks use (`&#39;`, `&#x27;`) or JSON
    escaped are stripped before comparing, as ZAP strips URL and its own HTML encoding;
  - "OR 1=1" findings need "OR 1=2" to keep the original page (free-text searches
    match words of both). They store the "OR 1=1" request and response (ZAP stores the
    "AND 1=1" one), so `findings verify` replays the attack the finding names;
  - the bare LIKE pair (`%` against `XYZABCDEFGHIJ`) isn't sent: a parameterised
    `LIKE` with unescaped wildcards answers it the same way. The quoted LIKE pairs
    (`%'  -- `) still find concatenated LIKE clauses;
  - an SQL error message must come back for the same error characters after a random
    value too, so a search whose results quote an SQL error isn't reported;
  - (HQL Injection 100003 and NoSQL Injection - MongoDB 40033 do the same for their error
    messages;)
  - the HTTP 500 check runs for quotes only, and the 500 must repeat and go away when
    each quote is doubled inside a value (`x''y`, an escaped quote in an SQL string):
    input validation and type errors (`true'` in a JSON boolean) reject both. The
    doubled quotes are never sent alone, because `""` is a valid quoted cookie value
    that a server rejecting `"` in a cookie accepts;
  - a bare 500 is the last resort: a database error message in the 500 page is matched
    first and names the database (Medium confidence), and the bare 500 (Low confidence)
    is reported only when no other check (error message, expression, boolean, UNION,
    ORDER BY) found the parameter.
- **NoSQL Injection - MongoDB (40033)** sends real operator objects in JSON
  (`{"$ne":"0"}`) and proves each with a counter-proof that must answer like the original
  (`{"$eq":<original>}`, `name[$eq]=<original>`). The operator's answer may have another
  status than the original's (not a 5xx or 429), so a login that refuses the original
  password with a 401 and lets `{"$ne":"0"}` in is found; other info then says it may be an
  authentication or authorisation bypass. When `$eq` doesn't answer like the original
  (MarsDB, NeDB and older Mongo-likes don't have it and answer with an error), `$in` with
  the original value (`{"$in":[<original>]}`, `name[$in][]=<original>`) is the
  counter-proof. Both match only what the original request matched, so on an update they
  change nothing it wouldn't; the `$ne`, `$gt` and `$regex` attacks themselves can still
  change every record they match. A counter-proof also counts when it is nearly the same
  (JSON value by value) as the original sent again just after it, which the attack must
  not be: an update that answers with the record before and after differs from its
  recorded answer once the attack has changed the data. Its error check knows Node's
  errors (`MongoServerError`, `MongoError:`, a failed `$where` clause's "Executor error
  during find command", Mongoose's `CastError`) as well as ZAP's Java ones; an error
  counts only when a plain random value doesn't bring it, so a type check that rejects
  every id that isn't an ObjectId isn't reported.
- **CORS (40040)** rates an origin that any site may use without credentials
  (`Access-Control-Allow-Origin: *`, or a reflected or `null` origin without
  `Access-Control-Allow-Credentials: true`) Low (40040-2; ZAP: Medium), as passive 10098
  rates a wildcard: the browser sends no cookies with it, so another site reads only what
  anyone who can reach the server can. With credentials it stays High (40040-3). Both are
  raised once per scheme://host:port in a scan, since CORS headers usually come from one
  middleware for the whole host; every page is still probed, so a page that allows
  credentials is found after one that doesn't.
- **Remote OS Command Injection (90020)** sends a control before it reports: the same
  attack with its command commented out (`;#cat /etc/passwd;`, `&rem type …`,
  `;#get-help`). The output must not come back for it, so a search or help page that
  shows matching text for the command's words isn't reported. PowerShell output is
  recognised by the description `get-help` prints, not by the words "cmdlet",
  "Get-Help" or "Get-Alias" (ZAP), which any PowerShell documentation page has.
- **Format String Error (30002)** runs without ZAP's C technology filter, so a 500 counts
  only when the format conversions cause it: the 500 must repeat, and neither a plain
  value of the same length nor the same length of `%%` (a literal `%` to printf) may give
  one. A `URIError` from decoding `%` twice, a validator that rejects `%`, or a page that
  failed for another reason isn't reported. The `%x` follow-up is compared with a plain
  value of the same length, so a page that echoes or stores the value doesn't pass it.
- **LDAP Injection (40015)** keeps ZAP's id, alert texts and error attack (every filter
  metacharacter), and checks differently:
  - *Error based* (40015-1, high confidence): only messages an LDAP library or server
    writes count (JNDI, Spring LDAP, UnboundID, Apache Directory, libldap as PHP and
    python-ldap show it, ldap3, ldapjs, .NET `System.DirectoryServices`, Active Directory's
    `LdapErr: DSID-`, go-ldap, Ruby net-ldap), not ZAP's list of generic texts such as
    "out of memory". A random value of the same length must not bring the message, and an
    unbalanced filter after a random value (`k3jd8a)(`) must bring one too. At MEDIUM and
    above the original value with a closing parenthesis is tried as well.
  - *Boolean based* (40015-2, medium confidence): ZAP compares `value)(objectClass=*` with
    the original page alone, which any page that ignores the input passes. Here it is paired
    with the same clause made false (`value)(objectClass=` and a random word). Read as plain
    data, both are unknown values and give the same page; read as a filter, the one ANDed or
    ORed with the original condition (`(&(uid=alice)(objectClass=*))`) keeps the original
    page and the other changes it. The pair is also tried from `*`, for a value that found
    nothing at first, and at HIGH and INSANE two and three parentheses deep. See *Boolean
    differential* below.
  - Like ZAP, it skips pages whose original answer is a 4xx or 5xx, and URL path segments.
- **XPath Injection (90021)** also has a boolean check, not in ZAP, for apps that hide
  XPath errors (medium confidence; the error check stays high). It closes the value and
  adds an always-true and an always-false comparison, ANDed and then ORed:
  `2' and '1'='1` / `2' and '1'='2`, then `or`. Single quotes at LOW; double quotes, and
  numbers (`2 and 1=1`) for a numeric value, from MEDIUM; numbers for any value from HIGH.
  SQL reads that pair the same way, so a pair that passes is confirmed with one only XPath
  can evaluate, which must give the same answer: the root element counted,
  `2' and count(/*)=1 and '1'='1` / `2' and count(/*)=0 and '1'='1` (and the same with
  `or`, double quotes or numbers). In SQL `/*` opens a comment, so both are the same syntax
  error and an SQL injection isn't reported as XPath injection. The finding's attack is the
  XPath-only value.
- **Boolean differential** (40015 and 90021): pages are compared by the words they contain,
  with the values sent stripped out, also escaped or entity-encoded (a page that echoes the
  whole query, encoded, echoes the attack too). The original page is requested twice first:
  how much it changes by itself is the noise (when the two differ less with every word that
  has a digit in it counted as one word, as a clock, counter or CSRF token makes them, pages
  are compared that way), a page that changes too much isn't tested,
  "the same page" may differ by little more than the noise and "a different page" must
  differ by more than twice it. One of the pair must keep the original page and the other
  change it; neither may be a 5xx or 429. A pair that passes is sent again with the
  original, and must give the same answer.
- **HTML parsing and response comparison** use ports of ZAP's HtmlContextAnalyser and
  commonlib ComparableResponse on top of brainproxy's own lenient HTML parser (instead of
  Jericho); results can differ slightly on badly broken markup.
- **Path Traversal (6)** doesn't run ZAP's check 5 (alert 6-5), which sends the URL's own
  file name and reports a 200 where a random value got none: the status alone, which any
  parameter that takes a name from a list gives, and a probe that would overwrite the app's
  own script where the path is written to. It found nothing real on the OWASP Benchmark and
  raised 15 false reports. The other checks report file contents only.
- **Path Traversal (6) reads only files nothing can overwrite.** A parameter that names a
  file the app *writes* (an upload saved under the name sent) truncates whatever it is given:
  ZAP's `/etc/passwd` emptied the OWASP Benchmark container's. So the *nix check reads
  `/proc/version` (made up by the kernel on every read; writing it fails, even as root,
  evidence `Linux version …`), and the Windows check `Windows\System32\kernel32.dll` (owned by
  TrustedInstaller and in use by every process, so not even SYSTEM may open it for writing;
  evidence the PE header's `This program cannot be run in DOS mode`). The directory listings
  can't be written to. ZAP's J2EE check (6-4, the app's own `WEB-INF/web.xml`, which a write
  could replace) isn't run. What this gives up: *nix servers without a Linux `/proc` (BSDs,
  macOS) are found only by a directory listing, and `web.xml` read through a parameter that
  can't leave the web app's folder isn't found.
- **Path Traversal (6) also finds paths it can't read through** (brainproxy's own checks,
  after ZAP's): a page that only says whether a file exists, opens it without showing it, or
  shows only an error. Neither reads a file; each compares answers, with every value it sent
  taken out of each answer (such pages often show the path), and sends each side twice.
  - **6-6, medium confidence:** a directory every system has at its root, reached with `../`
    (`../../…/etc`; from medium strength also `/etc` and `..\..\…\Windows`, at high
    `C:\Windows`), gets another answer than the same name under a directory that doesn't exist
    (`../../…/RANDOM/etc`), and a second directory (`usr`, `Users`) gets the first answer again. The value left the directory the
    app meant.
  - **6-7, low confidence:** the original value and `./value` get the same answer, while
    `./RANDOM/value` and `RANDOM/../value` get another, the same for both. The value is a path
    the file system resolves as given, not cleaned (`a/../b` read as `b`) or cut to a file name
    first; whether `../` gets out isn't shown. It needs a value of 3 characters or more that
    doesn't start with `/`, `\` or `.`. Windows resolves `RANDOM\..\value` by its text, so
    6-7 finds nothing on Windows servers.
  - Both stay safe where the path is written to: every path is a directory, the file the
    original value already names, or under a directory that doesn't exist, where nothing can
    be created. They add 2 requests per form tried (one at low strength, three at medium, four
    at high) and 2 for 6-7 to a parameter that isn't a path, and up to 5 when it is.
- **Redirects followed:** a rule that follows redirects (as ZAP does) still files its
  finding under the request it attacked, with that request's own response, not under the
  page the redirect led to. When that response doesn't show the evidence itself (a POST
  answered with a redirect to a page that shows what was saved), the finding is low
  confidence and its other info names the page where the evidence was.
- **"Not found" detection** uses 404 plus a soft-404 signature per host instead of ZAP's
  custom page configuration.
- **WEB-INF source disclosure (10045)** detects served class files but does not decompile
  them, so the follow-up "Properties File Disclosure" alert (10045-2) isn't raised.
- **Cloud metadata (90034)** sets the metadata host only in the Host header; the
  connection always goes to the in-scope target.
- **SSTI (90035)** checks reflected output only (ZAP also checks pages found by its
  persistent-XSS spider).
- **Persistent XSS (40014)** follows ZAP's MEDIUM threshold (attacks are looked for anywhere
  on the sink page; PUT requests are skipped) and stops at the first alert per parameter.
  Sinks are the target requests themselves, re-sent, rather than ZAP's temporary history.
- **XSS and the response type.** Reflected XSS (40012) reports an attack only in a response
  a browser renders as markup: an HTML or SVG Content-Type, or none without
  `X-Content-Type-Options: nosniff`. A reflection in JSON, plain text or any other type is
  not reported, whichever attack found it (ZAP checks the type on some paths only). For
  Persistent XSS (40014) the sink page's type picks the alert on every path: 40014-1 (High)
  for HTML, 40014-2 (Low, JSON weakness) for JSON, and 40014-3 (Low risk, High in ZAP) for
  other types, which a browser shows as text.
- **Heartbleed (20015)** opens its raw TCP connection through the guarded client
  (`Cx::connect_raw`), so the engagement scope applies; the heartbeat response is only
  measured (more than 3 bytes back means vulnerable), never stored. Port 80 is tested on
  443 as in ZAP; other ports are tested as given.
- **XSLT Injection (90017)** applies ZAP's per-strength request limit per insertion point
  (ZAP counts it across all parameters of a page).
- **Per-file references** for Hidden Files (40035) are added to the finding's other-info.
- **Session Fixation (40013)** tests the login itself rather than every page: it fetches
  the login page without a session, keeps the cookies it hands out, logs in once with them,
  and reports the ones the login didn't renew. With a check URL and a `--logged-in` or
  `--logged-out` pattern on the profile it fetches the check URL with those cookies alone:
  logged in there is high risk, high confidence; without a way to tell, medium risk, low
  confidence. ZAP's other alerts of this rule (session ids in URLs, cookie flags and expiry)
  are left to the passive cookie rules. Its login runs outside the scan's session; an
  application that allows one session per user may end the scan's, which then logs in again.
- **Username Enumeration (40023)** builds the login from the profile and varies only the
  username, with one wrong password: 2, 3, 5 or 10 attempts per username at low, medium, high
  and insane (ZAP: 3, 5, 15, 50), as each is a failed login. It compares the lines every
  response of a set has instead of ZAP's longest common subsequence, doesn't follow redirects,
  and masks the username each request sent in its own response.
- **Cookie Slack Detector (90027)** sends one fresh baseline and one request per cookie (the
  base request's and the `--auth` session's), each without that cookie; ZAP sends each twice,
  the second to restore the session, which the scan's session never loses here. A dropped
  session cookie stays out: the session neither puts it back nor learns from the answer.
- **File Upload (40041)** isn't a zap-extensions rule: 40041 is the id of the separate
  file-upload add-on, whose attack list informed it. On a recorded multipart request with a
  file part it uploads harmless marker files (HTML and SVG with no script, plain text, and at
  high strength a `.jpg.html` name): one at low strength, three at medium, four at high and
  insane, each followed by up to seven fetches where it might be served. 40041-1 (high) is an
  HTML or SVG file served back inline as `text/html` or `image/svg+xml`; 40041-2 (info) lists
  every file left on the server, and where each is served, whenever an upload was accepted.
  Each upload endpoint is tested once.
- **SOAP Action Spoofing (90026)** can't spoof to another operation: ZAP takes those from an
  imported WSDL, and brainproxy keeps none. It sends the recorded envelope with an empty and a
  random `SOAPAction` and reports only when the server answers as it did the original (ZAP's
  "SOAPAction ignored"); a fault, an empty or an unreadable answer means the action was
  checked and isn't reported (ZAP: low). SOAP 1.2's action in the Content-Type isn't tested.
- **Low-threshold-only alerts** (e.g. the 401/403 "may be protected" informational
  alerts of the file probes, the JSON XSS weakness alert) are not raised.
- Smaller per-rule differences are documented in comments in each rule file.
