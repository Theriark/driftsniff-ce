# Web interface: app shell, components and states

This document describes the shell every page of the web interface is built on, the components the
pages use, the two preferences the shell keeps, and the rules every template obeys. The brand guide
in `brand/` sets the typography and the logo use.

## 1. Files

| File | Role |
|---|---|
| `src/driftsniff/web/templating.py` | the Jinja environment (escaping on, undefined names refused), the `Shell` object every page receives, and the pure helpers: drift line geometry, sparkline points, relative time, initials |
| `src/driftsniff/web/templates/base.html` | the app shell: head, skip link, icon sprite, sidebar with the logo lockup, the grouped navigation and the user menu, the `main` landmark, the footer with the version |
| `src/driftsniff/web/templates/_icons.html` | the one inline SVG icon set: the four severity shapes and the status icons |
| `src/driftsniff/web/templates/page_header.html` | the page header macro: breadcrumb, title, purpose line, actions |
| `src/driftsniff/web/templates/components/*.html` | the component macros (section 3) |
| `src/driftsniff/web/static/app.css` | the one stylesheet: the design tokens of `docs/design-colours.json` (the contrast test fails when they drift) and the component styles carried over from the design mock-ups in `docs/mockups/` |
| `src/driftsniff/web/static/scenes.js` | the 3D views, one ES module for every `[data-scene]` block (the lab of the dashboard and the change replay of a source page), loaded only by a page that has one; each block offers `block.scene` with `info()`, `draw()`, `show()` and `hide()` for a test |
| `src/driftsniff/web/static/vendor/three/` | three.js r186 (`three.module.js`, `three.core.js`, MIT `LICENSE`), unmodified from the npm tarball named in `PINNED.json` with the hashes `tests/unit/test_scenes.py` checks |
| `src/driftsniff/web/static/vendor/three/addons/` | five files of `examples/jsm` from the same three.js release (RoundedBoxGeometry, RoomEnvironment, GLTFLoader and the two it imports, BufferGeometryUtils and SkeletonUtils); only their import specifiers are made relative, because the content security policy blocks an inline import map; every hash is in `PINNED.json` |
| `src/driftsniff/web/static/models/` | the device models of the 3D views, one folder per kind (`<kind>.gltf`, `<kind>.bin`, WebP textures), CC BY 4.0 except the NAS made with Meshy, credited in `CREDITS.txt` |
| `src/driftsniff/web/static/vendor/inter/` | Inter, the variable upright face from `@fontsource-variable/inter` 5.3.0, unmodified: two `woff2` files, `inter.css` with the two faces, and `LICENSE` (SIL Open Font Licence 1.1); `base.html` links `inter.css` before `app.css` |
| `src/driftsniff/web/static/htmx.min.js` | htmx 2.0.4, unmodified, linked without `defer` (so the page change works on the first paint); `htmx.min.js.LICENSE.txt` holds the version, the source, the file hashes and the Zero-Clause BSD licence text |
| `src/driftsniff/web/static/brand/` | byte-for-byte copies of the brand files (the image copies only `src/`, so the running application never reads `brand/`) |
| `src/driftsniff/web/routes_static.py` | `GET /static/{path}`: one explicit route in the route table, serving only files inside the static folder |
| `src/driftsniff/web/preferences.py` | the row density cookie and the safe return path |

## 2. The shell

A page extends `base.html`, fills the `content` block and receives a `Shell`:

| Field | Meaning |
|---|---|
| `title` | the page title; the browser title is `<title>, driftsniff` |
| `nav_current` | which navigation entry is the current page (`dashboard`, `changes`, `sources`, `history`, `configuration`, `settings`) |
| `user_name`, `user_role` | the signed-in user; empty on the sign-in and setup pages, which then show no navigation and no user menu |
| `csrf_token` | the session's CSRF value: it goes into the hidden `csrf_token` field of every form and into the `X-CSRF-Token` request header of every HTMX request (through `hx-headers` on `body`) |
| `density` | the row density of data tables, from the cookie (section 4) |
| `path` | the current path with its query, the place a preference form sends the user back to |

Signed in, the page is a sidebar and a column. The sidebar holds the logo, the navigation in three
groups (Monitor: Dashboard and Changes; Inventory: Sources, History and Configuration; Admin:
Settings, for admins only) and the user menu. The logo is the guide's horizontal lockup at 48 px:
the light file on a light page, the plain dark file (the ferret without a tile) on a dark one, and
with the theme "same as this device" a `picture` element lets the device choose. Below 1024 px the
sidebar folds into a bar whose navigation opens with a `details` toggle; the lockup always shows.
The skip link, the labelled `nav`, the single `main` landmark and the footer are present on every
page. Every form is a normal form post, so the interface works without JavaScript; htmx only
improves swaps where a page asks for them.

htmx is configured by the `htmx-config` meta element: `allowEval` off, `selfRequestsOnly` on,
`includeIndicatorStyles` off (the indicator rules live in `app.css`, so htmx injects no style
element) and `historyCacheSize` 0 (no authenticated page is kept in browser storage). The
content security policy of `docs/csrf-and-headers.md` allows nothing inline; the template tests
fail on a `style` attribute, an inline `script` or an event handler attribute.

## 3. Components

Each macro renders in every designed state (empty, loading, error, success where it has them). The template
tests render each state and assert the markup.

| Macro (file) | States | Notes |
|---|---|---|
| `severity_badge(severity)` (badges) | low, medium, high, critical | colour, the shape symbol and the word, always together |
| `status_badge(kind, text, icon)` (badges) | ok, failing, partial, stale, unsupported, insecure, warn, open | icon and word; `insecure` is the only filled status badge |
| `metric_card(label, value, href, unit, delta, tone, trend, spark)` (cards) | with or without unit, line and sparkline; tone `down`, `up` or `alert`; trend `up`, `down` or `flat`; a series of zeros draws no sparkline | the card is the link to the filtered view; a screen reader hears one sentence (label, number, line, series) and the visible parts are `aria-hidden`; the line carries a glyph (trend arrow or dash, else the high or critical shape) with the colour and the words, never the colour alone |
| `data_table(caption, columns, density, foot_text)` with `call` (table) | comfortable or compact; sortable columns with `aria-sort`; columns hidden on narrow screens | sticky header; rows are the caller's markup |
| `density_switch(density, path, csrf_token)` (table) | comfortable or compact pressed | a form post to `/preferences/density` |
| `pager(links, summary)` (table) | current page as text, the others as links | |
| `filter_bar(action, label)` with `call`, `search_box`, `select_field`, `text_field` (forms) | plain, with help, with an error (`aria-invalid`, message next to the field, help kept) | every field has a label |
| `confirm_form(action, expected, csrf_token, button_label, text)` (forms) | | the typed text is checked by the server; the form only names it |
| `empty_state(heading, text, action_href, action_label)` (states) | with or without the action | the ferret mark at 96 px |
| `skeleton(label, rows, indicator)` (states) | plain or as an HTMX indicator | `role="status"`, `aria-live="polite"` |
| `error_state(title, text, retry_href)` (states) | with or without the retry form | `role="alert"`; the text says nothing was changed |
| `banner(kind, title, text, action_href, action_label)`, `success_banner` (states) | success, warn, error | the banner repeats the word of the button |
| `definition_list(items)` (details) | plain or mono values | |
| `disclosure(summary, kind, open)` with `call` (details) | closed or open; quiet or rationale | |
| `time_tag(when, now)` (details) | | relative words, exact UTC time in `title` and `datetime` |
| `drift_line(name, checks, id_prefix, href, meta, short)` (driftline) | full row or short strip; ok, failed and change checks of every severity; no checks | the signature visual; each change mark links to its event and names it in its `title` |
| `page_header(title, purpose, crumbs)` with `call` (page_header) | with or without breadcrumb and actions | |

## 4. The row density preference

`POST /preferences/density` (any signed-in role) takes `density` (`comfortable` or `compact`)
and `next` (where to go back to) from a normal form post, sets the `ds_density` cookie (HttpOnly,
SameSite Lax, Secure over HTTPS, one year) and answers 303 to `next`. `next` is kept only when it
is a path of this site: a scheme, a protocol-relative address, a backslash, whitespace or a
control character sends the user to `/` instead. An unknown density answers 422 and sets nothing.
Pages read the cookie with `density_from_cookie`; an absent or odd value is comfortable.

## 5. Settings

The web interface has no settings of its own; see [configuration.md](configuration.md).

## 6. Static files

`GET /static/<path>` serves a file only when the path resolves to a file inside the static
folder: no empty or dot segments, no backslash, no absolute path, no symbolic link that leaves
the folder; anything else is 404. The answer carries `Cache-Control: public, max-age=600` (the
middleware leaves `/static/` out of its `no-store` rule) and the security headers like every
other answer. The route is listed in the route table as public.

Every stylesheet and script link of the templates is written with `static_url()`
(`web/templating.py`), which adds the build as `?v=<first 12 characters of the commit>` (the
release version when the commit is unknown). A proxy in front of the app may keep a static file
for hours; with the build in the address, a new image's pages never use an older build's kept stylesheet or script. The 3D module
reads its own `?v=` and puts it on the model addresses. glTF, `.bin` and WebP are served as
`model/gltf+json`, `application/octet-stream` and `image/webp`.

## 7. Checks

- `tests/unit/test_templates.py`: the shell (landmarks, skip link, navigation, logo lockup,
  user menu, CSRF header and field, escaping) and every component in every state; the two
  policy rules over every template file; the helper functions.
- `tests/unit/test_web_preferences.py`: the density cookie, the route (sign-in required, CSRF
  required, 422 on an odd value, foreign `next` refused, Secure over HTTPS).
- `tests/unit/test_routes_static.py`: the stylesheet, htmx and a model are served with the
  right type and cache header; a static address carries the build; escapes and folders are 404.
- `tests/unit/test_check_contrast.py`: `app.css` carries the token values of the JSON.
- `tests/security/test_route_table.py`: the two new routes are in the table and refuse the
  callers their access excludes.
- `tests/security/test_template_scan.py`: no template switches escaping off.

## 8. Setup, sign-in, sign-out and the status pages

The first screens of the product, built on the shell. The code is
in `src/driftsniff/web/pages.py` (rendering, content negotiation, the status pages) and the
page routes of `src/driftsniff/web/routes_ui.py`; the templates are `setup.html`, `login.html`,
`dashboard.html` and `status.html`.

**A browser gets a page, everyone else gets JSON.** A request whose `Accept` header names
`text/html` (or `application/xhtml+xml`) is a browser and receives the page, in every state. A
request without it (the test client, curl, scripts, the API) keeps the JSON answers described in
`docs/auth.md`, with the same status codes, cookies and checks. Nothing else differs.

| Route | Who | What |
|---|---|---|
| `GET /` | signed in (any role) | the dashboard (section 9); with no source yet, the designed empty state with the one action (`Add source`). A browser without a session is sent to `/setup` while no admin exists, else to `/login` (with `next` when it asked for another page); a plain client gets 401. Without a sign-in service: 503. |
| `GET /setup` | anyone, until the first admin exists | the one-time code, the admin user name and the password, each with its rule next to the field (12 characters at least, not the user name). 404 like an unknown route once any admin exists. |
| `POST /setup` | as above | a browser gets the page back with the field in error: the code field for a wrong code (403), the user name or the password for a rule the service refused (422), and a banner that names the wait after repeated wrong codes (429, `Retry-After` kept). The code and the password are never filled back in; the user name is. Success is 303 to `/` with the session cookie. |
| `GET /login` | anyone | the sign-in page; a signed-in user goes to `/`; with no admin yet, to `/setup`. `?next=` (a local path only) is carried in a hidden field; `?signed-out=1` shows the success banner "Signed out". |
| `POST /login` | anyone | one generic failure banner whatever the reason (401), the wait banner after five failures (429); success is 303 to `next` (a local path, else `/`). |
| `POST /logout` | signed in, with the CSRF value | ends the session and answers 303 to `/login?signed-out=1`. |
| `GET /account`, `POST /account/name`, `/account/password`, `/account/theme`, `/account/picture`, `/account/picture/remove`, `GET /account/picture/{user_id}` | signed in (any role), each on their own account | the Account page from the user menu: display name, picture, password and theme (`docs/auth.md`, Account). A saved form answers 303 to `/account?done=...`; a refused one draws the page again with the form marked (422, 429 while the password form must wait). The picture is the request body with the CSRF value in the header (`static/account.js`) and answers JSON. |

**Status pages.** The application's `HTTPException` handler (`handle_http_exception`) turns,
for a browser and outside `/api/v1`, a 401 into the sign-in redirect above and a 403, 404, 405,
500 or 503 into its page in `STATUS_PAGES` ("Your role does not allow this", "Page not found",
"This address cannot be opened", "Something went wrong on the server", "This part is not
available"), each with the shell of whoever is signed in, one action back to the start and the
headers of the refusal (`Allow` on a 405). The `Exception` handler (`handle_unhandled_error`)
gives a browser the same 500 page for an unhandled error and every other client the plain text
"Internal Server Error"; Starlette raises the error again afterwards, so the server still logs
it. Every other status, and every `HTTPException` on an API path or for a non-browser client,
gets FastAPI's own JSON answer. The refusals the hardening middleware writes itself (wrong
origin, missing CSRF value, oversized body) stay JSON.

**Composition.** Both pre-session pages are the designed empty state as a screen: the ferret
mark on the guide's light rounded tile (`.mark-tile`, also added to the `empty_state` macro so
the mark is never bare on the dark theme), one heading at 24 px, one sentence, and the card
with the single primary action. The column is 440 px wide and centred; at 390 px the card
padding drops to 24 px. The `text_field` macro gained `required`, `autofocus`, `mono` and
`autocapitalize`, each emitted only when set. The first field has `autofocus`; every field has
a label, `autocomplete` and, where there is a rule, help text that stays when the error appears.

**Checks.** `tests/unit/test_web_pages.py`: the full first run (start page to setup page to a
working admin session on the dashboard, then the setup page is 404 for a browser and for a plain
client), every failure state of both forms, the generic error with the user name escaped and
the password never echoed, the wait banner with `Retry-After`, `next` kept only for a local
path, sign-out confirmation, the status pages (403, 404, 405, 500 and 503), and the JSON
answers of plain clients. The
route table lists `GET /`, `GET /setup` and `GET /login`.

## 9. The dashboard

The start page with its data. The
queries live in `src/driftsniff/web/dashboard.py` (`DashboardService.load`, one read
connection, every figure from SQL); `GET /` in `routes_ui.py` calls it in a worker thread and
hands the result to `templates/dashboard.html`, which prints and never computes. The charts are
the macros of `templates/components/charts.html` (posture ring, trend chart, bar list); the
drift line is the macro of section 3. `serve` builds the service on the one database; an
application built without it (some tests) shows the empty state.

| Part | What it shows | Where the numbers come from |
|---|---|---|
| Stat cards | open changes (events with status open) with the count of events created in the last 7 UTC days, the difference to the 7 days before and a sparkline of those days; critical and high open events; sources healthy out of all sources; storage used | `change_events` grouped by status and by day; the source health below; the size of `driftsniff.db` plus its `-wal` file |
| Posture ring | open changes by highest severity, counts only, never a score; each row links to the filtered change list and shows its number | open `change_events` grouped by `max_severity` |
| Needs attention | the open critical and high events (critical first, newest first, at most 8), then every source that is failing, partial, stale, unsupported or whose credential is expiring, and every source with certificate checks off | `change_events`; the source health below |
| Drift lines | one strip per source, in name order | `runs` of the last 30 days (status ok, partial or failed; a skipped run is not a check) matched to the event the run wrote (`change_events.created_at` equals `runs.finished_at`, the pipeline writes both from one clock reading) |
| Trend | change items per UTC day for 30 days, stacked by severity, with the table behind a disclosure | `change_items` joined to their event, grouped by day and severity |
| Breakdowns | open changes by source and by resource type (at most 8 rows each), bars in tenths; each count is the total of the list its row opens | distinct open `change_events` grouped by source, and by the resource of their items; the labels are our own table `RESOURCE_LABELS`, with the product added when two types share a label |
| Activity | the 20 newest of: events, acknowledgements, notes, finished runs and audit events | each table, 20 newest, merged and cut; refused token calls and enrichments are left out |

**Source health** (`SourceHealth.kind`), in this order: disabled; `state` is `unsupported`;
the last finished run failed (with the length of the failing streak); never checked; stale,
when `last_checked_at` is older than three times the source's interval; the last run was
partial; `state` is `token_expiring`; else healthy. Certificate checks off (the `insecure`
option) is a flag next to the kind, not a kind, so an insecure source can also be failing.
A push source has the same kinds in push words (`PUSH_STATUS_TEXT`): Nothing pushed yet
instead of No check yet, "push failed", "nothing pushed for", and pushes instead of checks in
its drift line. `SourceHealth.last_attempt` is the end of the newest finished run, failed or
not, so the sources pages show a last attempt that agrees with a Failing status
(a failed run does not move `last_checked_at`).
The `state` words are read as the design names them; no collector writes them, so these two
kinds never come from the stored state on a real installation. A source still shows Credential
expiring as a flag when its entered expiry date is 14 days away or past (section 10).

**Decisions the design leaves open.** (1) The drift line is one mark per check up to 31
checks in 30 days; a source checked more often (the default interval is five minutes, so most
polled sources) gets one mark per UTC day that had a check, carrying the worst outcome of that
day: a change mark in the colour and shape of the day's highest event, else a hollow tick for
a day with a failed or partial run, else a thin tick. Every mark sits at its time on the axis,
a check at the moment it finished and a day mark at its day, so today is the right end.
The strip's `desc` says how many checks
it stands for and the card's hint names the rule. (2) The storage card compares the database
file with the warning size an admin sets on the settings page (Retention and storage, 1 to
1000 GB, stored by `/settings/storage-warning`); without one it is 2 GB
(`DEFAULT_STORAGE_WARNING_GB`). (3) "New this week" counts events created in the last seven UTC days whatever
their status now, so an acknowledgement does not move the sparkline. (4) The links behind the
numbers point at the filtered views (`/changes?status=open&severity=...`,
`/changes?status=open&source=ID`, `/changes?status=open&resource=NAME`, `/sources/ID`,
`/settings#about`).
(5) Nothing on the dashboard is a before or after value, a note body, an acknowledgement
comment or a credential: titles are the stored event summaries, run errors are the scrubbed
class word and short line of the run record.

**Checks.** `tests/unit/test_dashboard.py`: the pure helpers (ring arcs sum to the
circumference, chart grid and stacked bars, width classes, day and window words, storage
card); the queries on a seeded database (stat cards, posture, every source health kind, the
failing streak, the drift line per check and per day, the trend table, the breakdowns, the
activity order and exclusions); the page as a browser (every section and chart with its title
and description, one primary action, the hostile source name escaped, the canaries absent, the
empty state without sources); and the timing check: with 1,000 objects, 600 runs, 100
events and 2,000 items the page renders in under 500 ms (measured on the second request, after
the template cache is warm). The route table is unchanged (`GET /` was already listed).

## 10. The sources pages

Files: `web/routes_sources.py` (the routes and the form
handling), `web/source_pages.py` (the queries: list, source page, coverage panel),
`sources/probe.py` (the read-only test connection), `templates/sources/` (`list.html`,
`detail.html`, `form.html`, `_coverage.html`, `_probe.html`) and the sources part of `app.css`.

**Design direction.** Job of the screens: tell an admin, at a glance, whether each watched
system answered its last check and what driftsniff can see of it, and let them add or fix a
source without guessing. Who repeats it: an admin after every controller change, an operator
when a check failed. Tone: a quiet, precise instrument. Signature visual: the drift line,
short on each row of the list and full width on the source page, beside the coverage panel
(one row per resource with the last answer, the objects and since when it is stale). Type and
palette follow the design tokens of `docs/design-colours.json`; alert red only for failing, critical and the delete
card; the insecure TLS badge is the one filled status badge. The forms are one card per part
(the source, the checks, certificate checks, test connection) so a long XO form reads as four
short steps; the TLS mode is a radio group of four cards, the insecure card outlined in alert
red when chosen.

| Route | Role | What it does |
|---|---|---|
| `GET /sources` | viewer | the list, filtered by kind (`type`) and status (`status`) and sorted by the column heads (`sort`): status (the dashboard's rule), the flags insecure TLS, unsupported version and credential expiring, last attempt (the end of the newest finished run, failed or not, so it agrees with a Failing status), version, short drift line; JSON for a script |
| `GET /sources/new?type=` | admin | the add form of any of the 15 kinds of `SOURCE_TYPES` (UniFi Network when none or an unknown one is asked for) |
| `POST /sources/new` | admin | add; a refused form comes back with each field marked |
| `POST /sources/test` | admin | test connection of the add form |
| `GET /sources/{id}` | viewer | the source page: status, flags, drift line, coverage panel, recent runs, facts, and the actions the role allows |
| `GET` and `POST /sources/{id}/edit` | admin | the edit form; the type cannot change |
| `POST /sources/{id}/test` | admin | test connection of the edit form; an empty credential tests with the stored one |
| `POST /sources/{id}/run` | operator | run now; refused within 30 seconds of the last one (429 with `Retry-After` and the wait in words), while a run is going (409), for a disabled or push source (409) and when no scheduler runs (503) |
| `POST /sources/{id}/enable`, `/disable` | admin | enable or disable; the scheduler is told at once |
| `POST /sources/{id}/delete` | admin | delete; the typed name must equal the source name (spaces around it are ignored), else 422 and nothing is deleted |
| `POST /sources/{id}/push-key` | admin | a new sender key for a push source; a browser is redirected to the page below, other clients get the key in the JSON answer |
| `GET /sources/{id}/push-key` | admin | the source page with the key just made, shown once (a refresh shows no key and makes none) |

**The credential is write-only.** It is read from the post and handed to the source service
(which encrypts it) or to the test; no page, JSON answer, redirect or field value carries it.
The edit form shows the field empty, and an empty field keeps the stored credential. The
confirmation sentence of the TLS mode insecure (`I understand the risk`) is never filled back
in. The only secret a page shows is the sender key of a push source, once, in the answer of
the post that made it; the source page afterwards only says that one exists.

**Form fields.** A browser always sends `full_form`, so an unticked box means off. A script
that posts JSON may leave fields out; each one it leaves out keeps its stored value. The
interval is entered in minutes (1 to 60) and stored as `interval_seconds`. The resource tick
boxes are stored as `resources_off` (the resources not ticked; none stored when all are on).
The XO expiry date is stored as `credential_expires_on` (`YYYY-MM-DD`); the list and the source
page show credential expiring when the stored state says so or when that date is 14 days away
or past. A form may hold up to 64 fields (`MAX_FORM_FIELDS`, shared with the CSRF check; the 16
KB bound is unchanged): the XO form has a box for each of its 20 resources.

**Coverage panel.** One row per resource of the type in the collector's order, then any stored
row of another resource. A stored row is printed in words with its status in brackets:
`Answered`; `No permission (403)` with the time it became stale; `Not on this version (404)`;
`Failed` (or `Failed (502)` for another status) with the stale time. A resource turned off says Off, one never read says Not read yet. An XO resource
whose type table lists `hidden_by_xo` fields names them: hidden by XO, changes not observable.

**Test connection.** `driftsniff.sources.probe` asks a collector for the version, the
resources and one read of each, keeps the status and the object count per resource and drops
the objects. It writes nothing (no source, run, coverage row, snapshot or audit event); the test
stops reading after 60 seconds. With JavaScript the button replaces only the result panel
(`hx-post`, always answered 200 so htmx swaps it) and the typed credential stays in the form;
without it the form page comes back with the result and the credential field empty.

**Wiring.** `serve` builds the collector factory (`driftsniff.sources.factory`),
the run pipeline and the scheduler (`driftsniff.sources.wiring`) and gives the pages the factory as
their probe factory. Test connection builds its collector from the values of the form; run now,
the schedule and the sync after every create, edit, enable, disable and delete use the scheduler.
The resources in `resources_off` are not listed by the collector, so they are never requested.

**Navigation.** The shell lists Dashboard and Changes (Monitor), Sources, History and Configuration
(Inventory) and, for an admin, Settings (Admin); see section 2. The dashboard's empty state offers
Add source to an admin only and tells anyone else that an admin adds sources.

**Checks.** `tests/unit/test_web_sources.py` (the credential canary
over every page and answer, the coverage rows against the stored rows for every status, the
typed-name delete; plus roles, forms, TLS confirmation, test connection storing nothing, run
now and enable or disable), `tests/unit/test_source_probe.py`, `tests/unit/test_source_options.py`
and the route table rows in `tests/security/routekit.py`.

## 11. The change list and the change detail

The services (queries, acknowledge, notes, mutes, their audit events and the escaping contract)
are the service layer, described in
[changes-service.md](changes-service.md). This part adds the routes
(`src/driftsniff/web/routes_changes.py`), the words and the small reads of the pages
(`src/driftsniff/web/change_pages.py`: field labels, item summaries, move text, the marked
difference, filter options, links and pager), the templates (`templates/changes/list.html`,
`detail.html`, `_item.html`), the changes part of `app.css`, the Changes entry of the navigation
and the service wiring (`create_app(change_pages=ChangePages(database))` in `serve`).

| Route | Role | What it does |
|---|---|---|
| `GET /changes` | viewer | one page of 50 changes: search (`q`), source, severity, status, resource, date range, sort, page, `muted=1`; JSON for a script |
| `GET /changes/{event_id}` | viewer | the change detail: items grouped by object, acknowledgements, notes, external analysis; JSON for a script |
| `POST /changes/{event_id}/acknowledge` | operator | appends an acknowledgement (comment optional), redirects to the change with a notice |
| `POST /changes/{event_id}/notes` | operator | appends a note (never empty), redirects to the change |
| `POST /changes/items/{item_id}/mute` | operator | mutes the path of one item for its resource type (never a critical item), redirects to the change named in the form's `event` field |
| `POST /mutes/{mute_id}/remove` | operator | removes a mute, redirects to the form's `next` (a local path, else the change list) with its old notice replaced |

**The list.** The filter bar is a plain GET form. Its severity select is a floor (`min`:
Critical, High and above, Medium and above, Low and above); the route turns it into the
`severity` values the service filters by, and a dashboard link whose set is not a floor (for
example `severity=medium` from the posture ring) is shown as "Medium only" and kept in hidden
inputs. Sort is by the Severity and Detected column heads. The hint line names the filters in
force, the number of changes hidden by mutes (with a link that includes them) and, when more
than 5,000 changes matched, that mutes were applied to the newest 5,000 only
(`mute_scan_truncated`). Mutes apply to this list only (not to the dashboard counts or the
change API, see changes-service.md); the muted paths are therefore listed under the table in a
disclosure, with Unmute for an operator. A viewer sees no control. The empty state (no change
at all) sends to the sources; a filter that matches nothing says so with a clear link.

**The title of a change.** The list, the detail heading, the page title, Needs attention, the
activity list and the drift-line marks (dashboard and sources pages) name a change by its leading
item: the most severe one, the first stored on a tie (`worst_items` in `changes/queries.py`, one
window query per page), for example "Passwd min length changed on zabbix-authentication, and 2
more" (`change_title` in `changes/titles.py`). A whole added or removed object reads "office-wlan
added", a reorder "Rules order changed on vm-db-01" (a label that ends in "order" does not say it
twice), a moved list entry "Rules entry 4 moved on vm-db-01". The drift lines choose their marks
first and read the leading items of those changes only (at most 31 marks per source), not of
every change of the 30 days. The stored summary ("3 changes in 3 resource types, highest severity
critical") stays as it is for the change API, the notification message and the search box, and
names a change that has no stored item. Field labels write known short names in capitals (VLAN
ID, MAC address, SSID, URL; `ACRONYMS`), their plurals with a small s (VMs, IDs), IPv4, IPv6,
OAuth and units (GiB, Mbps, GHz) in their own casing (`CASINGS`), and split a run of capitals before the next word
(`tlsAuthWithCACert` reads TLS auth with CA cert).

**The detail.** The summary head shows the severity and status badges, the title, the
detection window written as between two UTC times, or "at" one time when the window is a single
moment (never who changed it), the counts and the rule pack. Items are grouped by object; each item is an evidence block: severity shape, the
readable field label and what happened (`FIELD_LABELS` and `KIND_LABELS` in `changes/titles.py`, our own tables), the
rule id, then the before and after pair on neutral tints with the differing part boxed
(`split_difference`), or the two fingerprints of a secret (values never travel, see the service layer),
or an order move in words (`move_text`: X moved from after A to before B), then the rationale
behind "Why is this rated ...?". An operator gets "Mute this path" under an item that may be
muted and the reason it cannot under one that may not (critical, schema drift, wildcard). The
right column holds Acknowledge (the acknowledgements so far, then the form), Notes (the notes,
then the form) and About. A refused text comes back with the field marked and the typed text
kept; the reason never quotes the text (the service layer's rule). Enrichments print under "External
analysis, not checked by driftsniff" as text, with the attached data as JSON text in a
disclosure.

**Decisions the design leaves open.** (1) No drift line on the change detail until the
edge alignment of the drift line at 390 px is settled; the source link leads to the
strip. (2) No bulk acknowledge and no CSV export: no service exists behind them. (3) Mutes are
managed from the change list, the only place they apply. (4) The status filter defaults to all
changes (the service's default); the dashboard links set `status=open` themselves.

**Checks.** `tests/unit/test_web_changes.py` (through the real
application: the XSS payloads of the security suite in notes, names and enrichments render
escaped on both pages; every item shows its rule id and rationale; acknowledging twice keeps
both rows; plus the filters, the pager, the floor select, the role rules, the refused texts,
mute and unmute), `tests/unit/test_change_pages.py` (the words and the links), the route table
rows and `tests/security/test_planned_routes.py`.

## 12. The settings page

`GET /settings` asked for by a browser (`Accept: text/html`) is the settings page; every other
client keeps the service layer's JSON. Admins only: an operator or a viewer gets the designed not-allowed
page (403), a browser without a session is sent to sign in with `next=/settings`. Code:
`driftsniff/web/settings_page.py` (the view and the states), `templates/settings/page.html`,
`static/settings.css` (loaded after `app.css` and `summary-head.css`, whose tab strip it uses).

**What is on it.** A tab strip jumps to five cards: **Users** (the table with role, state, added,
and Disable or Enable and Manage for everyone but yourself; the form to add a user; Manage opens
`/settings/users/{id}`, `templates/settings/user.html`, with the role and the typed-name
delete), **API tokens** (name,
the visible start of the value, scopes, state, last use, expiry, Revoke; the form to make one),
**Notifications** (the channel as an admin may see it: the host and port only, never the path,
query, login password or webhook address; Send a test message, Show signing key for a webhook,
Remove channel; the form to set or change it), **Retention and storage** (the two numbers, each
with a bar: the retention window between 30 and 365 days, the database size against the warning
size, which turns to the alert colour past it; the words beside each bar say the same) and
**About** (version, build commit, schema revision, database size, counts, the last clean-up).

**How the forms answer.** Every form is a plain post with the session's CSRF value, so the page
works without a script. The routes are the service layer's and the existing token and notification routes,
each with a page branch: a saved change answers 303 to `/settings?notice=<word>#<card>` and the
page shows the notice; a refused change draws the page again under the route's status (422 or
409) with a banner that has the focus and the field marked (`aria-invalid` and its message). A
password and the webhook address are never filled back in, nor the SMTP login of a refused
channel (the plain page offers the stored login); a field the form does not send is refused with
one generic sentence that does not repeat its name. Each number field carries the `min` and `max`
the server checks (retention 30 to 365, storage warning 1 to 1000 GB, token expiry 1 to 3650 days,
port 1 to 65535). A new token is shown once in a card at the top (status 201); the signing key
the same way, and the page is `no-store` like every page. Those two answers and a test message's
load `static/settings-once.js`, which turns the history entry into `GET /settings`, so a reload
shows the plain page instead of posting again (without script the browser asks first). A form can only post, so the channel is saved with `POST /notifications/channel` (the same
handler as `PUT`) and removed with `POST /notifications/channel/remove` (as `DELETE`); both are
admin rows of the route table.

**Decisions the design leaves open.** (1) The cards are ordered by how often an admin needs
them (users first), not by the order of the routes. (2) Password reset has no route, so the page
offers none; role change and user delete are on the Manage page of each user. (3) On a phone
the role and the token start move under the name instead of widening the table.

**Navigation.** The sidebar has a third group, Admin, with Settings, and the
dashboard's storage card links to `/settings#about`. Both are an admin's only: a viewer or an
operator sees neither the entry nor the Admin group, and their storage card is a plain card,
because the page would answer 403 (`NAV_ADMIN_ONLY` in `web/templating.py`, `Stat.admin_only` in
`web/dashboard.py`).

**Checks.** `tests/security/test_settings_pages.py`: the settings page
through the real application (who gets the page; a token shown once and only its prefix afterwards; the
channel without path, query or password and a blocked address marked; retention 29, 366 and text
refused, 30 and 365 kept; users added, disabled and enabled; CSRF on every form, escaping, no
inline style or script, every field labelled) plus the last-admin guard through the route and the
generic unknown-field text.
