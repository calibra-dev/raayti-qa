# RAAYTI QA — private staging engine

Imported from the tested isolated engine revision 8b1d0d7977eadf2cec59d237ecfb92f9a69877a2. No credentials committed. Synthetic tests on push; staging tests only through the private workflow with dedicated environment secrets.

## Run the public-safe self-test
Install Python 3.12, then:
```sh
python -m pip install -r requirements.txt
python -m playwright install chromium
python -m unittest -v test_engine
```
The GitHub workflow executes only synthetic, in-memory fixtures. It never connects to a store or uses repository secrets.

## Private authenticated audit
Use this source in a separate private checkout/runner, not a public GitHub Actions workflow. Supply a local JSON configuration with an HTTPS origin, an explicitly approved tenant path prefix, a route list relative to that prefix, and an authenticated Playwright storage state file captured securely from a dedicated staging test account. Do not commit that file, config, screenshots or reports. Invoke:
```sh
python engine.py --config private-config.json --state .auth/state.json --out private-evidence.json
```
A configuration example is included with a reserved example.invalid domain. The engine requires an explicit admin UI selector and rejects redirected/out-of-scope documents. It measures 15 viewport sizes, collects CSS/DOM candidates and counts runtime errors without logging their contents. Use --browser firefox/webkit when installed. Page navigation/visual measurement does NOT verify CRUD, payments, permission boundaries, accessibility conformance or all workflows. Functional tests must be executed separately with disposable fixtures, sandbox services and explicit evidence. The original private QA bundle contains the tenant-specific route and scenario plan; it must not be uploaded to this public branch. Never run against production.

## Full functional fixture adapter (v0.3)
`lifecycle.py` implements exact-locator create/draft/readback/edit/trash/restore/cleanup for owned disposable records. Configure each entity separately from verified UI behavior; the sample configuration contains synthetic selectors, not tested store selectors. Missing or ambiguous controls must be reported blocked, never replaced by guessed destructive clicks. An unexpected published draft is a failure and is cleaned up before further edits. A cleanup failure stops subsequent fixture writes. The expanded `admin_matrix.json` includes all major admin settings, storefront, design editor and shopper flows; these remain planned until independently executed. The private workflow is a non-active template in `templates/private-fixture-workflow.yml`; copy to a dedicated private repository, create the protected raayti-staging environment, and set short-lived dedicated staging auth/config as environment secrets through GitHub UI. It refuses public CI. Never paste auth state into chat or commit it. Public CI still runs only synthetic fixtures. Real storefront purchase, sandbox integration, role, validation and every module-specific adapter remain to be verified separately.

## v0.4 micro-layout and state testing
`deep_probe.js` measures peer control intersections, sampled hit-area occlusion, clipped text rectangles, target-size candidates, focused control occlusion, map label size/toolbar overlap, explicitly marked drag overlays and metric trend semantics. Map/drag selectors require verified private configuration; synthetic attributes are only fixture adapters. Candidates are not automatically confirmed defects or WCAG violations. Scroll sampling is bounded (8 positions) and explicitly reports coverage limits. `deep_probe.py` also generates a verified pairwise covering array; it does not automatically exercise all generated scenarios on a live application. CI executes synthetic tests on Chromium, Firefox and WebKit only. Real CSS breakpoints, state transitions, screenshots, data checks and CRUD adapters still need verified live access. No private site URLs, screenshot data or authenticated state are in this public branch.

## Active private staging audit
Set repository Actions secrets `RAAYTI_TEST_PHONE` and `RAAYTI_TEST_OTP` via Settings (do not commit their values). Run **RAAYTI live staging audit** from Actions on main. Push triggers a two-viewport smoke run; manual full mode uses 15 sizes in Chromium. It attempts one test-account login, proves the exact tenant dashboard with known UI metrics, then measures the known admin and storefront routes. External requests and non-read methods after login are blocked; any affected page must be reviewed, not called passed. Raw credentials, session state, customer text, screenshots, and request bodies are not uploaded. The report is structural only and does not establish full functional or visual conformance. The existing private fixture workflow remains separate and needs verified entity-specific adapters and a disposable staging config. No live write tests are run by this audit.
