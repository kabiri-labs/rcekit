# Changelog

All notable changes to RCEKit are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and RCEKit follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html): PATCH for fixes,
MINOR for new capabilities, MAJOR for breaking changes to the CLI, output
formats, or the template schema.

## [Unreleased]

### Fixed

- **A bench case that spelled out its `compose` lost its teardown, and said
  nothing.** `compose_command` read the down command as
  `case.get("compose_down", [])`; an absent key gave the empty list, and
  `take_down` reads an empty command as "this case manages no containers" and
  returns. So a case that named `compose` -- all four that did it named it only
  to add `--build` -- reported `pass` and left its container running.

  What that cost, measured on the 3.19.0 sweep:
  `gitlist-cve-2018-1000533-argv` passed, kept `:8080` for the next hour, and
  the seven later cases that publish that port failed one after another on
  `port is already allocated`. Eight red rows from one leak, and nothing wrong
  with any of the eight -- re-run on a free port, all eight pass. A harness
  that turns a leak into findings is worse than no harness, because the
  findings look real.

  An absent `compose_down` now falls back to the standard teardown, run in the
  directory the `up` ran in. `compose_down: []` still means no teardown, which
  is now the only way to say it and says it on purpose.
  `TeardownTestCase.test_every_real_case_that_comes_up_also_goes_down` walks
  the shipped corpus rather than a fixture, both halves of every case, and
  fails on 8 halves across 4 cases against the old logic.

### Added

- **A bench case for `syntax`, the last method without one.** `flask-ssti-syntax`
  points the differential at vulhub's `flask/ssti` -- three lines whose
  parameter reaches `Template(...).render()` -- and the sink is the shape the
  method was designed against: `?name={{7*7}}` answers 200 with `Hello 49`,
  and `?name={{7*7` answers 500 with Flask's error page. A difference in the
  response's *structure*, which is what `response_shape` reads.

  The case is worth more than its one row because of the 24 `inconclusive`
  rows beside it. Jinja2 does not parse `${}`, `#{}`, `%{}`, `<%= %>` or `@()`,
  so the app echoes those forms back verbatim and the two halves of each pair
  differ because the *input* differed. The reflection guard says so and
  refuses to answer -- so the guard this oracle most needs is exercised on the
  same target as the finding, in the same run. Two shapes are disclosed as not
  tested rather than reported negative: `@()` in `shell_subshell`, whose
  broken half that context's own `)` closes.

  The control is class attribution and the mirror of the Struts2 case: Jinja2
  parses the value and no shell is behind it, so `reflected`'s shell-syntax
  probes have nothing to execute. Measured at 52 probes, all negative.

### Documentation

- **The bench claim is a sweep again, and it is measured at this version.**
  The README said the suite was last green at 3.0.1, 10/10 in 55m48s, with a
  paragraph beside it listing the 7 cases added since, each run on its own --
  honest about what it was, and no longer a statement about the suite.
  `python tests/bench/runner.py --all` is now green at **18/18 in 1h21m42s at
  3.19.0**, every case and every control in one run on the fixed runner, and
  the figure in both READMEs is that run. With `flask-ssti-syntax` in it, all
  12 detection methods have a bench case; `syntax` was the last one without.
  `tests/bench/README.md` carries the table, the four cases that are most of
  the wall clock and why each of them is, and the teardown bug the sweep
  found.

- **Two measured claims in `rcekit.py` corrected by a longer soak.** The
  `syntax` differential's guards were documented as holding *completely*
  against a 20% drifting page, on 1200 judgements. At 120000 they leave
  **171, a rate of 0.14%** -- about one claim in 700. The docstring now says
  0.14% and says that 0 was a sample rather than a floor. The same soak left
  the `boolean` scalar channel's 0 of 2000 at 0 of 20000, which the docstring
  now records, because the two zeros came from different places: one was
  structure and one was sample size.

- **`docs/oracle-model.md`: where to audit the verdict logic.** The trust core
  -- the oracle contract, the verdict vocabulary, and the delivery facts the
  engine decides for every method -- is interleaved with HTTP delivery, CLI
  parsing, injection-point enumeration and an embedded corpus, because
  `rcekit.py` is one file on purpose. A reviewer's first question is where the
  verdict logic lives, and the answer was "read 14,000 lines".

  The page is an index rather than a second copy of anything: the three regions
  with the symbols in each, and every invariant the model rests on with **the
  test that holds it**. `rcekit.py` now fences those three regions with the
  banner style the rest of the file already uses, so each is citable.

  The citations are checked. `OracleModelPageTestCase` asserts that every test
  the page names exists and that every symbol in its region table is a symbol,
  because which test guards which property is a judgement and cannot be
  derived -- so without the check the page would rot the way every
  hand-written cross-reference here has rotted before: the property stays
  true, the test gets renamed, and the page sends a reviewer after something
  that is not there.

  Module extraction was considered and declined. One file is a distribution
  property -- `rcekit.py` runs alone on a jump box -- and the three regions
  cannot be made one contiguous block without moving code, so the page says
  where they are instead of pretending they are adjacent.

  No version bump -- this is documentation and comments only.

### Documentation

- **The README said a run that reached nothing exits non-zero, and it exits 0.**
  The sentence bundled `error` together with `nothing-tested` and claimed the
  status for both, and it left `blocked` out although the paragraph above it
  names three cases and the heading counts three rows. Measured rather than
  read: `nothing-tested` exits 1, `error` and `blocked` exit 0.

  The code is right and the sentence was wrong, which is worth stating because
  the opposite conclusion was the tempting one. `CLIExitCodeTestCase` holds the
  contract -- every refusal to *run* exits non-zero, and a completed run exits 0
  even when it confirmed nothing, because that is a result and not a failure --
  and an all-`error` run completed: the probes were built and sent, and nothing
  arrived. `nothing-tested` exits 1 for the other reason, that no probes were
  built at all, which is a configuration refusal and belongs with an unusable
  corpus or a missing `FUZZ`. Changing the exit codes to match the sentence
  would have broken the CLI contract a test already pins.

  What replaces the claim is what a CI author actually needs, which the sentence
  had been standing in the way of: branch on the verdict rather than on `$?`,
  because the status cannot tell an unreachable target from a clean negative.
  `--detect-json` carries the collapsed `verdict` for exactly that.

  No version bump -- this is documentation only.

- **Two bench notes still named a blocker that had already been removed.** The
  second-order row said "the reason is the harness" and the Chartbrew paragraph
  said "there is no setup hook in the runner" — both true when written, both
  false the moment a chain became the delivery the engine drives. A reason that
  has expired is worse than no reason: it sends the next reader to fix something
  already fixed, and it hides whatever is actually in the way now. Both now
  describe the state of the code, which is the only thing a reader of this
  repository can check them against.

  The harness half is settled and **measured rather than argued**. Run against a
  local target whose store sits behind a login — `POST /login` hands out a
  token, `POST /notes` requires it and answers `saved` with no echo, `GET
  /render` renders the stored value through a shell — `--verify-chain` with
  `--methods reflected --observe-url` reports `executed` on the OBSERVED
  channel, on a computed value absent from that endpoint's pre-injection
  control. Against the twin endpoint that renders the same value and executes
  nothing, the same invocation sends 19 probes and reports `negative` on all 19.
  No case schema change was needed: `invocation` already takes arbitrary flags
  and `{bench}` already expands.

  So the second-order row's blocker is now the absence of a target, and the note
  says what a target must look like precisely enough to screen one — the store
  may be authenticated, the **render may not be** behind the chain's own
  session, because `_fire_observed` takes the flags' url, method, data and
  headers and nothing else: no cookie jar, no chain state, no `{var}`.

  **All 332 environments** in a vulhub checkout were then screened against that,
  and the note records the funnel rather than only the conclusion: 168 removed
  by a class that cannot be a deferred execution sink, 164 left, 18 whose own
  documentation describes both a store and a later act on it, and 0 surviving a
  read of those 18. They are grouped by the seven reasons they failed rather
  than by product, because the reason is the part that generalises — in-band
  renders, `write`'s shape, non-HTTP protocols, no computed value reaching any
  response, library demos with no HTTP surface, an interactive setup wizard, and
  client-side execution. `cacti/CVE-2025-24367` is the closest miss and is named
  as such.

  Chartbrew's obstacle did not disappear, it **moved** — from the harness, where
  it was fixable, to the oracle, where it is not cheaply: a chain can now reach
  its three setup steps, but `boolean` is refused on a chain by name
  (`CHAIN_UNSUPPORTED_METHODS`) because it compares response shape across a
  shuffled series, which a chain's setup steps change for reasons that have
  nothing to do with the sink.

  The local target is deliberately **not** proposed as a case. A purpose-written
  vulnerable app composed under Docker is a fixture wearing Docker, and a
  fixture is the one thing a bench case exists not to be.

### Added

- **A coverage ledger, so a measured result and a reproduced one stop looking
  alike.** The README's CVE table had four rows and two columns that mattered,
  and no way to say what stood behind any of them. It gained seven columns and
  five more rows, and the two on the right are the point: `Bench case` says
  whether `tests/bench/` reproduces the row under Docker with its negative
  control, and `Recording` says whether a file in `confirmation-gifs/` shows it.

  Five rows are new, measured against vulhub builds during this work: OpenTSDB
  2.4.1 (CVE-2023-25826) reaching `confirmed` through `oob` and `needs-review`
  through `time`; HugeGraph 1.2.0 reaching `confirmed` through both `eval` and
  `reflected`; and a Spring Boot application on fastjson 1.2.83 reaching
  `deserialization-sink`. All five landed saying `not yet` under `Bench case`,
  which was the honest state at the time and the reason that column exists; each
  has a case now. The 4 rows that predate this work had last been executed as a
  set at 2.36.0, and none of them regressed. The ledger carries the figures for
  the whole set, because a running total written here rots on the next change
  rather than the next release.

  `Advisory` is empty on three of them, deliberately. HugeGraph 1.3.0 answers
  the arithmetic exactly as 1.2.0 does -- its Gremlin API evaluates Groovy
  unauthenticated by design -- and fastjson resolving an `Inet4Address` is
  documented autoType behaviour. Those rows prove a *method* against real
  software, which is worth recording; calling them CVE reproductions would be
  the overclaim the table exists to avoid. Both facts were measured rather than
  assumed: the patched HugeGraph image was pulled and run.

  Three tests hold the ledger to the repository: a row claiming a bench case
  must have one, a row claiming a recording must have one, and the capability
  rows must stay distinguishable from the CVE rows. Each was checked by making
  the false claim and watching it fail. The tier check now reads *every* row
  rather than only those naming an advisory, and its parser is keyed on column
  headings rather than position -- the old one was hard-coded to four columns
  and found nothing at all once the table grew.

- **A bench case for `write`, the last tier-1 method without one.**
  `tomcat-cve-2017-12615` -- `PUT /rcekit-probe.jsp/` with the content in the
  body, which is the shape the method's own docstring names. Its control runs
  `reflected` against the same point and must stay `negative`: the target is
  exploitable and `write` confirms on it, but a PUT answers 204 with an empty
  body, so nothing in the vulnerable response is computed. Measured at 959
  probes, every one answered 204.

  It is the first case here that may not share a target between its halves --
  both write a file into the web root -- which turned up a harness bug: under
  `--keep-up` the teardown *between* the halves was skipped too, and compose
  handed the control the container the vulnerable half had just written to. That
  teardown is mandatory now wherever the halves would land on the same
  container, which is decided from what *starts* a target -- its `vulhub_path`
  and `compose` -- and not from what stops it. A control overriding only
  `compose_down`, to keep its volumes say, still meets the container the
  vulnerable half brought up. A control that brings up its own target has
  nothing to contaminate, so `--keep-up` leaves the vulnerable one running
  there, which is the environment worth looking at after a failure. The
  teardown after the last half stays the flag's to skip either way.

  The case is also what caught the two `write` defects fixed in 2.45.6 and
  2.45.7, neither of which a fixture could have found.

### Fixed

- **The quick start told readers to run a command two of its three install
  paths do not provide.** Every example in the section was spelled `rcekit`,
  which exists only after a PyPI install -- while the same section offers
  `curl -O rcekit.py` and `git clone` as the other two ways to get the tool.
  `docs/guide.md` spells it `python rcekit.py` in all 28 of its examples, so the
  README was the single inconsistent page, and a reader following its own
  install advice could not run any of its commands. Every example now spells it
  the way the guide does, which works from a checkout and from the single file,
  with one line saying an installed copy answers to `rcekit`. The `--doctor`
  check, which every path runs first, carries both spellings, because that one
  is reached before the examples and before the line explaining them.

  `--insecure` never appeared in the section either, although an internal target
  with a self-signed certificate is the common case rather than the exception.
  Reproduced against a local HTTPS sink: all four probes come back `error`, with
  `NEVER REACHED THE TARGET` and the hint to pass the flag. The run is right to
  refuse to call that `negative`, but to someone copying a line out of the
  README it reads as a broken command, so the flag is now in the examples and
  the paragraph above them says what it costs.

  The section is now 6 scenarios named for the situation each answers, with a
  query-string command and a captured-request command for every one: output
  comes back; nothing comes back but the target has egress (a bare IP for `oob`,
  a delegated name for the DNS shapes, `lookup` and `deser`); no output and no
  egress but a read-back channel; your own request stores the file; everything
  the tool has; and a known target narrowed for speed. That covers `lookup`,
  `deser`, `boolean`, `--bridges`, `--observe-url`, `--auto-params`,
  `--confirm-depth` and the `--sink-env`/`--sink-shape` pair, none of which had
  a runnable example before.

  All 12 commands were run against a local sink that really executes, over HTTP
  and over HTTPS with a self-signed certificate, which is how the one broken
  example in the draft was caught: `--environments windows --contexts raw
  --sink-env powershell --sink-shape sq` builds no probes at all and reports
  `NOTHING WAS TESTED`. The Windows example is now the pairing the `--sink-env`
  help describes -- a .NET runtime with a PowerShell sink -- and the paragraph
  under it says that pinning the pair wrong is the one way to narrow into
  nothing. The `--environments` values offered in that scenario are the ones
  measured to build detection probes; `sql`, `powershell` and `kubernetes` build
  none and are left out.

  The probe-count arithmetic and the two meanings of `--max-payloads` move out
  to `docs/guide.md`, which already carried both in more detail, leaving a
  one-line warning and a link. The counts that stay were re-measured at 3.1.2
  against a confirming Unix sink -- 1154 probes, 124 with `--environments unix`,
  17 adding `--contexts raw` -- and the sample transcript is a real run rather
  than counts from one run spliced onto an evidence line from another.

  No version bump -- this is documentation only.

- **The comparison table named seven of the nine registered methods.** `lookup`
  and `boolean` had no row in "How RCEKit compares", although `lookup` is the
  Log4Shell row the CVE table directly above it already carries, and `boolean`
  shipped two releases ago. The table's claim is coverage -- "every class, one
  run" -- so a method missing from it is that claim understating itself.

  The drift was structural, not an oversight anyone could have caught by
  reading. `docs/reference.md`, the `--methods` help, the CVE rows and the demo
  headings are each pinned to `DETECTION_METHODS` by a test. The comparison
  table was pinned by nothing, so it was the one place a new method could fail
  to appear without anything going red.

  Two tests now hold it, in both directions: every registered method has a row,
  and the table names no method the CLI would reject -- because a one-way check
  rots. A method *removed* from the registry would otherwise leave its row
  behind, advertising a `--methods` value that no longer exists, while the
  completeness test went on passing.

  Each row now names its method in backticks, which is what makes the check
  possible and also answers the question the table used to leave hanging: a
  reader who wants the row they just read has the flag in front of them. Rows
  that are not methods name none on purpose -- second-order execution, the
  query-language bridges and the per-dialect Windows probes are things the
  methods run *through*, not entries in `--methods`.

  Both checks read the capability table alone, and identify a method label
  structurally: the last backtick in the leading cell, after an em-dash. The
  first attempt did neither, and both shortcuts cost it the guarantee it stated.
  Reading every table in the section meant a deleted capability row kept passing
  on a mention elsewhere -- the engagement-controls table names `file` and
  `write` under "Cleanup commands" -- which was confirmed by deleting the `file`
  row and watching the check stay green. And filtering labels on lowercase
  letters exempted exactly the spellings a typo or a rename produces:
  `boolean2`, `second-order`, `reflected_v2` all walked past the phantom check,
  while `cmd.exe` is the legitimate backtick in that column that the filter had
  been reaching for. Structure separates them; a character class does not.

  No version bump -- this is documentation and tests only.

### Added

- **A tier correction has to reach the prose, not only the class.** Four tests
  now read the tier from `DETECTION_METHODS[name].tier` and hold the sentences
  an operator actually sees against it.

  `lookup` moved from `confirmed` to `lookup-sink` on the class, and the move
  was made in the README's CVE table -- but `blind_sink_advice` went on
  offering `--methods lookup` as a method that "confirms", in the list where
  `oob` and `file` do mean confirmed execution, and the README's Log4Shell demo
  heading still said `confirmed` over alt text calling the run
  "auto-confirming a blind Log4Shell RCE". Three places, one correction, and
  nothing compared them: the existing test pinned the one line it was written
  for (`time` is marked needs-review only) rather than asking every line the
  same question.

  So: every `blind_sink_advice` line naming a method must state that method's
  tier and no other; every CVE row must state the tier its method reports;
  every demo heading must match its row in that table; and a recording below
  `confirmed` may not be described as confirming, alt text included, since
  that is the sentence a screen reader reads out.

  The wording checks match stems rather than words, and denials such as
  "never confirmed" are removed before they are applied. "confirms" alone
  would have readmitted the overclaim through "confirming RCE" or "confirmed
  execution" -- an assertion answering the same way for the right reason and
  the broken one, which is the defect being guarded against. Each test was
  checked by reintroducing the defect it exists for, and each carries a floor
  on how much it inspected: a parser that quietly stopped matching would
  otherwise pass exactly as a clean README does.

  Test-only: no version bump, and nothing about a run changes.

- **The same check, for the two tables under `docs/`.** They were left out when
  the README's were pinned, and they carry the same claim:
  `docs/reference.md` names the tier each method can reach, and
  `docs/guide.md` tells an operator which method to reach for next.

  `reference.md` states a ceiling, so its rule is a subset rather than an
  equality -- a cell may also name a weaker tier the method really emits, as
  `write` and `deser` both do -- and every registered method must have a row,
  so a capability cannot land unlookupable. `guide.md` has no tier column and
  so is held only to the negative: a row recommending a method that cannot
  confirm may not describe confirmation.

  Rows are read by column heading rather than by position. Reading the whole
  row made the `guide.md` check skip the one row it was written for, because
  that row's prose names `oob` -- which confirms -- while recommending
  `lookup`, which does not.

  A reference row naming something that is not a registered method fails rather
  than being passed over. Skipping it left the completeness check one-way: a
  method *removed* from `DETECTION_METHODS` would leave its row behind, every
  remaining row would still match, and the page would go on offering a
  `--methods` value the CLI rejects.

  Rows split on *unescaped* pipes. Markdown writes a literal pipe in a cell as
  `\|`, which `docs/reference.md` already does in three tables, and splitting
  on every pipe invents a cell: zipping against the header then drops the last
  column outright, so a claim there stops being examined and every one of these
  checks passes without looking at it.

  A disclaimer is not read as a claim. "never confirmed" was already removed
  before the `confirm` stem was looked for; "without confirmation" and
  "unconfirmed" were not, and the second carries its negation inside the word
  where a rule about preceding words cannot see it. Documentation saying the
  honest thing would have failed the suite. One parser and one denial rule now,
  where there were two of each here and a third in the generator tests.

### Changed

- **A bench case may bring its target up once for both halves**, with
  `"share_target": true`. Bringing the container up twice is the largest fixed
  cost in a case and both halves usually hit the same one, so on a fast case it
  is most of the wall clock.

  It is opt-in, and the default is unchanged, because the teardown between the
  halves is `down -v`: today's control meets a **fresh** target. A case whose
  vulnerable half writes a file, plants a shell or changes a setting would hand
  its control a target it had already altered, and a control measured against a
  contaminated target measures nothing -- which is the one failure a benchmark
  may not have. Validation rejects the key on a case whose control brings up a
  different target, since there is then nothing to share and leaving it set
  would read as though there were.

  A shared `up` that fails falls back to per-half management rather than
  carrying on, so the run reports `compose up failed` instead of two readiness
  timeouts naming the wrong cause.

  Both shipped cases set it, because neither half writes anything. Measured on
  `struts2-s2-001` against vulhub on Docker: 33.8s to 22.9s, with both halves
  reaching the same verdicts either way.

- **The benchmark reaches a callback method**, with a case for Log4Shell
  (Apache Solr 8.11.0, Log4j 2.14.1). `python tests/bench/runner.py --all` is
  3/3.

  Every case until now was in-band, so the listener, the token correlation and
  `confirm_each` had never run against real software -- the area that produced
  three P1 findings while `lookup` was being written.

  Two things had to give. A JNDI lookup resolves through the system resolver,
  which asks UDP 53, and a developer machine rarely has that port free; a bare
  `--oob-host` IP is no way around it, because a lookup has no second channel
  to carry the token. So a case may now name `run_in`, and the run happens in a
  container on the target's own network at a fixed address, with an override
  pointing the service's `dns:` at it. The repository is mounted read-only and
  the image is a stock Python.

  The other was the harness's own vocabulary. `VALID_EXPECTATIONS` and
  `CONTROL_EXPECTATIONS` were written out by hand and had drifted: neither
  `lookup-sink` nor `deserialization-sink` was in either, so a case for `lookup`
  or `deser` could not be *loaded*, let alone run. Both are read from
  `DETECTION_METHODS` now.

  The control is the case: `oob` against the same Solr comes back `negative`
  **although it is exploitable**, because every probe it builds is a shell
  command and a `${jndi:...}` sink runs none of them. That is the gap `lookup`
  was added to close, and until this case ran it rested on a fixture.

  `{bench}` / `{repo}` now expand in a case's compose argv as well as its
  invocation, and resolve to the mount point when the run is containerised.

  The results file is created before the container starts, and it rather than
  its directory is made writable. Under Docker's user-namespace remapping,
  container root is a subordinate host UID, so a `mkdtemp` owned by the runner
  at 0700 is not writable from inside: the file would never appear and the case
  would report `nothing-tested`, as though detection had found nothing rather
  than as though the channel had been shut. Granting the one file and not the
  directory keeps anyone else from creating, replacing or unlinking entries
  there.

  Test-only: no version bump, and nothing about a run changes.

### Fixed

- **`--methods` enumerated only some of the methods it accepts.** `write`,
  `lookup` and `deser` were registered in `DETECTION_METHODS` and had never
  once been named in the help, so `--help` described a whole target class as
  out of reach -- an upload that stores a file, a `${jndi:...}` sink, an
  endpoint that deserializes what it is handed -- while the method for it was
  already shipping and documented everywhere else. Each now carries the tier
  its class declares: `confirmed` for `write`, with `needs-review` for a write
  that is served but not interpreted; `lookup-sink` for `lookup`;
  `deserialization-sink` for `deser`; and neither of the last two ever
  `confirmed`.

  `oob` also called itself "the only confirmed-tier method for a fully blind
  sink". The tier is right, but an exclusivity claim is the kind that goes
  stale without anything failing, so the line now says what the class itself
  says: it confirms a sink with no output channel and no writable web root.

  A new test in `CLIDocumentationTestCase` holds the list to the registry, the
  way `--eval-engines` is already held to the corpus. It reads the `--methods`
  help alone rather than the whole page, because every one of these names also
  occurs inside some other flag -- `file` in `--request-file`, `write` in
  `--file-write-path`, `time` in `--time-base` -- and it looks for the name
  followed by the parenthesis that opens its description, because the old help
  carried the word `write` inside `file`'s "write+read-back" and a looser
  match would have counted that as documentation.

  A second pass corrected what `--oob-host` promises those two methods. Its
  help offered "an IP it can reach or a domain delegated to this listener" and
  was scoped `(--methods oob)`, which was true when `oob` was the only caller.
  It is not true now: `LookupCallback.build_probes` returns no probes at all
  for an address literal, so `lookup` reports `nothing-tested`, and `DeserSink`
  builds `<token>.<IP>`, which resolves nowhere, so its DNS gadget can never
  reach `deserialization-sink`. An operator who satisfied the stated
  prerequisite got silence from one method and a capped tier from the other.
  The flag's help, the `--methods` entries for `lookup` and `deser`, the
  message printed when a callback method is selected without a host, and the
  `deser` oracle table in `docs/reference.md` now all say the same thing: an IP
  serves `oob` alone, because only `oob` can put its token in a URL path.

  `boolean` landed on `main` while this branch was open. It was named in the
  help but left out of the `--methods` row in `docs/reference.md` -- the same
  drift, one table over. Both carry it now, and the new test covered it without
  being told to, which is the point of reading the registry instead of a list.

  No version bump -- this is documentation and tests only.

## [3.20.0] — 2026-12-04

### Added

- **A `--detect-json` report says which invocation wrote it.** The report
  carried `rcekit_version`, `target`, `methods`, `verdict`, `counts` and
  `probes` -- six fields, none of them about *this* run. A run that refuses to
  start exits non-zero **before** the writer is reached, so the report the
  previous run left stays on disk byte for byte, and a caller reusing one
  output path across runs read a stale file with nothing in it to say so.

  Measured: a clean run wrote a report; a second invocation to the same path
  with an unknown `--methods` name exited 1 and left the earlier report
  byte-identical (same md5). Nothing in the file, and nothing in the schema,
  distinguished it from a fresh one.

  So two fields. `run_id` is minted once per invocation and **printed on the
  `[detect]` line that names the path**, which is what makes it usable: the
  comparison a caller makes is an equality rather than a time window. That is
  the half a timestamp cannot do alone -- a report written to a mounted volume
  by a container whose clock drifted, or read by a job in another timezone,
  defeats a window and not an equality. `generated_at` is a tz-aware UTC
  ISO-8601 stamp, and it stays because it is the only field that dates the
  evidence for a human reading the file months later.

  **Nothing is written on an early failure, and that is the contract rather
  than a gap.** Both alternatives are worse: a placeholder report would
  overwrite the evidence the previous run left, and refusing to run when the
  path exists would break every caller that reuses one. The exit status already
  answers whether the run started; `run_id` answers whether this file came from
  it. The two together are complete, and `README.md`'s CI guidance now says so
  in those terms.

  Additive: no field, verdict name or exit code changed, and the bench harness
  reads `verdict`, `counts` and `probes` exactly as before.

### Fixed

- **An interrupted `--detect-json` write destroyed the previous report as well
  as the new one.** `open(path, "w")` truncates before a byte is written, so a
  crash, a full disk or a `TypeError` out of `json.dump` left a half-written
  document where a readable one had been -- and a truncated report is worse
  than a stale one, because a stale report is answered by comparing the run id
  while a truncated one fails to parse at all.

  The document is now staged beside the target and moved into place with
  `os.replace`. Beside it rather than in a temp directory because `os.replace`
  is atomic within one filesystem and not across two, and a report collected
  off a mounted volume -- which is how the bench harness reads one -- is on
  another. The staging name carries the run id, so two runs writing the same
  path cannot stage over each other, and the debris is removed on any failure
  while the previous report is left untouched.

  It is atomic **where the directory allows it**, and that qualifier is not
  hypothetical. An atomic replace has to create a sibling and rename it, and
  both need write permission on the *directory* -- which `tests/bench/`
  deliberately withholds. `run_rcekit` pre-creates the report at mode `0666`
  inside a directory at `0711`, so a container under Docker user-namespace
  remapping can write that one file and create nothing beside it; the harness
  says so itself: "nobody else can create, replace or unlink entries here".
  A writer that only ever staged raised `PermissionError` there, published no
  report, and left every bench case reading `nothing-tested` -- the one false
  clean that harness exists to prevent. So an `OSError` out of the staged
  write or the rename falls back to writing the report in place: where the
  atomic path is available the previous report survives any failure, and
  where it is not the writer degrades to exactly its pre-3.20.0 behaviour
  rather than to something worse.

  The document is also serialised **before any file is opened**, on either
  path, so a value that cannot be encoded raises with the previous report and
  the directory both untouched. The old writer discovered that with the file
  already truncated.

- **A restrictive mode on an existing report no longer survives only by
  accident.** The truncating write kept the inode, and with it the mode. An
  `os.replace` publishes the staging file instead, which was created under the
  current umask -- so replacing a report an operator had set to `0600` would
  have produced a `0644` one under umask `022`. The report carries the full
  target URL and every probe's evidence, so that is access to engagement data
  rather than a tidiness point. The mode of the report being replaced is now
  carried onto its replacement. Only ever *preserved*, in both directions: a
  report that did not exist is still created under the umask, and a `0666` one
  -- which is exactly what the bench harness pre-creates -- is not narrowed.

  And the staging file is narrowed **before a byte of evidence goes into it**,
  which is the half that makes the other one worth anything. `open` creates it
  under the umask, so setting the published mode after writing left the whole
  report on disk at `0644` until the change landed -- and a local user with
  access to the directory who opened it inside that window keeps the descriptor
  across the change. Measured against that ordering: 443 bytes were already
  written when the mode was first set. The file is now created empty, narrowed
  to owner-only, written, and only then set to the mode it is published with.
  An empty file discloses nothing, so the moment it spends at the umask costs
  nothing, and the mode it was born with is what a first report still ends up
  at. `ReportStagingModeTestCase` watches the mode changes rather than the
  file, because the window is an ordering and not a state -- so it runs
  everywhere, and all 3 of its tests fail against the old ordering.

## [3.19.1] — 2026-12-04

### Fixed

- **A chain never substituted the payload into a step’s path, and never
  encoded it anywhere.** `_run_chain_steps` resolved `{var}` and then did a
  raw `.replace(mark, payload)` for every other position, while the
  single-request path has always put each injection point through
  `_encode_for_location`. One omission, three defects — and a chain is the
  delivery a sink behind a login is reached through, so each was a false
  answer about a target nothing else could reach.

  **The marker in a step’s `path` was not substituted at all.** `subst`
  resolves `{var}`; nothing resolved the marker. The step went out carrying
  the literal string `FUZZ`, the sink never saw a payload, and every oracle
  read `negative` — the false clean this project exists to refuse. A GET
  endpoint behind a login is the most ordinary shape a chain is pointed at,
  and it was the one shape that could not work. Measured: a query-string
  command-injection sink driven through a chain reported `negative` on all 6
  probes before, and `executed` after. Worse while it lasted, `carried_mark`
  checks `step["path"]` for the marker, so the code believed the payload had
  landed there and timed that step as the injected one — `injected_elapsed`
  was attributed to a step that received no payload.

  Each URL position is now encoded for itself, as `_build_verify_request`
  already does for a single request: `?` and `&` are structure in a query
  string and data in a path segment, so one encoder chosen for the whole URL
  would corrupt whichever position it was not chosen for — and a step may
  carry the marker in both.

  **A `json` step stopped being JSON.** Raw, a payload carrying a double
  quote closed the string it was dropped into: `{"host": "FUZZ"}` became
  `{"host": ""; echo …#"}`. That is the whole `dq` sink-shape rung. The
  verdict it produced is worse than the lost coverage — the target answered
  400 to a body RCEKit had malformed, the quote-free control parsed and got
  through, and `payload_refused` read the pair as a filter. Measured against
  a fixture with no filter in it: 5 of 8 probes reported `blocked`, "a filter
  refused the payload … the sink never saw it". Now `json_string`, and the
  payload survives the escaping byte for byte.

  **A header step could not carry a newline.** A header value with a raw
  newline is not a request http.client will send, so the `newline`
  sink-shape rung was lost to `error` on every chain it went through. Now
  the `header` encoder folds CR/LF to spaces, which is what the
  single-request path has always done, and the probe arrives with a status to
  be judged on.

  `form` stays `raw` deliberately: `urlencode` encodes every value it is
  handed, and encoding beforehand would percent-encode the first pass’s
  percent signs. A raw `body` stays `raw` too — the operator chose the
  format. An upload’s filename moves to `multipart_filename`, since a part
  header is where a newline forges a new part rather than corrupting one
  value.

  **Why none of it was caught:** no fixture and no documented example ever
  put the marker anywhere but a `form`, a `body` or a `multipart` part.
  `chain_profile` uses `form`; the guide’s example uses `multipart`.
  `ChainPayloadEncodingTestCase` and `ChainQueryStringSinkTestCase` put it
  in every position a step can carry, and 10 of their 13 tests fail against
  the old behaviour. The 3 that pass are the guards on the positions that
  were already right.

## [3.19.0] — 2026-11-19

### Added

- **`boolean` reads one bit of a JSON answer, not just the shape of one.**
  `response_shape` drops every scalar a document carried -- which is what keeps
  a request id and a timestamp from making two identical answers look different
  -- so `{"allowed":true}` and `{"allowed":false}` had the same shape, and a
  sink that evaluates an attacker-supplied predicate and renders one bit of the
  result was invisible to the one method built for predicate sinks. A rules
  engine, a filter-expression evaluator and an authorisation endpoint all have
  that shape. The `$where` case was never affected: a document set changes
  length, and a list's length is kept.

  The scalar channel reads those values back at identical JSON paths, **off the
  series already fired**, so it costs no request unless it finds something. It
  runs only where the shape channel said nothing: a whole response partitioning
  is the stronger reading of the same probes.

  It is guarded harder than the shape channel because it has to be, and the
  floors are measured rather than chosen. Against a body carrying a scalar that
  flips on its own -- an A/B variant, a feature flag, a cache marker -- and
  against one that really evaluates the predicate, 2000 runs each:

  | configuration | flips on its own | really evaluates |
  |---|---|---|
  | one wave, 2 pairs (`quick`) | 152/2000 (7.6%) | 2000/2000 |
  | one wave, 4 pairs (`full`) | 14/2000 (0.70%) | 2000/2000 |
  | one wave, 6 pairs | 0/2000 | 2000/2000 |
  | screen then confirm, 2 pairs | 2/2000 (0.10%) | 2000/2000 |
  | **screen then confirm, 4 pairs** | **0/2000** | **2000/2000** |

  So: a confirming wave on fresh operands, and a floor of four pairs per
  connective -- which is why this channel does not answer at `--probe-depth
  quick` and says so in the negative's evidence rather than letting the run read
  as a clean one. Six pairs in a single wave reaches the same 0 and was not
  taken: it costs 20 extra requests on every context including every clean one,
  where a confirming wave costs nothing until something screens. The shape
  channel's floor of two is untouched -- `response_shape` drops the scalar that
  is doing the flipping, so one oracle's measured floor is not another's.

  Four further guards exclude a confound structurally rather than by name: a
  path must appear in every answer of the wave; its values across the wave must
  number exactly two, which is what rules out an id, a timestamp and a counter;
  the three true anchors must agree on the path and with the true half; and a
  value carrying the predicate back is reflection. Measured at 200 runs each: 0
  of 200 for a random id, a monotonic timestamp, an incrementing counter, an
  echoed predicate, and a filter that refuses the false half.

  JSON only, deliberately. A path is a stable identity for "the same value" and
  a plain-text body has none -- which is where the measurement behind
  `response_shape` came from, a length-shaped signature claiming a differential
  in 13 of 25 runs against a target that only echoed its input.

  The ceiling is unchanged: `evaluation-sink`, a lead rather than a finding.
  Which evaluator rendered the bit is no more visible here than in the shape
  channel.

## [3.18.2] — 2026-11-18

Both of these were raised by automated review on the pull request that shipped
3.18.1, verified against the code, and are defects in that release rather than
in what it replaced.

### Fixed

- **A syntax pair was voided by its own transport encoding.** 3.18.1 judged
  whether a form's broken twin survives its context by looking at the fully
  wrapped payload -- escaping included. A context has two parts doing different
  things: the prefix and suffix are text the sink concatenates, while the escape
  is how the value survives the trip, and an XML consumer turns `&lt;%=` back
  into `<%=` before any template parser sees it. So the `xml` context voided
  `<%= %>` for a reason that has nothing to do with the sink, dropping the sixth
  form and with it a real `syntax-sink` on a target whose ERB is reached through
  an XML body.

  Survival is read from the prefix and suffix now. Measured across every shipped
  context, before and after: `xml` voided `<%= %>` and no longer does, and
  `shell_subshell` still voids `@()`, which is the one a structural suffix
  really does repair.

  It is 3.18.1's own mistake mirrored. That release stopped a form that was
  never tested from reading as a clean negative, and introduced a form that was
  perfectly testable reading as untested.

- **A refused read counted as a read.** 3.18.1 added an `unauthorised` state for
  an observed endpoint that answers 401/403, and drew it from the poll phase
  alone -- so a session that expired mid-run overwrote rows that had been read
  successfully. The first fix for that was to stop overwriting `polled`, and a
  test showed it was not enough: the per-probe read path marked a row `polled`
  from a 403 as well, so `polled` never meant "read, and the value was not
  there" at all. It meant "a status came back".

  A refused read is not a read, at all three sites that take one -- the control,
  the per-probe read and the poll -- and `polled` means what it says again. A
  refused control is not a control either: there is no page in a 403 for the
  differential to rule anything out against. A row whose channel was never read
  is `unauthorised`; a row that was read keeps its reading; a run where a session
  expired part-way leaves both kinds, and the notice reports how many of each
  rather than claiming every read was refused.

  A refusal is still an *answer*, and reachability and a reading are different
  questions. Counting a refusal as neither reported `unreachable` -- "never
  answered" -- about an endpoint that answered 403 to every read, whenever the
  control request was the one that failed to connect, and swallowed the notice
  that names the flag which fixes it. A refused read records reachability
  without being treated as a reading.

  No version of this ever claimed a finding it should not have. What it claimed
  was that a channel had not been read when it had, which is the same class of
  error one door along: a run-wide assertion erasing a per-probe observation.

## [3.18.1] — 2026-11-18

### Fixed

- **A syntax form its context could not carry was reported `negative`.** A
  context is a prefix and a suffix, and a suffix can hand back the character
  the broken twin removed: `shell_subshell` wraps the payload in `$(` ... `)`,
  so the broken `@(a*b` arrives as `$(@(a*b)` and both halves of the pair are
  well formed. They answer alike, and the form read as a clean negative about a
  question nobody put to the target.

  3.18.0 shipped that as a known limit with a test pinning it, on the grounds
  that a false negative is better than a false claim. Both are true and neither
  was the point: the README's opening says a run that could not test something
  never reports it as clean, and this reported it as clean. The limit was the
  reporting, not the oracle.

  Each pair is now checked against the context it will be wrapped in. A form
  that does not survive is not sent -- it would cost four requests to ask
  nothing -- and the run discloses it rather than voting on it: `N probe
  shape(s) could not be carried by the context they landed in and were NOT
  tested`, with the form and the context named. That is the treatment the
  partly-blinded second-order run already gets, one level down: the verdicts
  describe what was measured, and the run says what it never asked.

  A verdict row was tried first and withdrawn. It made every sweep containing a
  subshell context collapse to `inconclusive` -- which is almost every sweep --
  so the one method that can answer about a parse-only sink could no longer
  report a clean negative at all. A disclosure costs the operator nothing and
  claims nothing.

  Measured across every shipped context: exactly one pair is voided, `@()`
  inside `shell_subshell`.

- **An observed endpoint behind a login read as one that had been read.** The
  second-order fetch carries no credentials of its own -- deliberately, and the
  README lists that under the engagement controls -- so a page behind a login
  answers 401 or 403 to every poll. The run recorded that as `polled`, which
  claims the channel was read and carried nothing, and then let the in-band
  negatives stand as second-order ones.

  It is its own state now, `unauthorised`, distinct from a channel that never
  answered at all, and the run names the flag that fixes it:
  `--observe-request` with a captured request that has the session.

  What was *not* done, and deliberately: making the observed fetch inherit each
  probe's session. That fetch sending no credentials is a documented guarantee
  rather than an oversight, and inheriting a chain's cookies would change it
  without the operator asking. The path already exists; what was missing was
  the run pointing at it.

## [3.18.0] — 2026-11-17

### Added

- **`--methods syntax`, and the `syntax-sink` verdict it reports.** A template
  sink whose output never reaches the response was invisible to every oracle
  here: `eval` needs the product rendered, `boolean` sends no template
  delimiters at all -- its connectives are `&&`, `and`, `||`, `or` -- `time`
  needs a sleep and `oob` needs egress. The run reported `negative` about a
  target whose template engine was reading attacker input.

  The new method sends each delimiter form twice, well formed and with its
  closing delimiter removed, and reads the *shape* of the answers. It claims
  only that something parsed the syntax: which parser is not shown, nothing
  says it evaluates what it parses, and there is no path from here to
  `evaluation-sink` or `executed`. The verdict sits between them in the
  report's order for exactly that reason.

  Every guard earned its place against a fixture built to make it lie, at 200
  runs x 6 forms = 1200 judgements each. The structural signature
  (`response_shape`, not a body or its length) claimed a parser in 0 of 1200
  against a target that only echoes its input -- into markup, into a
  word-counted plain-text body, and HTML-escaped. One bracket was not enough:
  against a page carrying an independent banner on 20% of requests, three
  probes claimed a parser in 199 of 1200, bracketing both halves brought that
  to 56, a second round on fresh operands to 2, and requiring the two rounds to
  agree about what each half *looked like* -- which costs no request -- to 0. At
  50% drift, 8 of 1200 survive, and that is the limit rather than a bug to
  file: no response-shape oracle can answer about a page whose structure is a
  coin flip per request.

  The guard that matters most on a real engagement is none of those. A WAF that
  refuses malformed syntax and lets the well-formed form through produces a
  perfect differential with nothing on the target having parsed anything, which
  would be a false positive on precisely the hardened targets this tool is for.
  A form whose halves a filter answered differently is `inconclusive`; one whose
  halves were both refused is `blocked`. Measured against a 403-on-malformed
  fixture: 0 of 1200.

  Cost: 4 requests per form per round, 24 per carrier at `--probe-depth full`
  and 12 at `quick`, plus 4 for each form that screens positive. `costly`, so
  it runs in the expensive wave and is skipped at a point where execution is
  already proven.

  One known limit is pinned by a test rather than left to be discovered: a
  subshell context closes the broken `@(a*b` with its own paren, so that form's
  halves are both well formed there and it reports `negative`. A false negative
  rather than a false claim, which is the direction this project takes when it
  has to pick one.

### Changed

- **`Observation.control_status` is the run control's status again, and the
  field 3.17.0 gave that name is `after_status`.** Two controls needed two
  names: the payload-free control a verdict is differenced against, whose body
  and channels the Observation already carried, and the one sent immediately
  after a probe that timed out. A differential across several probes has to ask
  `payload_refused` itself -- the engine's own check runs once, against the
  probe a verdict is anchored to -- and a form whose malformed half alone was
  refused is a filter rather than a parser.

## [3.17.0] — 2026-11-15

### Fixed

- **A timeout the payload-free control did not share was reported as
  `error`.** `VERDICT_MEANING` spells `error` out as "nothing reached the
  target, so nothing was tested", and a request that hung because the injected
  command hung did reach it. Every results-based method collapsed that case:
  `_confirm_computed` answered `error` on `status is None` and asked nothing
  further.

  A probe that spends its whole request timeout is now asked about. One
  payload-free control goes out immediately after it, and where that control
  answers promptly the hang is attributable to the payload rather than to
  reachability: `needs-review`, with both timings in the evidence line and
  `--methods time` named as the step that turns it into a measured
  `timing-sink` or rules it out. `reflected`, `eval` and `argv` declare it in
  `also_reports`, since the oracle they share is where it is decided.

  Three guards hold it to that, and they are the point rather than the
  trimming. The control is sent *after* the probe, not read off the run's own
  control, which is minutes old by then -- a target that fell over in between
  would otherwise make every probe read as a signal. A control that was slow
  too, or that did not arrive either, keeps the verdict at `error`. And a
  failure that was never a timeout is told apart by the clock rather than by
  matching the exception text: a timeout spends its whole budget where a
  refused connection comes back in milliseconds, both arrive as
  `status is None`, and a list of exception spellings would be the
  hand-written list this tool keeps learning not to keep.

  One extra request per timed-out probe, spent only on those and only for a
  method whose oracle reads the answer, charged to `delivered_probes` and gated
  on `--max-payloads` exactly as the evasion retry is. That restriction is not
  an optimisation: `write`'s injection point is the file's *content*, so a
  payload-free request through its delivery is a write, and sent before the
  read-back it overwrote the file the probe had just stored -- `executed`
  became `negative` on an executable upload directory, with the read-back
  serving the canary. The probe's own evidence is now read before anything
  further touches the target, which is the rule `file`'s oracle already states
  one layer up.

  The guard that pinned `needs-review` to one reporter was widened for this,
  deliberately and in the direction it allows. What 3.0.0 established is that a
  *settled measurement* must not be reported as a candidate -- it took
  `timing-sink`, `file-write` and `evaluation-sink` out for that reason -- and a
  hang `--methods time` has still to settle is a candidate in exactly the sense
  `deser`'s fingerprint is. The set is pinned as tightly as before, the reason
  is now in the test's own words, and an assertion was added rather than
  loosened: `needs-review` is nobody's ceiling.

- **`Observation.baseline` was declared, documented and never written.** It had
  been the field a delay is differenced against for four releases while the
  engine discarded the control's elapsed time, so any oracle reading it read
  `0.0`. `time` was unaffected -- it samples its own baseline locally and
  medians it -- which is exactly why nothing caught it: the one method the
  field was named for does not use it. It now carries the contemporaneous
  control's elapsed, beside a new `control_status`, and `timed_out` says
  whether the probe spent its timeout.

- **A write that landed while its own request hung was reported as `error`.**
  `file`, `write` and `include`'s write rung all read `status is None` before
  looking at the file they had already fetched back -- and that fetch fires
  whatever the injecting request answered, deliberately, so the token or the
  product was sitting in hand. The read-back is consulted first now, which is
  the rule `_refusal` states one door along: a 4xx does not unmake what the run
  observed, and neither does a delivery that failed. `error` is for a run with
  nothing to go on. A confirmation reached this way says in its evidence line
  that the request never answered and the read-back is the whole of it.

## [3.16.0] — 2026-11-15

### Added

- **A refused request whose effect landed anyway says so.** A probe answered
  4xx where the payload-free control got through, confirming a finding on a
  channel other than that response — the read-back fetch, the listener, the
  observed endpoint — is a separately actionable fact: whatever refused the
  request is applied after the effect, or outside its transaction. Every input
  to that statement was already in hand, and none of it was reported. The run
  prints one block for it, and `--detect-json` carries `refused_but_landed`
  with the status on each affected probe.

  The block sits outside the "nothing was confirmed" branch that every other
  refusal line lives in, which is where this had been invisible: the one run
  worth saying it about is the run that confirmed something.

  It is a property of a finding and not a verdict. No tier is added, no verdict
  changes, and nothing new earns `executed`. What holds the claim to what was
  observed is the third of its three conditions — the evidence has to come from
  somewhere other than the refused response. An application answering 4xx from
  its own error path with the computed value in its body keeps its finding, as
  it already did, and gets no line about a refusal, because there may be no
  filter there to say anything about. Which method reads which channel is
  declared on the method, with a per-shape override for the two that read both:
  `deser`'s gadget against its shape differential, and `include`'s write rung
  against its read rungs.

### Fixed

- **`oob`, `lookup` and `deser` findings carried no HTTP status.** The
  per-probe branch of the aggregate path wrote a literal `None` into every row
  while the status sat in the dict the refusal check one line above reads from,
  so neither the text report nor `--detect-json` showed a status for the three
  methods that confirm from the listener. The row carries the probe's own
  status now, and a consumer that pinned `null` there will find an integer. It
  is also what made "refused, and the effect landed anyway" unanswerable on
  exactly the path where the clearest case of it lives: these three confirm out
  of band, so a probe a filter refused can still be the one that called back.

## [3.15.0] — 2026-11-08

Four fixes from running 3.14.0 against a real target on a real terminal, which
is where all four of these were invisible from a test suite.

### Added

- **A run states its own verdict, on the last line it prints.**

  ```
  [detect] VERDICT: negative -- the probes reached the target and found nothing
  ```

  `overall_detection_verdict` had been computed for `--detect-json`, for the
  per-point marker and for one advice condition, and never said out loud. A run
  ended on a paragraph of suggestions, so an operator reading a terminal could
  not find what it had decided. The advice still comes first because it is long;
  the answer comes last because it is the answer. Each verdict carries the
  one-clause gloss the README's table makes, and a test holds every verdict the
  engine emits to having one.

### Fixed

- **Colour could not render on a Windows console.** A console with
  `ENABLE_VIRTUAL_TERMINAL_PROCESSING` unset prints escape sequences instead of
  acting on them, so 3.14.0 would have put `<-[1;33m` in front of every verdict
  on an older console host -- worse than the plain output it replaced. RCEKit
  turns the bit on for its own stdout before writing any sequence, through
  `ctypes` rather than a dependency, and where that fails colour stays off
  instead of producing garbage. Nothing changes off Windows, and nothing
  changes on a Windows Terminal or current `conhost`, which set the bit
  themselves. `--color always` still tries to enable it -- forcing colour onto
  a console that was never asked is how an override turns into a screenful of
  escapes -- it just declines to be refused by the answer.

- **`[!]` notices were documented as bold and were not.** 3.14.0 shipped
  `bold()`, said so in its changelog, and never called it from anywhere. The
  function had a test and its *use* did not, so the claim and the code
  disagreed for a release. All 57 notices print through a `warn()` helper now,
  and the test is on a real run's output rather than on the function.

- **A clean run rendered entirely grey.** `negative` was deliberately left
  uncoloured so that nothing would read as "safe" -- but it is the commonest
  outcome, and with nothing painted the summary line was indistinguishable from
  the configuration echo above it. The rule that mattered was narrower than
  "no colour": nothing is green. `negative` takes a neutral cyan now, and the
  no-green test is unchanged.

- **The configuration echo still scanned as findings.** 3.13.0 gave it a
  heading, which was not enough: the lines under it still wore `[detect]`, the
  tag the findings wear. The run's own settings are tagged **`[config]`** now --
  `sink shell`, `sink shapes`, the five shape descriptions and `methods` -- and
  a test asserts no configuration line is tagged `[detect]`. The separate
  heading is gone, because the tag carries it.

## [3.14.0] — 2026-11-07

### Added

- **A progress line, for the minutes a run used to spend in silence.** One
  self-erasing line on stderr with the elapsed time, the method, the carrier and
  the probe count against the pre-flight's own estimate:

  ```
  [detect]  04:12  reflected  unix/raw  412/~2883 probes
  ```

  A detection run against a single parameter sends hundreds to thousands of
  requests and printed nothing while it did -- measured at 13m12s for three
  methods against a local target, silent from the configuration block to the
  findings. The documented runs in this repository are 1154 and 2883 probes.

  `--progress auto` draws it only where stderr is a terminal, so a captured
  stderr gets no carriage returns; `plain` writes an ordinary line every 25
  probes for a CI log; `none` turns it off, as does `--quiet`. Redraws are
  rate-limited and the line is clamped to the terminal's width, because a line
  that wraps cannot be erased by one carriage return.

  The OOB listener erases it before printing a `[HIT]`, from its own thread: a
  hit is evidence and must not land in the middle of a line the main thread is
  drawing.

- **Colour, and the palette is a statement about the tier rule.** Hue encodes
  the tier and nothing else; weight carries how much a non-finding line matters,
  so `[!]` is bold and has no colour of its own. `executed` is bold red, the
  proven-but-not-execution tiers share yellow, and the run-level failures
  (`error`, `blocked`, `nothing-tested`, `inconclusive`) take bold yellow so a
  run that tested nothing cannot look like the `negative` it is not.

  **`negative` is uncoloured and there is no green in the palette at all.**
  Green reads as "nothing here", and `negative` does not mean that -- it means
  the probes reached the target. A test asserts the absence of green, because it
  is a property of the tier rule and not of the styling.

  On when stdout is a terminal with `NO_COLOR` unset and `TERM` not `dumb`;
  `--color never` / `always` override, `FORCE_COLOR` forces. A redirected report
  carries no escape sequences without anyone passing a flag, and colour can
  never reach `--detect-json` or the `-o` exports under any setting -- a test
  runs with `--color always` and asserts the JSON is free of them.

  Colour is applied only to labels RCEKit generated: a section heading, a
  verdict name, a marker. Never to a payload, a detail or a point label, all of
  which 3.12.2 escapes precisely because the target chooses them -- wrapping
  attacker-chosen bytes in an escape sequence would hand back the control codes
  that escaping took away.

  No verdict, tier or output schema changed.

## [3.13.0] — 2026-11-07

### Added

- **A banner, and it is two lines.** `RCEKit <version>` and the tier rule, on
  **stderr**, before anything else a run prints. On stderr because stdout is the
  report and has been read out of pipes and redirects since before the banner
  existed; a test asserts stdout is byte-identical with the banner and with
  `--quiet`, which is the whole reason it could be added without changing a
  published surface. Two lines because the screen belongs to the findings -- the
  figlet an operator scrolls past twice in a demo costs more than it gives. The
  second line is the README's own sentence rather than a paraphrase, and a test
  holds the two together, because a banner that states the tier rule in
  different words is a third copy of the rule to keep in sync.

- **`-q` / `--quiet`** suppresses the banner. It does not quieten the report:
  there is no flag for that, because a run with no report is a run with no
  purpose.

### Changed

- **A redirected run printed nothing at all until it exited.** Python
  block-buffers stdout when it is not a terminal and nothing in this module
  flushed, so a run piped into `tee`, captured by `script`, or watched in CI was
  silent for its whole duration. Measured against a target that accepts and
  never answers: the first line arrived after **50.2s**, and arrives after
  **0.2s** now. An operator watching a silent pipe cannot tell a working run
  from a hung one, which is the same failure the missing progress indicator
  causes and the cheaper half of it. stdout is line-buffered from `main` now --
  one call, rather than a `flush=True` on each of a hundred-odd prints that
  somebody has to remember at the next one.

- **The run's own configuration no longer reads as findings.** `sink shell`,
  `sink shapes` and the five shape descriptions under them were seven
  `[detect]` lines printed at exactly the weight of an `EXECUTED` row -- in a
  real run the finding was the seventh of them, indistinguishable from the line
  explaining what `env` means. They sit under a `[detect] run configuration:`
  heading now. Deliberately still on stdout and still `[detect]`: moving them
  would break every consumer and every documented transcript for a cosmetic
  gain, which is not the trade this was worth.

- **RCEKit's log records go to stderr instead of stdout.** A log record is not
  part of the report, and on stdout it was duplicating one: a generate run
  printed `INFO - Successfully generated 3 payloads to ...` and then
  `Generated 3 payloads to ... in detection mode` -- one fact, twice, in two
  formats, with a timestamp in front of the copy nobody asked for.

  No verdict, tier or output schema changed. `--detect-json` and the `-o`
  exports are byte-identical.

## [3.12.2] — 2026-11-07

### Fixed

- **A target could write escape sequences into the operator's terminal and
  forge a confirmation.** `terminal_safe` has escaped control characters on the
  `[HIT]` line since the OOB listener landed, for the reason its docstring
  states plainly: a callback's host and path are chosen by the *target*, and an
  ESC byte printed raw lets that target colour, erase and rewrite lines in the
  operator's own terminal. The report's own rows never got the same treatment,
  and one of their fields comes off the wire.

  When a probe never arrives, the delivery error becomes the observation body.
  `_fire_channels` catches `urllib.error.HTTPError` separately and sends
  everything else to a generic handler whose body is `str(exc)`.
  `http.client.BadStatusLine` is not an `HTTPError`, so a reply that is not a
  valid status line at all lands in that handler carrying the server's raw
  bytes. Those became the `error` verdict's detail, and `[detect] ... NEVER
  REACHED THE TARGET` printed it verbatim.

  Measured rather than reasoned about: a socket server answering with an
  erase-line sequence followed by a forged `EXECUTED` row wiped the line
  reporting that nothing had reached the target and printed a confirmation in
  its place, for a run that tested nothing. The tier rule is the claim this
  project rests on, and the shape of this bug was that claim being forged by
  the target it is supposed to describe.

  Every report row now renders through `display_result`, which escapes each
  string field of a result. One function rather than `terminal_safe` at
  fifteen interpolations across the `[detect]`, `[verify]` and `[verify-chain]`
  reports, because a guard applied at fourteen of them is not a guard -- and
  `detail` is the one that was left out. Display only: the result dict,
  `--detect-json` and the written reports keep the bytes verbatim, exactly as
  the OOB hit log does. What arrived stays visible, escaped, so the operator
  can see that something tried this.

  The same pass closed a legibility bug with the same cause. The `newline` sink
  shape is a real separator, so an ordinary run builds payloads containing a
  literal newline, and the `[detect]` report printed them raw -- splitting the
  EXECUTED row across two lines and leaving its own
  `[method/environment/context]` prefix on the line above, in the section an
  operator reads first. `[verify-chain]` had been printing `repr()` and was
  unaffected; all three reports render the same way now.

  Three tests, because each catches a different way the fix could come undone:
  `display_result` itself, an end-to-end run against a socket server that
  replies with a malformed status line, and an `ast` walk asserting that no
  f-string in `main` builds a report row from a result field without passing it
  through `display_result`. The last is scoped to f-strings rather than to
  `print` calls on purpose -- the EXECUTED row builds its ` at <point>` fragment
  into a local one statement above the `print`, and a check that looked only
  inside the call missed the field naming the injection point.

  Version 3.12.1 -> 3.12.2. PATCH: a vulnerability fixed, no capability added
  or changed, and no output schema touched.

## [3.12.1] — 2026-10-31

### Fixed

- **RCEKit died mid-report on a Windows console, and leaked its own path doing
  it.** Python encodes stdout with the locale's codec, cp1252 on a stock
  Windows install, and raises `UnicodeEncodeError` on anything that codec has
  no byte for. Three strings carried `U+2192`: the non-execution section
  closing in the `[detect]` report, the same line in `[verify-chain]`, and
  `time`'s own evidence summary -- which is not only printed but becomes the
  `timing-sink` verdict's detail, so it reaches `--detect-json` and the written
  reports too.

  The shape of the failure was the worst available. The findings above the
  closing line had already been printed, so the run looked like it crashed
  while its verdicts scrolled past, the exit status was 1 from an unhandled
  exception, and the traceback carried the module's absolute path -- which the
  strict posture for this project's own product code forbids.

  Any run reporting `timing-sink`, `file-read`, `file-write`,
  `evaluation-sink`, `deserialization-sink`, `lookup-sink` or `needs-review`
  reached it, as did any redirected pipe under a non-UTF-8 locale. CI runs on
  Linux under UTF-8, so it had never seen it; the unit suite surfaced it only
  through a subprocess test, and named an assertion about a missing message
  rather than the encoder.

  Those three are ASCII now, and a test walks `rcekit.py`'s string literals and
  refuses any character cp1252 cannot encode, with one justified exception for
  the byte-order mark `strip_bom` has to *recognise*. `main` also sets
  `errors="replace"` on its own streams, because a guard that holds only while
  someone remembers it is not a guard: a character that slips past prints as
  `?` and the report finishes. A report one character wrong is worth having; a
  traceback in place of a report is not. The streams are not switched to UTF-8,
  which would trade a visible `?` for mojibake throughout on the console the
  operator is actually reading.

### Documentation

- **Quick start had no scenario for either sink that is not a shell.** `argv`
  (3.7.0) and `include` (3.12.0) both reach `executed`, and both appeared only
  inside one sentence of the widest-run scenario. The reason is structural and
  now said out loud: scenarios 1-4 ask *what can you observe*, which is what
  decides the oracle, and neither of those methods answers anything on that
  axis -- both sinks return output and neither runs a command. So there is a
  fifth scenario asking what the sink **is**, with a worked command for each,
  and the section says which question each scenario answers.

- **The field guide offered ten of eleven methods, and its contents list
  nineteen of twenty-one sections.** `include` had no row in the method-choice
  table and no section; the `argv` section had been missing from the contents
  list since 3.7.0. `docs/guide.md` now has both, and the drift was possible
  because that table and that list were the ones in this repository no test
  read -- the same hole the comparison table had when it named seven of nine
  methods for two releases. Three new test classes close it: the guide's
  method-choice table is pinned to `DETECTION_METHODS` in both directions, and
  every page carrying a contents list has it checked against its own sections,
  by anchor rather than by label, since `docs/reference.md` shortens four
  entries on purpose.

- **Both lists of environments were wrong, in opposite directions, and neither
  was checked.** The README named eleven and left out `powershell`, `sql` and
  `kubernetes`; `docs/reference.md` named fourteen, left out `powershell`, and
  mentioned `sql` only in the prose underneath. The real answer is sixteen and
  **not the same set in both modes** -- `powershell` and `sql` have detection
  probes and no exploitation payloads, `graphql` and `mongodb` the reverse --
  which is worth knowing before pinning one, because a name with nothing behind
  it for the mode you are running narrows the run to nothing. The reference
  carries that as a table with a test behind it, read by generating records
  rather than by reading corpus keys: `postgres` is a key inside a payload
  category and emits nothing, so naming it would have replaced an incomplete
  claim with a wrong one. The README's twelve lines enumerating seven flags'
  value sets are a pointer to those tested lists instead.

- **`CONTRIBUTING.md` never mentioned `tools/embed_corpus.py`.** Someone
  following it alone would edit `templates/payloads.json`, not regenerate the
  copy inside the module, and meet a red suite complaining about drift with the
  fix documented only in the README.

## [3.12.0] — 2026-10-31

### Added

- **`include` reaches execution, and not by the route the roadmap expected.**
  The obvious one is a wrapper carrying code -- `data://`, `php://input` -- and
  both need `allow_url_include`, which PHP has defaulted off since 5.2. The
  target said so in its own words when 3.11.0 measured it:
  `data:// wrapper is disabled in the server configuration by
  allow_url_include=0`.

  What works on a default build is to make the sink include a script that
  *writes*, and hand that script its arguments through the request. PEAR's
  `pearcmd.php` is present in the official PHP images, `register_argc_argv`
  turns the query string into its argv, and `config-create` writes its output
  to a path those arguments name -- so the computed one-liner goes in the
  output. `--include-write-url` names where that file is served, and without it
  `include` proves reads only, because there is no proof to be had.

  Two things about the shape were measured rather than reasoned. The payload is
  the **whole query string**, not one parameter's value: the script's arguments
  have to sit outside the parameter carrying the traversal, which is why the
  wrapper writes that parameter's name itself (`--include-write-param`, default
  `lang`) and why the payload needs `--verify-url-location raw` to reach the
  wire with its `&` intact. And the proof is the **second** request: the write
  answers 200 whether or not anything was interpreted.

  So the ladder has three outcomes and they are three different findings. The
  product in the fetched file is `executed`. The source form coming back
  verbatim is `file-write` -- the file is on the target and nothing interpreted
  it, the distinction `write` has drawn since 2.31.0. Neither is `negative`.
  The read rungs are untouched and still report `file-read`.

  `include`'s ceiling is now `executed` with `file-read` and `file-write` below
  it, and its `question` deliberately stays `file-read`. A run stops asking a
  question once it is answered, so `execution` there would skip this method on
  any target where execution was already proven -- discarding a file read with
  its own remediation. The tier says how strong an answer the method can reach
  and the question says what it asks; they are different axes and this is the
  method where that matters.

  Bench case `thinkphp-lang-include-execute` on ThinkPHP 6.0.12: `executed`
  against the real build in 2.6s from a cold start, the fetch returning
  11688702 for 6022*1941 with the source form absent.

### Changed

- **A verdict's tier now comes from the probe shape, not only the method.**
  `Probe` carries an optional `tier` for the shapes that reach less than their
  method can, and the per-probe result assembly reads it before falling back
  to the method's ceiling. This is what keeps 3.11.0's observed-channel fix
  true now that `include`'s ceiling is `executed`: the second-order channel
  awards the tier carried in the result, so carrying the method's ceiling
  there would report a second-order *file read* as execution. The guard
  written for that fix caught it, and `docs/reference.md` now states the rule
  as per-shape rather than per-method.

  **The control was chosen by measurement.** The obvious one -- `--methods
  reflected` on the same URL -- is wrong: measured, it sends 37 probes and 32
  come back `error`, because a shell payload sent raw into a query string breaks
  the request before it arrives, and a control whose probes mostly never reach
  the target says nothing about false confirmation. So the control is a tier
  ceiling instead: the same build, the same rung, the same probes, with no
  `--include-write-url`. Measured, 16 probes reach the target and all 16 are
  `negative`. The execution verdict comes from reading the written file back,
  and without somewhere to read it from this method does not reach `executed`
  on a target where it otherwise does.

### Fixed

- **Every traversal depth now writes its own file and computes its own
  product.** They shared one filename and one product per wrapper, so they also
  shared one read-back URL -- and a depth whose own include *failed* fetched
  the file an earlier depth had written and reported it as its own execution.
  Measured: depth 5, with `Failed opening` in its own response body, returned
  `executed` carrying depth 3's product. The run's verdict about the target
  stayed right, because the file only exists if some depth did execute; what
  was wrong is the map of which shapes the sink accepts, which is what
  `--confirm-depth every` promises and what each finding prints as its carrier.
  Nor did it need that flag: the early stop fires only on `executed`, so a
  depth reaching `file-write` left the carrier running and the next one read
  the same verbatim file. The same class as the `expr` shape 3.0.1 retired from
  `reflected` -- a shape naming something it had not proved.

- **`include` missed execution on a sink that opens the path as given.** The
  PEAR traversal named `usr/local/lib/php/pearcmd` with no extension, which is
  right for a framework loader that appends `.php` itself -- ThinkPHP's
  language loader includes `$file . '.php'` -- and wrong for a bare
  `include $_GET['file'];`, where PHP appends nothing and the file is never
  found. Measured on `vulhub/php:7.1.3-apache`, a build whose PEAR script is
  present and whose `register_argc_argv` is on: the extensionless form answered
  200 on the write, created no file, read back 404 and reported a clean
  `negative` on a sink RCEKit reaches. The corpus now declares both shapes;
  which one works is a property of the sink, so both are sent and at most one
  confirms. New bench case `php-inclusion-include-execute`: `executed` in 2.0s
  from a cold start, against the same build whose read case reports
  `file-read`.

  That case's own notes said execution was out of reach here and the only
  remaining route was two-step log poisoning. It was right about
  `allow_url_include` and wrong about the conclusion, and the correction is in
  this change too: a script already on disk that *writes* gets code past that
  setting in one step.

### Not built, deliberately

- **Windows and PowerShell parity**, the other half of this phase, is blocked on
  a target rather than on design. Measured: none of vulhub's 332 environments
  uses a Windows base image, and this machine's Docker daemon is
  `linux/x86_64`, which cannot run Windows containers at all. PowerShell
  exploitation payloads and `cmd.exe` break-out contexts could be written, and
  nothing could prove them -- and `docs/generation.md` advertises that every
  generated payload runs, so shipping an unmeasured category would weaken a
  stated property rather than extend coverage. It waits for a target.

## [3.11.0] — 2026-10-31

### Added

- **A sink that opens a path the request names had no method, and the tier it
  earns is not execution.** `--methods include` confirms that the target read a
  file RCEKit chose, and reports it as a new verdict, `file-read` — the mirror
  of `file-write`, which `write` has reported since 2.31.0 for a file served
  but not interpreted.

  The ceiling is structural rather than cautious, and it is the whole of what
  this method had to get right. Every method here that proves execution rests
  on a value the target **computed** from operands random to that probe,
  because that is the one thing reflection cannot produce. A file read has no
  such value: RCEKit does not know what is in the target's files, so its
  evidence can only be content recognised in advance. A static signature
  differenced against a payload-free control is exactly the evidence 3.8.0
  demoted the chain's in-band verdict for, and the reasoning does not change
  because the subject did. So `file-read` is where this stops, and there is no
  path upward from it.

  **The signature has to be the file's content, not the path.** Measured
  against vulhub `php/inclusion`, whose sink is `include $_GET['file'];`: when
  the path cannot be opened, PHP echoes it back inside its own warning, twice.
  An oracle asking "did my string come back" confirms on every probe there,
  against a target that read nothing. So the path travels as the probe's
  *forbidden* literal — its presence says the sink reflected the request — and
  only the content signature decides the verdict. A response carrying both is
  still a read, and the finding says the target also echoes the path.

  **Traversal depth is swept, not configured.** Which depth works is a property
  of the sink's own directory, not of the target: the same build answered an
  absolute `/proc/version` and a relative `../../../proc/version` alike, and
  measured, depths 1 and 2 failed while 3 through 8 confirmed, because the sink
  runs from `/var/www/html`. A sink that strips a leading separator answers only
  the relative form, so both go out.

  **The default read target is chosen for what it does not return.** Proving a
  read needs content predictable enough to recognise and absent from the
  control; it does not need the target's secrets on the operator's screen. So
  `/proc/version` is the default, and `/etc/passwd` sits one safety rung up —
  the way the corpus already gates credential-adjacent payloads — which means a
  default run proves the read with a kernel build string and account names come
  back only for an operator who asked for them.

  The wrappers and the readable files live in the corpus
  (`include_wrappers`, `include_read_targets`), which is the seam the bridges,
  the eval carriers and `argv_primitives` already use: a wrapper or a
  recognisable file can be added without touching Python. `php://filter`
  needed no oracle of its own — the evidence search already peels base64 runs
  of 16 characters or more, and a file's worth of base64 is far past that, so
  the same signature is found inside the encoded blob.

  `include` declares its own `question` rather than leaving the default. A run
  stops asking a question once it is answered, so `execution` would have made
  this method skipped on any target where execution was already proven —
  discarding a finding with its own remediation, which is the mistake `lookup`
  declares a question to avoid.

  Bench case `php-inclusion-file-read`: `file-read` against the real build,
  with a `class-attribution` control. The control is the target's own property
  rather than a contrivance — including a file executes no command, so
  `--methods reflected` at `--probe-depth full` sends 19 probes and reports
  `negative` on all 19 against the same URL. That is what earns `include` its
  own name.

- **`--include-wrappers`** narrows which inclusion wrappers go out. It defaults
  to everything, unlike `--argv-binary`, because a wrapper names a path rather
  than a program-specific option, so there is nothing target-specific to know
  first. An unknown name is refused rather than narrowing the run to nothing
  and calling the result clean.

### Changed

- **The observed channel now awards the method's own tier instead of
  `executed`.** `_observe_match` gave execution to whatever reached it, which
  was true while every method that could reach it proved execution.
  `_observable` admits a result whose expected value is absent from the payload,
  and that was a proxy for "only execution produces this" -- correct for the
  computed-value methods, and correct for `file` and `oob`, whose tokens sit in
  the payload and are excluded by it.

  `include` is the first method where the proxy and the property come apart. A
  file's content signature is in no payload, so the rule admits it, and it is
  not computed either, so a page that merely renders the file produces it with
  nothing executed. Measured against a sink that only queued a read and an
  observed endpoint that rendered the file: second-order **execution** was
  reported against a target that executed nothing.

  The tier travels with the method now. `reflected` and `eval` still reach
  `executed` on the observed channel -- pinned by a test, because a fix that
  stopped the false claim by dropping the true one would pass a test written
  only for the first -- and `include` reaches `file-read` there. The observed
  channel changes *where* evidence appeared, never *what* it proves.
  `observe_status` in `--detect-json` carries the awarded tier for the same
  reason.

- **Every Windows dialect reads the Windows read targets.** `powershell` is a
  shell dialect, not a filesystem. The traversal builder treated both members
  of `WINDOWS_PATH_SINK_ENVS` alike from the start and the target lookup did
  not, so `--sink-env powershell` found no target, built no probe and reported
  that nothing was tested -- against paths that were entirely right for it.

### Not built, deliberately

- **Execution from an inclusion sink.** The route is a wrapper carrying code —
  `data://`, `php://input` — and both need `allow_url_include`, which PHP has
  defaulted off since 5.2. The target said so in its own words:
  `data:// wrapper is disabled in the server configuration by
  allow_url_include=0`, and `php://input` failed the same way. The route that
  works on a released build is two-step — poison a log or a session file, then
  include it — which is a chain, and a chain became a delivery the engine
  drives only in 3.9.0. Shipping an execution path with no case to exercise it
  is a claim the bench cannot reproduce, which this project treats as worse
  than a missing feature, so it waits for the case rather than for the code.

- **A phpMyAdmin case.** `phpmyadmin/CVE-2018-12613` was the first choice —
  released software, a documented advisory, and an inclusion sink reachable
  without authentication. Its images cannot be fetched: `vulhub/phpmyadmin:4.8.1`
  and `mysql:5.5` both answer 403 from the registry's blob store on every
  attempt, 13 apiece, while `hello-world` and `vulhub/php:7.1.3-apache` pull
  normally. That is not a transfer that retrying fixes, so the row names a
  target that demonstrates the class instead, and its `Advisory` column says so
  with a dash.

## [3.10.0] — 2026-10-30

### Added

- **`--observe-trigger`, because second-order detection has three acts and the
  engine had two.** Inject then read is enough for a payload the target renders
  on its own next page load. It is not enough for one waiting to be run: a queue
  a worker drains, a report generated on demand, a cache rebuilt by an admin
  action, a "run now" button. There the observed page never changes, because the
  work never happens — so polling it reads a page that will not move, and the
  run reports `negative` about a sink that would execute the moment anything
  asked it to.

  Measured against a target that queues the value on `POST /store`, executes it
  only when `/run` is asked, and renders the output on `/out`: the same probes
  report `negative=19` without the trigger and `executed=19` with it, on the
  observed channel with the same differential as any other second-order finding.
  `--observe-trigger-request` takes a captured request instead, for a trigger
  behind the same session as the page that shows the result.

  Four properties, each of which is a decision rather than a default:

  - **Fired before every observed read** — once per probe, once per poll, once
    for the control. Per poll alone is not enough and per probe is the expensive
    half: where the store keeps a single value, triggering only at the end of
    the batch runs whatever the last probe left behind and never tests the rest.
    Measured on an overwriting target, the last stored shape was the Shellshock
    one, which needs a CGI environment sink, so an exploitable sink reported
    `negative` for all 19. The pre-flight names each component of the count,
    because this fires more often than anything else RCEKit sends and that
    number is the operator's to judge rather than the tool's to hide.
  - **The control is triggered too**, so the control and every later read differ
    in the payload and in nothing else — the discipline the chain control
    follows by being a whole chain run. Without it, anything the trigger itself
    renders would be in the reads and absent from the control.
  - **Its own response is never read for evidence.** The trigger is fired to
    cause work; reading what it returns would be a second oracle with no control
    behind it. A test points the trigger at an endpoint that echoes the payload
    and the observed channel at one that does not: nothing is confirmed.
  - **It requires `--observe-url`.** Alone it would send a request and measure
    nothing, which is a run that tests nothing while looking busy, so the run
    refuses it by name.

## [3.9.0] — 2026-10-30

### Added

- **A chain is now a delivery the detection engine drives, so a sink behind a
  login is reachable by the oracles that can prove execution.** There were two
  engines. `--verify-chain` carried the session machinery — login, CSRF
  extraction, a payload in an upload's content, a trigger — and none of the
  oracles. `--methods` carried every oracle, the payload-free control, the
  budget, the safety rungs and the tier vocabulary, and could not hold a
  session. So the sinks that most needed proof were reachable only by the path
  that cannot reach `executed` at all.

  `--verify-chain --methods reflected,eval` now runs the engine through the
  chain's steps. Measured against a two-step target whose `/run` is guarded by a
  token `/session` hands out — a single request reaches no payload there, it
  answers 403 — the run reports `executed` with the ordinary evidence line: *a
  value computed from random operands, absent from the payload-free control*.
  The same probes against a target that returns the value instead of running it
  report `negative` for all 19.

  Nothing about the oracles changed to gain this, which is the point. A chain is
  a different **transport**, not a different oracle, so the seam is one method:
  every delivery hands back `(status, body, channels, elapsed)` and no detection
  method knows how many requests produced it.

- **`--verify-chain` without `--methods` is unchanged**, additively, exactly as
  `--methods` was introduced for `--verify-url`. The legacy oracle and its
  `needs-review` ceiling stay; the closing notice now names `--methods` as where
  a stronger tier comes from, since it is no longer true that the engine cannot
  run here.

### Changed

- **The nine delivery parameters threaded through `run_detection` and
  `_escalate` are now one object.** That threading was not merely verbose: 3.1.1
  found that inserting one of them where it belonged by meaning moved two
  positional slots and raised `TypeError` for a positional caller. A bundle
  cannot have that defect, and `SingleRequestDelivery` is the same requests in
  the same order, so every existing caller is untouched.

- **A chain step that never answers is an `error`, not a `negative`.** The
  legacy path put the exception's text in the response body and had no status at
  all, which for a value oracle reads as "reached the target, found nothing" —
  a target that could not be reached reported as one with nothing to find. The
  step runner now distinguishes a 4xx or 5xx, whose body is read like any
  other, from a request that never completed, which yields no channels and so
  reports `error` through every oracle.

  **Any** failed step, not only the confirm one, and that distinction is the
  whole of a chain being several requests. A chain fails in places the confirm
  step cannot see: an injected step that never connected leaves the confirm step
  answering perfectly well about a payload it never received. Measured against
  an unreachable injection step followed by a reachable confirm step, reading
  only the confirm status reported `negative` — the false clean this project is
  built to refuse, reached through the code written to refuse it. Failed steps
  are now collected by name and the detail says which, because "something in the
  chain broke" is not something an operator can act on.

- **The pre-flight counts chain steps.** A chain run is one probe and several
  requests, and the plan line counts payloads — so without this the traffic was
  understated by the length of the chain, for the operator who has least room to
  be surprised by it. `--max-payloads` is deliberately **not** converted to
  requests: it stays a payload allowance so a run is never stopped between a
  chain's login and its trigger, abandoning a payload and leaving target state
  the run cannot describe.

- **`--methods time` and `--methods boolean` are refused by name on a chain**,
  the way every held-back method is refused rather than dropped. Both read the
  shape of a response *series*: `time` fits a regression to response time, and a
  chain's own setup steps move the server's timing in ways the drift term was
  never fitted against; `boolean` compares response shape across a shuffled
  series and needs its anchors to hold still, which a fresh session per probe
  denies by construction. The delivery reports only the injected step's elapsed,
  which is the honest number and still not one measured through a chain —
  lifting either refusal changes what a detection method reports, and that is
  not settleable on a fixture.

- **A fresh session per probe**, which is the expensive choice. Sharing one
  would cost a single login instead of one per probe and would let a probe's own
  state reach the next, which is the thing the payload-free control exists to
  rule out. The cost is stated rather than quietly avoided.

- **`--verify-chain` with `--verify-url` or `-r` is refused**, and so is a chain
  whose steps carry no `FUZZ`. Two ways to name one target is an ambiguity, and
  a chain with no marker would have sent its steps and tested nothing.

### Removed

- **The 3.8.0 warning that `--methods` is not applied on the chain path.** It
  was true when it was written and is not now, and the condition that printed it
  sits inside a block reached only when `--methods` is absent — so it had become
  unreachable as well as wrong. A test asserting it was the thing that caught
  this.

## [3.8.0] — 2026-10-30

### Changed

- **`--verify-chain`'s in-band verdict was `executed` on evidence the tier rule
  forbids, and is now `needs-review`.** The oracle there is `record.match`, a
  *static* signature from `_COMMAND_SIGNATURES` — `uname` is matched by the word
  `Linux` appearing, `cat /etc/passwd` by a `root:` line, `id` by `uid=` — and
  this path runs the chain once, with the payload, so there is no payload-free
  control to difference it against.

  Both halves of what `executed` requires were therefore missing: the value is
  not one RCEKit generated at random for that probe, and nothing ruled out its
  having been in the response anyway. Measured against a local target that
  **executes nothing at all** — one fixed page containing `uid=0`, `root:x:0:0:`
  and the word `Linux` — the previous behaviour reported `executed=6` for six of
  six payloads. It now reports `needs-review=6`, with the reason on each row.

  The two tests that pin this are deliberately a pair: a genuinely vulnerable
  sink and that inert page reach the **same** verdict through this oracle. An
  oracle that cannot separate those two was never entitled to the tier reserved
  for execution. That the real sink now reports `needs-review` is the honest
  ceiling of this channel, not a regression in detection.

  A control was considered and rejected: it would rule out "it was already
  there" and not "the target computed it", so it would buy a doubled chain cost
  for a verdict that still could not be `executed`.

- **The out-of-band chain verdict is unchanged, and that is not an oversight.**
  A `{callback}` payload still reaches `executed` — configured by the chain
  profile's own `callback_host` and `listen_port`, which is the only place this
  path looks; `--oob-host` is read by the `--methods` engine and never by this
  one. Of the shipped corpus two payloads carry that marker, both `postgres`
  under `code_execution`, which is outside the default environment set. Its token
  is twelve
  characters minted for that payload and registered with the run's listener, so
  a callback carrying it is a value only the target could have learned by
  running what it was given — the tier rule's second clause, which needs no
  control for the same reason `--methods oob` needs none.

- **`--verify-chain` now says that `--methods` is not applied, before it sends
  anything.** This path never consulted the flag, so a run that accepted it in
  silence delivered the corpus oracle while the operator believed they had asked
  for a tiered one — and a clean result then read as though the methods had been
  tried. Not a refusal: the chain run is still worth making, and the operator can
  decide once they know. The run also closes by naming its own ceiling whether or
  not anything matched.

### Migration

A `--verify-chain` run that previously printed `EXECUTED` for an in-band match
now prints a `NEEDS-REVIEW candidate(s)` section instead, and `executed` on that
path is reachable only out of band. Nothing about the chain's delivery changed —
the same steps, substitutions and payloads go to the target — so a finding you
reported from a previous run is not retracted by this; it is reclassified as
something to confirm rather than something confirmed.

To confirm it, reproduce the sink through `--verify-url` / `-r` with `--methods`,
where the oracles that rest on a computed value and a payload-free control live.
The chain's own out-of-band channel is the other route, and it needs two things
named precisely: `callback_host` and `listen_port` in the **chain profile**
(`--oob-host` belongs to the `--methods` engine and is not read here), and a
payload carrying `{callback}` — of which the shipped corpus has two, both
`postgres` under `code_execution`, so `--environments postgres --categories
code_execution` or your own `--template-file` is required to generate one.

Exit status is unaffected: this path returned 0 regardless of outcome before and
still does.

## [3.7.1] — 2026-10-29

### Fixed

- **A byte-order mark on a JSON *response* cost it its leaf channels and its
  shape reading.** 3.1.2 stripped the mark everywhere RCEKit decides what a
  request body is. The response side was left alone, and the previous change
  documented that as a decision rather than an oversight — with what each half
  cost measured, because the obvious answer was wrong in both directions. This
  closes it, and that documentation is what made it safe to close.

  `json.loads` rejects a mark outright, so `_json_leaf_channels` returned
  nothing for a marked body and `response_shape` fell from its structural
  reading to the word-count fallback. Both now strip the mark through the same
  shared helpers the request side uses, and they had to move **together**: they
  are two readings of one body, and stripping in one and not the other makes
  them disagree about what a response *is* — the shape of the request-side bug,
  reached from the other direction.

  What the leaf half cost was mostly the precision of a channel name, since
  `response body` carries the whole document and the encoded-value search peels
  URL, HTML, `\uXXXX`, base64 and hex out of it. But a value whose JSON
  rendering uses an escape that peeling does not undo — `\/`, or a surrogate
  pair — was reachable *only* through the parsed leaf, and measured, it was
  found on no channel at all once the mark was there. That is a lost
  confirmation rather than a lost label, and it is recovered: measured again,
  `JSON field p` with the mark and without it.

  The shape half is the one that needed the wait. `response_shape` is
  `boolean`'s oracle input, so changing it changes what a detection method
  reports, which this project does not settle on a fixture — and `boolean` was
  the one method with no bench case. It has had one since 3.6.1, and
  `mongo-express-where-boolean` was run on this tree **before and after**: pass
  in 21.2s both times, `evaluation-sink` against `negative` both times. That is
  the no-regression evidence the change was blocked on. It does not exercise
  the fix, because mongo-express emits no mark; the behaviour change itself is
  shown by fixtures, and saying which evidence covers which half is the point.

  **The direction is toward fewer false positives.** The structural reading
  drops every scalar, so a request id or a timestamp cannot make two identical
  answers look different; the word-count fallback a marked body used to get
  cannot. A JSON API that emits a mark now gets the same guard every other JSON
  target gets. No tier changes and no new verdict.

  A mark is still not a licence to guess: a body that is not JSON once the mark
  is gone takes exactly the path it did before, which a test pins for plain text
  and for markup.

## [3.7.0] — 2026-10-29

### Added

- **`--methods argv`: argument injection into a program spawned with no shell.**
  This class was in the README's excluded list until now, and the reason it
  moved is the reason it is worth having. It is not a weaker case of command
  injection; it is the case where the application did the **correct** thing.
  GitList calls `escapeshellarg($query)` exactly as documented, so the value
  reaches `git grep -i --line-number <value> <branch>` as one argv element with
  no shell anywhere and every separator inert. What quoting cannot stop is that
  argument being read as an **option**, and `git`'s `--open-files-in-pager=`
  names a command git then runs. Measured against vulhub
  `gitlist/CVE-2018-1000533`: `--methods reflected` at `--probe-depth full`
  sends 37 probes and reports `negative` on all 37, while `--methods argv`
  reports `executed` on the same endpoint in one probe. A separator ladder
  cannot reach that sink by construction, not by bad luck.

  **The oracle did not change, and that is the point.** The option names a
  command, so the command is the same arithmetic core the results-based probes
  already build, and `_confirm_computed` differences it against the payload-free
  control exactly as it does for `reflected`. A new vector needed no new
  definition of proof, and `executed` still rests on the channels it rested on
  before.

  It is a **method rather than a carrier**, unlike the query-language bridges it
  otherwise resembles. A carrier would have printed this finding as
  `[reflected/...]`, which asserts a shell of that family ran the input; on an
  argv sink no shell ran it, a program parsed it and chose to run something
  else. Naming the wrong class is the error 3.0.1 removed a probe shape for.

  The catalogue lives in the corpus as `argv_primitives`, the seam the bridges
  and eval carriers already use, so an option shape can be added without
  touching Python. Two ship: `git --open-files-in-pager=` and
  `gs -sOutputFile=%pipe%`. Each is a **single argv element** —
  `-sOutputFile=x`, never `-s OutputFile=x` — because a sink that hands the
  value over as one argument is the shape that makes the class reachable, and a
  two-element option is inert there while looking like coverage. A test fails if
  one is added.

  An entry also has to be able to return the value **through the channel this
  method has**, and that is the harder bar. `ssh -oProxyCommand=` and
  `rsync --rsh=` were written, reviewed and cut for failing it: a ProxyCommand
  runs through a shell but its stdout *is* the SSH transport, and rsync does not
  use a shell at all — measured, `--rsh="echo RK$((111+222))RK"` yields
  `protocol version mismatch` and no computed value, where the same string
  through a shell yields it. Both options work; neither can hand the result
  back. They are the reason the catalogue's remaining notes state where each
  primitive's stdout goes.

  `--argv-binary` selects by primitive name or by the binary (`git`, `gs`),
  and refuses an unknown one rather than narrowing the run to
  nothing: a typo that selected no option at all would read exactly like a run
  that tried them and came back clean.

  **In-band only, deliberately.** A blind argv sink is real — an image converter
  spawned on an upload renders nothing — and reaching it means carrying an
  out-of-band core instead of an arithmetic one, which is a small change to this
  class and no change to its shape. It is left out because there is no target to
  prove it against, and a path shipped without a case that exercises it is a
  claim the bench cannot reproduce.

- **A bench case for it**, `gitlist-cve-2018-1000533-argv`, passing in 18.3s
  with the strongest control this harness can carry: the negative half is the
  target's **own security property** rather than a contrivance, since
  `escapeshellarg` is what makes `reflected` come back clean on a build that is
  genuinely exploitable.

  Three details of the probe were measured there rather than reasoned, and each
  is the difference between confirming and reporting a clean negative against a
  target that executes. The probe ends in `#`, not the `;` the published
  write-ups use: git appends the path it would have paged, so `;` leaves it as a
  bare command, git exits 255, and GitList's
  `catch (RuntimeException) { return false; }` throws the output away — the
  command runs and nothing comes back. The pager's output imitates git grep's
  own `tree:file:line:match` format, because whatever consumes that stdout is an
  application parsing git grep output, and a bare line reaches GitList and is
  dropped by its own regex. And the URL's branch segment has to be a pattern
  that matches file content, because once the query is consumed as an option the
  branch becomes git grep's pattern and the pager only opens when there is a
  file to page.

## [3.6.1] — 2026-10-27

### Fixed

- **A run narrowed to nothing printed the plan of a full sweep.**
  `sink_shape_plan` was written `selected = shapes or SINK_SHAPE_RUNGS`, so an
  **empty** tuple — every rung narrowed away — was read as the same thing as
  `None`, which means no selection was made. Those are opposite facts, and an
  empty tuple is falsy.

  Measured on 3.6.0 with `--sink-shape sq --sink-env windows` (cmd.exe has no
  quote-breakout rung, so the intersection is empty): the run sent 0 probes and
  the plan listed all 8 rungs under a `sink shapes:` header with nothing after
  the colon. The pre-flight plan is the one output an operator is told to read
  *instead of* inferring the run from the traffic, and it was the output that
  disagreed with it. The end-of-run half was already right — `sent 0 probes`,
  `NOTHING WAS TESTED`, exit non-zero.

  `None` now means the whole ladder and `()` means no rung, and the plan names
  the empty case rather than printing a blank header and nothing under it,
  because an empty list is the same quiet shrink by a different route:

  ```
  [detect] sink shapes: none
  [detect]   (no rung survives the narrowing, so none of the shell methods will build a probe -- this run will report NOTHING WAS TESTED)
  ```

  The run-wide half of that sentence is claimed only where it holds, which
  the first version of this got wrong. Four methods ride the ladder and
  five do not, so `--methods reflected,eval` with an empty ladder still
  sends `eval` probes -- measured as `sent 1 probes (1 result(s)):
  negative=1` and exit 0, under a plan that had just predicted `NOTHING
  WAS TESTED`. Predicting the whole run from the ladder alone put this
  output back in the one state it exists to rule out. A mixed run gets the
  narrower sentence instead, and the condition is a set comparison rather
  than a probe count: a cost estimate is documented as a floor, and an
  aggregate method may answer with further waves once it has seen the
  first, so a zero estimate would be the same over-claim reached more
  expensively.

  Predates 3.5.0 and was reachable before the `env` rung existed; found while
  adding it, because `--sink-shape env --sink-env windows` is a natural way to
  hit it. A second route is `--contexts raw --sink-shape sq`: an explicit
  `--contexts` suppresses the carriers the quote and substitution rungs ride,
  which is measured in the near-neighbour test rather than assumed — the first
  draft of that test used it expecting one rung and got none.

## [3.6.0] — 2026-10-27

### Added

- **A shape held back with no rung to name it could not be asked for.** 3.5.0
  added the Shellshock shape to `reflected` and suppressed it whenever the
  operator declared the sink's shape — correctly, since `--sink-raw`,
  `--sink-shape` and `--separators` each say the value lands inside a command
  the application built, and this sink has none. But the suppression read
  three flags directly and the ladder had no rung for it, which left two
  things wrong at once: there was no `--sink-shape` name that asked for the
  shape *instead* of the others, and the pre-flight plan — presented as an
  audit of the traffic about to be sent — could not say it was being held
  back. A ladder that shrinks quietly is indistinguishable from a target with
  nothing to find, which is the thing this plan exists to prevent.

  `--sink-shape` gains **`env`**: the value reaches the shell as an
  environment variable rather than inside a command, and bash parses a
  function definition out of it on the way in. It is in the ladder by default,
  so no run's traffic changes; `--sink-shape env` now asks for it alone, which
  is one request per carrier instead of 37 against an endpoint already known
  to be a CGI. The separator sweep goes empty under it on purpose — the only
  shape left supplies its own way into the shell, the same way `--sink-shape
  sq` already behaved.

  Narrowing follows the rung rather than a separate read. `--sink-raw` and
  `--separators` drop `env` exactly as they drop `raw`; `--sink-env windows`
  and `powershell` rule it out, because neither shell parses its environment
  that way, and a run narrowed to `--sink-shape env` on one of them builds
  nothing and reports `nothing-tested` rather than a clean negative.
  `--environments` and `--contexts` are deliberately not part of it: they are
  how an operator who suspects a CGI narrows.

  `DetectionMethod._env_rung_selected` reads `effective_sink_shapes` the way
  `_raw_rung_selected` already does, so what is printed and what is sent
  cannot drift — and a test now pins that the engine's answer and the plan's
  line are the same read, for every narrowing.

## [3.5.0] — 2026-10-27

### Added

- **A CGI header sink was enumerated and could not be confirmed.** `-p all` has
  named headers as candidates for a long time, and the reason given in the docs
  was Shellshock riding `User-Agent`. Nothing in `reflected` could reach that
  sink: every probe it builds breaks *out* of a command the application is
  assembling, and a Shellshock sink has no such command — the server copies the
  header into the environment and a vulnerable bash runs the text after a
  function definition while it starts up, before the script executes a line.
  So the point was offered, probed, and reported `negative` about a sink nothing
  had asked a question it could answer.

  `reflected` now builds one more shape: `() { :;}; echo; echo; echo
  RK…$((a+b))…RK` (CVE-2014-6271). The arithmetic proof and the tier are
  unchanged — the computed value must be present in the response and absent
  from the payload-free control — and the finding names the shape, because
  "patch bash" and "fix the application" are different remediations.

  Three parts of it are load-bearing and each is pinned by a test:

  - **No separator, at any rung.** The value has to *begin* with `() {`, so the
    sweep and `--sink-raw` leave this shape byte-identical.
  - **Only a context that prepends nothing carries it.** `attribute` opens with
    a quote and `attribute_unquoted` with a single space — one invisible
    character, and enough that bash no longer reads a function definition.
    Those contexts get no Shellshock probe rather than one that cannot confirm.
  - **`echo; echo;` closes the CGI header block.** The injected output arrives
    where the response headers belong; without the two blank lines the server
    reads the computed value as a malformed header, answers 500 and discards
    it. Measured against a fixture that models exactly that, and the fixture
    has its own test so it cannot stop modelling it silently.
  - **A declared sink shape suppresses it.** `--sink-raw`, `--sink-shape` and
    `--separators` each say the value lands inside a command the application
    built, which a Shellshock sink has none of — the same reasoning that drops
    the `raw` rung when separators are named. The ladder's own tests pin that
    every payload honours the declared shape, and they were right to fail on
    the first version of this, which read none of the three. `--environments`
    and `--contexts` are deliberately not read: they are how an operator who
    suspects a CGI narrows. The ladder has no rung for a value reaching bash
    through the environment, so there is no `--sink-shape` name asking for this
    shape instead, and the pre-flight plan therefore does not print it being
    held back — a rough edge, recorded rather than smoothed over.

  One request per carrier — 17 of the 661 a default `reflected` run sends at
  `--probe-depth quick` — and sent at **both** probe depths, since the sink it
  reaches is reachable by no other shape and that is not the saving
  `--probe-depth quick` exists for.

  **`--evade` never touches this shape**, and a `Probe` now says so with
  `evadable=False`. Both rungs replace spaces with `${IFS}`, which turns the
  value into `()${IFS}{${IFS}:;};…` — no longer a function definition, so the
  retry reaches nothing and comes back 200 from the very filter that refused
  the real probe. Measured against a CGI answering 403 to the signature:
  `(403, 'blocked')` had become `(200, 'negative')`, which is the false clean
  the verdict beside it exists to remove. A filter keyed on whitespace makes
  this shape unreachable by construction, since bash matched the literal
  `() {`, so there is nothing to evade and the run says `blocked`.

  The field is the proper form of a guard `_escalate` already carries as a
  payload test for the redirect shapes, whose comment records that the
  build-time `evade` argument stopped doing anything when the rung became a
  retry. Those shapes are left on the payload test here; moving them is not
  this change.

  Stated in `docs/reference.md` rather than left to be discovered: this tests
  CVE-2014-6271 and not the shapes that survive its patch (CVE-2014-6277,
  CVE-2014-6278) or the parser-state shape that writes a file instead of
  stdout (CVE-2014-7169), so a target patched against 6271 alone answers
  `negative`, which is narrower than "not vulnerable to Shellshock". A blind
  Shellshock sink is out of reach too — only `reflected` carries the shape.
  So is a **cookie crumb**, which an earlier draft of these docs claimed:
  `HTTP_COOKIE` is the whole `Cookie` header and an enumerated crumb keeps its
  name, so the parser sees `session=() { :;};` rather than a function
  definition — and there is no whole-`Cookie`-header point to use instead,
  because `Cookie` is excluded from header enumeration in favour of its crumbs.
  A header point is the carrier that reaches this sink.

  No bench case yet. The unit tests prove the method reaches the right verdict
  from a modelled CGI; only a bench case proves it against a real
  bash-behind-Apache, and the README claims nothing it has not run.

## [3.4.0] — 2026-10-26

### Added

- **A session token was one opaque leaf, and the fields inside it are what the
  application reads.** A base64 `state` parameter, JSON in a cookie, a bearer
  token: the enumerator could name the carrier and had no way to reach anything
  in it. `--auto-params blob` now adds a point per field inside, named
  `carrier>field` — `state>role`, `tok>sub` — across query values, form values,
  JSON string leaves and cookie or header values.

  The carrier **keeps its own point**, because a sink may read the token before
  decoding it. One layer only, at most 64 fields per blob.

  **What counts as a blob** is narrow on purpose: it has to look like base64 of
  a useful length, decode as UTF-8, and parse as a JSON object or array. A
  scalar is refused — plenty of accidental base64 decodes to a number or a word,
  and a scalar carries no field to address. A two-segment token is not a JWT.
  The inner format is JSON only; a base64 XML blob (SAML) is not covered,
  because the common binding is deflate-then-base64 over a signed assertion,
  which is the signed-envelope case the `xml` kind already refuses.

  **The marker goes outside the encoding.** base64 destroys a marker placed in
  the decoded document — measured, `'FUZZ' in base64(json_with_FUZZ)` is false —
  so the request would have gone out carrying the blob unchanged and the run
  would have reported `negative` about a point it never tested. The marker
  replaces the whole carrier value instead, and the payload is put inside the
  blob when the request is rendered: into the decoded document, re-encoded, and
  then through the carrier's **own** encoder. A blob in a query value is still
  percent-encoded; one in a JSON leaf is still JSON-escaped. Getting that
  second step wrong put raw base64 containing `+` into a query string, where `+`
  is a space.

  **A JWT's signature is invalidated**, necessarily, and that is the point
  rather than a flaw: an application that accepts the rewritten token is not
  verifying it, which is itself a finding, and one that rejects it answers 4xx
  where the captured request got through — reported as `blocked`, not as a clean
  negative.

  That took **one extra request per blob point**, found by review and not by me:
  the payload-free control carries the canary *inside* the blob, so it carries a
  rewritten one too, and a verifying target refuses the control exactly as it
  refuses every probe. `payload_refused` needs the control to have got through,
  so it answered no, and the run reported `negative` about a sink no probe had
  reached — the one outcome this tool exists to refuse, under documentation that
  claimed `blocked`. A blob point now also fires a **baseline** that puts the
  captured value back verbatim and lends only its status; the evidence
  differential still rests on the canary control, which is the comparison that
  has to hold the payload constant.

  An `Authorization: Bearer <token>` header was **advertised and never
  reached**, also found by review: the patterns anchor on the encoded form
  alone, so the header value as read matched none of them and the bearer case
  produced no points at all. The scheme word is split off before decoding and
  put back when the value is rebuilt — stripping it without restoring it would
  send a header the target cannot parse. The header and signature segments are preserved byte for byte,
  so a rejection is about the claim and not about something else RCEKit changed.

  The inner document is re-serialised compactly, so the rebuilt value is not
  byte-identical to the captured one even where the field is unchanged. JSON has
  no offsets to splice the way the XML scanner does. The payload-free control is
  rendered through the same path, so probe and control still differ in the field
  under test and in nothing else.

### Changed

- **An injection *location* may now be a callable, not only a registry name.**
  A blob has to be rebuilt per payload, which the encoder could not do because
  it is a pure function of the payload and never sees the body. Threading a
  transform through `_fire`, `_fire_channels`, `_escalate`, `run_detection` and
  `run_verification` was the obvious answer and the wrong one: `body_location`
  already flows through all five untouched and is consumed in exactly one
  place, so the location carries the transform and nothing else changed. The
  same threading is what shifted a positional caller's arguments on 3.1.1.

  `--verify-body-location` is unaffected and gains no value: a blob location is
  derived per point and never operator-supplied, so the CLI's choices still
  come from the encoder registry alone.

- **`_build_verify_request` takes a `header_location`.** It was the one of the
  three slots that could not be chosen, hard-coded to single-line escaping
  because no point had needed anything else; a blob in a cookie or an
  `Authorization` value does. **Appended** after `mark`, like `mark` itself was,
  for the reason the comment above that parameter records.

- **The kind filter decides what enumeration *reports*, not what it scans.** A
  blob is an encoding of a value that already has a point, so its carriers have
  to be walked to find one. Gating the scan made `--auto-params blob` mean
  "nothing at all"; it now means "only the fields inside blobs".

## [3.3.0] — 2026-10-26

### Added

- **A boolean and a `null` are places the application reads input, and were the
  last scalars excluded.** An empty JSON string and an empty form value were
  candidates already; `{"debug": true}` was not, so a field that reaches a shell
  through a boolean flag could not be tested at all.

  The exclusion was inherited from the *response* walk, where it is right for a
  reason that does not hold on this side: a response channel is somewhere a
  computed value could surface, and `true` can carry none, so searching it is a
  wasted comparison. A request leaf is somewhere the application reads attacker
  input. The two walks ask opposite questions, and a test now pins that the
  response side still skips them.

  The payload goes in as a JSON **string**, the only form that leaves the body
  parseable, so the leaf's type changes from boolean or null to string. An
  endpoint that validates the type answers 4xx where the payload-free control
  got through, which the engine already reports as `blocked` rather than
  `negative` — a refusal, not a clean result. That is the reason these are worth
  enumerating anyway: the run says the sink was never reached instead of saying
  the target is fine. Objects and arrays are still not candidates, because they
  carry no value of their own.

- **A query or form key posted more than once had only its first occurrence
  tested.** A checkbox array and a repeated filter both post one name several
  times. Addressing by name alone rewrote the first pair for every candidate, so
  every later one was counted as covered and probed nowhere — the same defect a
  repeated multipart field had, fixed the same way.

  Each occurrence is now its own point, addressed by **position** with the name
  as the key placement re-checks, so a point that no longer describes the request
  rewrites nothing rather than the wrong parameter. The index is shown as `(#1)`,
  `(#2)` only where the key repeats, because it is noise on the common one.

  `_mark_urlencoded_param` takes the position as an **appended** argument.
  Threading a parameter through this file has already shifted a positional
  caller's arguments once. Without an index — the `-p NAME` path, which has no
  position to give — **every** matching pair is rewritten, exactly as this
  helper did before the index existed. The two callers ask different questions:
  enumeration asks which of these positions is the sink, `-p NAME` asks for the
  name wherever it goes. Keeping only the first there would be a false negative
  wearing a tidy diff, because an application that reads the *last* value of a
  repeated key would never see the payload.

## [3.2.0] — 2026-10-23

### Added

- **An upload's filename is a value the application reads, and it had no
  injection point.** Only part *content* was replaceable: `place_injection_point`
  rebuilt each part as `[head, content]` and preserved the header verbatim, so
  `filename="a.txt"` was unreachable. A filename is where a traversal, a double
  extension, or a name a converter shells out with has to go — the routes from an
  upload to execution — and the reference page said outright that a file part's
  `filename` "stays as captured".

  The new `filename` kind is the inverse of `multipart`, and they are separate
  kinds because they are separate values: the content is what an upload
  *contains*, the filename is what the application is told it is called. Only
  parts that declare one are candidates, each addressed by part index and
  verified by its field name, exactly as the content points are and for the same
  reason — several parts may share a name, and matching on the name alone rewrote
  the first of them for every candidate. The part header changes; the content,
  the other parameters, the part's other headers and every byte outside the
  quotes stay as captured, because a parser on the far side reads them too.

  Three characters cannot reach a part header as themselves, and the reasons are
  not the same. The quote and the backslash are syntax: RFC 7578's quoted-string
  form needs them escaped or the name is truncated at the payload's own quote,
  and the backslash is escaped first so it does not escape the escape the quote
  just gained — the `cmd.exe` probes carry quotes, so dropping such probes would
  have cost that dialect this whole carrier. **CR and LF are replaced with a
  space, and that one is a safety decision rather than a syntactic one:** a
  newline in a part header does not corrupt the request, it *forges a new part*,
  which is a different vulnerability and one no notice afterwards can undo. A
  payload that needs a newline there is testing header injection, not a filename
  sink. A traversal or a double extension contains none of the three and goes on
  the wire unchanged.

  `--verify-body-location` gained `multipart_filename` for a hand-written
  capture, and the point names that encoder for itself rather than the engine
  locating the marker to work it out — the same mechanism an XML point uses, and
  now one function (`point_body_location`) so the list of position-encoded kinds
  exists once.

  **The flag's choices are now derived from the encoder registry** rather than
  written out beside it. They were two lists, and that is exactly how far they
  drifted inside this change: the encoder was registered, documented as a flag
  value in the reference, the guide and this entry, and left out of the parser's
  copy, so the CLI answered `invalid choice` to its own documentation and the
  encoder was reachable only through an enumerated point. A test now reads the
  choices out of argparse's own error rather than off the helper, because
  comparing the helper with the registry would pass while someone re-hardcoded
  the parser's list.

### Fixed

- **`filename` ends in `name`, and the field-name pattern had no boundary.**
  Pre-existing, and found while building the kind above rather than reported:
  `Content-Disposition: form-data; filename="second.png"; name="report"`
  enumerated as a field called `second.png`, because an unanchored `name="..."`
  matches inside `filename="..."`. Parameter order is free in RFC 7578 and
  libraries differ, so that is an ordinary capture rather than a curiosity, and
  on such a part every content point was labelled with the upload's filename
  instead of its field.

  Fixed here rather than separately because the new kind uses the field name as
  its identity and as the key its placement re-checks, so the kind is wrong
  without it. Both orderings are now read, and the near neighbours are pinned: a
  part with only a filename, a disposition with no space before its first
  parameter, and the unquoted form that is still deliberately not read.

## [3.1.2] — 2026-10-17

### Fixed

- **A JSON body with a byte-order mark yielded no injection point at all.** The
  same U+FEFF that used to send an XML body down the form branch sent a JSON body
  nowhere: `str.strip()` leaves the mark, so the test on the first character said
  "not JSON", and `-p NAME` could not reach a JSON field either. .NET clients
  emit a mark routinely.

  Fixing that test alone would not have been enough, and that is the shape of the
  bug worth recording: `json.loads` **rejects** the mark outright
  (`Unexpected UTF-8 BOM`), so the branch and the parse had to agree. Five
  request-side sites did not — two branch tests, a third in `-p NAME`'s own path,
  and three parses behind them.

  The mark is now stripped through one shared helper wherever RCEKit decides what
  a body *is*, which is also where the XML branch already asked, so the two
  carriers cannot drift apart again. The constant moved out of the XML block and
  lost its `_XML_` prefix, since both now use it.

  Because the JSON path re-serialises, **the mark is put back on** the body that
  goes to the target: the capture carried it and the application accepted it, so
  sending it back is the faithful answer, and the payload-free control is rendered
  through the same path, so probe and control still differ in the field under test
  and in nothing else.

  A mark is not a licence to guess. A body that is still neither JSON nor XML once
  it is stripped goes down exactly the paths it did before.

  The mark is removed **and then** whitespace, in that order, and the order is
  the whole of it: `str.strip()` stops at a mark, so a body whose mark is
  followed by a newline still has that newline in front of its delimiter after
  stripping — and every test on the first character then says "not JSON" about a
  document `json.loads` accepts, and "not XML" about one the scanner reads. That
  is the same branch-disagrees-with-parse failure this entry is about, reached by
  writing the rule correctly and the order backwards. One helper named for the
  order now owns it, and a test fails if the two are swapped.

- **A form key behind a byte-order mark was addressable only as an invisible
  name.** A mark sits in front of the *first* key, where it is an artefact of how
  the body was encoded rather than part of the field name, so enumeration
  reported `<mark>cmd` — a report with an invisible character in it — and
  `-p cmd` could not find the field at all. The point is now named without the
  mark, while the body keeps its own bytes: the key is written back exactly as
  captured, because a urlencoded parser on the far side sees the mark too, and a
  key RCEKit rewrote is a key it changed.

## [3.1.1] — 2026-10-17

### Fixed

- **A capture carrying its own `FUZZ` had the payload put in two places.** The
  delivery layer substitutes at *every* occurrence of the marker, which is right
  for a marker the operator wrote — two `FUZZ` in a request mean both — and wrong
  for one RCEKit inserted. Enumeration places its own marker at a chosen point,
  and a point wins over an inline marker by design, so a capture containing the
  literal `FUZZ` ended up with two markers: the payload landed in a field nobody
  selected, and a confirmation could not be attributed to the point under test.
  Measured for `xml`, `json`, `form` and `query` alike, so it was not specific to
  any one carrier.

  Enumeration now marks each point with a token of its own whenever — and only
  when — the capture already contains the default marker, and the run says so.
  The captured `FUZZ` then goes to the target as the value it is. The swap is
  conditional because `FUZZ` is what the exports, the documentation and the
  inline path all name, so it is left alone wherever it cannot collide; the token
  keeps the `FUZZ` prefix so a marked request still reads as marked.

  **`-p NAME` never reached this, and is deliberately unchanged.** A pre-existing
  marker sends it down the *inline* path before the parameter is ever placed, so
  giving it a marker of its own would change which place the run tests. The
  unbounded substitution is also unchanged: the operator-written case needs it,
  and this only stops RCEKit's own marker colliding with theirs.

  What this does not change: nothing differs on the wire for a capture without a
  literal `FUZZ` in it, which is every capture the test suite and the docs use.

  Threading the marker to the delivery layer **appends** it to every signature it
  touches — `run_detection`, `run_verification`, `_fire`, `_fire_channels`,
  `_escalate` and `_detect_body_location` — so no existing parameter moves. In
  `run_detection` that puts it after `config` and `rng` rather than beside
  `body_location` where it belongs by meaning, and deliberately: inserting it in
  the obvious place shifted those two along by one, so a caller passing `config`
  positionally bound a dict to `mark` and the first delivery raised `TypeError`
  from `str.replace`. A test pins the ordering per signature, because the fix
  looks like untidiness and the next tidy-up would reintroduce the break.

## [3.1.0] — 2026-10-17

### Added

- **An XML or SOAP body is enumerated, and until now it had one injection point
  that could not confirm anything.** No branch recognised XML, so an envelope
  fell through to the **form** branch — which it reaches, because a prolog and
  every attribute contain `=`. Splitting it on `&` produced exactly one point,
  named `<?xml version`, and every probe for it rewrote the prolog. The run
  printed a point and a probe count while no element, attribute or CDATA section
  in the document was ever tested. That is the failure that matters: coverage
  reported and not delivered reads exactly like a clean target.

  The new `xml` kind addresses every element's character data, every attribute
  value and every CDATA section by path — `soap:Body/getUser/name`,
  `getUser/@id`, `note/cdata()`. A repeated sibling is indexed from the second
  occurrence (`items/item`, `items/item[2]`), the same way a repeated multipart
  field is labelled, so the later ones are reachable rather than counted as
  covered. `xmlns` declarations are not candidates: a payload in a namespace URI
  renames the element instead of reaching anything that reads its value.

  An element with no element children is a candidate **even when it is empty or
  holds only whitespace**, because `<cmd></cmd>` and `<cmd>   </cmd>` are the
  ordinary shape of a field in a SOAP template, and a JSON `""` leaf and a form
  `key=` were candidates already — XML would have been the one carrier that
  dropped them, so an envelope of placeholders could report no body injection
  point at all. Whitespace between two *elements* is still formatting and yields
  nothing: the test is whether the element had an element child, not whether its
  text is blank, because the blank test answers the same for a placeholder field
  and for the indentation of a pretty-printed envelope. A self-closing `<cmd/>`
  is not a candidate, for the reason a missing JSON key is not.

  The body is recognised **byte-order mark and all**. `str.strip()` does not
  remove U+FEFF, and the cost of missing it is not a missed point but the wrong
  branch: a body with a prolog contains `=`, so a marked envelope would have
  fallen through to the form branch and produced the single bogus point this
  kind exists to replace. .NET clients emit a mark routinely.

  The document is **spliced at the value's offsets**, never parsed and
  re-emitted. Two reasons, and the second decided it. A signed envelope
  (WS-Security / XML-DSig) covers its own bytes with a digest, and
  parse-then-emit loses attribute order, insignificant whitespace and the
  prolog's quoting style — none of which XML requires preserved and all of which
  the digest covers. And a capture aimed at an **XXE** sink carries a DOCTYPE
  with an external entity, because that is exactly what the operator is trying to
  prove the *target* resolves; a real parser resolves it here instead, which
  turns the tool into the thing it is testing for. A scanner interprets no
  entity, so there is nothing to resolve, no billion laughs to expand and no
  retrieval to disable.

  A signed body is therefore not probed, and the run **says so** rather than
  reporting zero points — every probe would come back refused for a reason that
  has nothing to do with the sink, which reads exactly like a filter. "Signed"
  means a `Signature` element **in** the XML-DSig namespace, and both halves are
  required: the namespace URI alone appears wherever a schema predeclares the
  prefix without signing anything, and an element named `Signature` is ordinary
  in plenty of schemas, so either test on its own would suppress every point in
  a document that is perfectly testable. Comments and CDATA sections count
  neither way — a tag or a declaration written inside one is an example or a
  payload, not markup, and a commented-out `<!-- <ds:Signature> -->` reached the
  same wrong answer by a second route.

- **`--verify-body-location` gained `xml_text`, `xml_attr` and `xml_cdata`**, and
  the automatic choice now reads the marker's *position* rather than the body's
  type. The escaping an XML payload needs is not a property of the body: a
  payload in an attribute has to escape the quote that delimits it, one in
  character data does not, and one inside CDATA must not be escaped at all or the
  sink receives `&amp;&amp;` literally. The target's parser undoes the escaping,
  so the sink receives `a && b` from `a &amp;&amp; b` — the same reason
  `json_string` escapes rather than percent-encodes. Sent raw, a single `&` or
  `<` makes the body not-well-formed and the request is rejected before anything
  reads the value, which is a whole class of sink answering `negative` for a
  reason that has nothing to do with the sink. An application that scrapes the
  envelope with a regex instead of parsing it still needs
  `--verify-body-location raw`, and can now say so.

  `xml_cdata` leaves the payload alone except for the one sequence that would end
  the section, which it splits across a section boundary — the bytes the sink
  receives are unchanged.

  Each enumerated point **carries the shape of its own value**, so the escaping
  is never recovered by locating the marker. The delivery layer replaces every
  occurrence of `FUZZ`, so a capture that already contains a literal `FUZZ` of
  its own has two, and reading the first one picked the other span's shape: a
  probe aimed at element text was escaped as CDATA, its `&` went on the wire
  bare, and the target refused to parse the document — a whole sink answering
  `negative` for a reason that has nothing to do with the sink. For a
  hand-written `--verify-data` envelope the marker is still located, and where
  its occurrences fall in values of more than one shape the body falls through
  to `raw` rather than a silent guess.

### Changed

- **`--auto-params form` against an XML body now finds no body point**, where it
  used to find the one that tested nothing. The branch is chosen by the body's
  own shape and the kind filter is applied inside it, so an envelope can no
  longer be read as `a=1&b=2`.

## [3.0.1] — 2026-10-01

### Fixed

- **`reflected` named a shell it had not proved.** One of its probe shapes — a
  bare `expr a + b` at `--probe-depth full`, whose expected value was the sum
  alone, matched digit-fenced — reported `executed` under
  `[reflected/<environment>/...]` against targets where nothing executed a
  command. Groovy reads `expr 548286 + 675041` as the command expression
  `expr(548286 + 675041)`: it computes the sum, fails to resolve the method, and
  echoes the result in its error.

  The tier was never wrong. The target did compute a value reflection cannot
  forge, and `eval` reaches `executed` on such an endpoint honestly. What was
  wrong is the **class**: a finding printed under `reflected/unix` asserts a
  POSIX shell ran the input, and in a report a correct proof filed under the
  wrong class is worse than a miss.

  Measured against a plain Apache HugeGraph 1.2.0 Gremlin endpoint with every
  shape mapped (`--confirm-depth every`): 42 probes, `executed=3`, all three
  that one shape, and 0 of 36 tagged probes confirming. Measured against the
  same build's ProcessBuilder body, where a real `sh -c` runs: 4 tagged shapes
  confirm — the canonical `$(( ))` plus `$(echo TAG)` collapse, the backtick
  `expr`, the `${IFS}` space-free form and the comment-terminated collapse — so
  removing the shape costs nothing on a genuine shell. The remaining shapes all
  require the target to place RCEKit's random tags *around* the value it
  computed, which an expression evaluator handed the payload cannot do.

  The shape is removed rather than repaired: `expr` has no portable string
  concatenation, so there is no way to bracket its result in a tag without
  reintroducing the `$(` or the `echo` keyword the shape existed to avoid. The
  substitution-free coverage it shared is carried by `awk` alone, which is
  unaffected. A sink that filters `$(`, backticks and `awk` at once is now out
  of `reflected`'s reach and stays reachable through `time`, `oob` and `file`.

  `--probe-depth quick` never sent the shape, so a `quick` run is unchanged.
  Two guards hold the invariant over every environment, context and depth: no
  probe's expected value may be the arithmetic alone, and none may match
  digit-fenced. Both were run against the restored shape and both fail on it,
  as does a new bench case whose control runs `reflected` against the same
  Gremlin endpoint and requires `negative` — with the shape restored it reports
  `executed=30`.

  One second-order effect worth knowing: the retired shape was also the
  shortest probe `reflected` built, so the shortest is now 41 characters rather
  than about 20. A `--max-length` below 41 therefore leaves the method with no
  probe at all. That fails loudly rather than quietly — the run prints
  `NOTHING WAS TESTED — this is not a negative result`, names
  `--max-length` as what removed all 36 probes, and says to relax it or treat
  the sink as one the probe vocabulary cannot reach.

## [3.0.0] — 2026-09-30

### Changed

- **BREAKING: `confirmed` is now `executed`, and three settled measurements
  stopped reporting as `needs-review`.** Every verdict is now named for what the
  *target* did, never for how sure RCEKit is.

  Two problems, one vocabulary. `confirmed` was the only verdict that described
  RCEKit's own confidence while every sibling described the target's behaviour,
  and next to it a `lookup-sink` -- proven on a callback carrying a token only
  that probe held -- read as something unconfirmed. And `needs-review` had four
  users, of which three had measured their answer:

  | Verdict | Was | What it says |
  |---|---|---|
  | `executed` | `confirmed` | the target executed the input |
  | `timing-sink` | `needs-review` | the target honoured a delay RCEKit injected |
  | `file-write` | `needs-review` | the target stored a file at a path RCEKit chose and serves it back uninterpreted |
  | `evaluation-sink` | `needs-review` | an evaluator consumed the input and partitioned on it; which evaluator is not shown |
  | `needs-review` | `needs-review` | unchanged, and now with one user: `deser`'s parser fingerprint, the one signal that really is a candidate |

  `write`'s middle verdict is the clearest case: its evidence line opened with
  the words "ARBITRARY FILE WRITE confirmed" under a status that said
  `needs-review`. The tool's own prose contradicted the tool's own status,
  because the status was naming a confidence the measurement did not have a
  reason to lack -- the file was on the target and RCEKit had read it back.

  Nothing was promoted. `executed` still rests on exactly the three channels it
  did before, and none of the five weaker tiers has a path into it. `time` in
  particular stays out: a delay honoured is not necessarily a *shell* honouring
  it, since a sandbox that implements `sleep` answers the regression the same
  way. What changed is the direction of the reporting error -- three proven
  findings were being under-reported.

- **`overall_detection_verdict` ranks `needs-review` last instead of second.**
  Its position was argued from "a suspected RCE outranks a proven non-RCE in
  triage", which held while `time`, `boolean` and `write`'s uninterpreted file
  all reported there. The one verdict left under it is a suspected
  *deserialization*, so ranking it above `deserialization-sink` put the guess
  above the proof of the same thing. The full order is now `executed`,
  `timing-sink`, `file-write`, `evaluation-sink`, `deserialization-sink`,
  `lookup-sink`, `needs-review`.

  That order is stated once, in `NON_EXECUTION_SECTIONS`, and both the
  collapsed verdict and the text report read it from there. They used to state
  it separately -- one as a tuple, the other as the order of print statements
  in `main()` -- and they disagreed: `deserialization-sink` and `lookup-sink`
  were hand-written blocks above the table holding the rest, so a run
  reporting both `timing-sink` and `deserialization-sink` collapsed to the
  first and led the report with the second. A statement order is not data and
  cannot be checked against anything.

  Folding those two in unifies their heading with the others: `NOT proof of
  RCE` becomes `NOT proof of execution`, which is what the other four already
  said. Their rows keep the compact form they had -- truncated payload, no
  `environment` -- because they carry base64 object streams and JNDI URIs.

- The classic `--verify-url` path renamed its `confirmed` verdict too, and its
  section headings with it. It has no sinks and no `needs-review`, so nothing
  there was mis-tiered; a tool printing `[verify] CONFIRMED` beside `[detect]
  EXECUTED` would just be two vocabularies. That path has no machine-readable
  output, so this is text only.

### Benchmark

**`runner.py --all`: 9/9, in 55m50s**, against the same vulhub builds. Every
case's expected verdict changed in this release, and a rename applied to a
stored result proves nothing about what the tool now reports, so all 9 ran:

| Case | Method | Vulnerable half | Negative control |
|---|---|---|---|
| `fastjson-1.2.83` | `deser` | `deserialization-sink` | `negative` |
| `hugegraph-gremlin-eval` | `eval` | `executed` | `negative` |
| `hugegraph-gremlin-shell` | `reflected` | `executed` | `negative` |
| `log4shell-cve-2021-44228` | `lookup` | `lookup-sink` | `negative` |
| `opentsdb-cve-2023-25826` | `oob` | `executed` | `timing-sink` |
| `struts2-s2-001` | `eval` | `executed` | `negative` |
| `tomcat-cve-2017-12615` | `write` | `executed` | `negative` |
| `webmin-cve-2019-15107-file` | `file` | `executed` | `negative` |
| `webmin-cve-2019-15107` | `reflected` | `executed` | `timing-sink` |

The two `timing-sink` controls carry the weight. On a Webmin 1.910 and an
OpenTSDB 2.4.1 that are genuinely vulnerable, `time` reaches its own proven
tier and still does not reach `executed` -- the retier holding against real
software and not against a fixture.

Two tiers this release introduced are **not** in that table: `file-write` and
`evaluation-sink`. The Tomcat `write` case reaches `executed`, and `boolean`
has no case at all. Both are covered by unit tests only.

### Migration

`--detect-json` changes values, not keys. `verdict`, the keys of `counts`, each
probe's `verdict`, and `observe_status` take the new names per the table above.
A consumer keyed on `"confirmed"` must read `"executed"`; one keyed on
`"needs-review"` should decide which of the four it actually meant. No CLI flag,
no JSON key, no template-schema field and no exit code changed.

No backward-compatible alias is shipped. Two accepted spellings for one field is
a second source of truth, and the point of this release is that there is one.

### Fixed

- **A method's question was derived from its tier, which does not determine
  it.** `detection_question` decided whether a method asks *did the target
  execute my input* by looking up its tier in a set of two names. A tier says
  how strong an answer a method can reach; `time` asks the execution question
  and cannot reach the strongest answer to it, while `lookup` reaches a
  definitive answer to a different question.

  Left alone, renaming `time`'s tier in this release would have moved it out of
  the execution group and out of the dedup that skips it on a candidate
  `reflected` has already proven -- so the most expensive method in the tool
  would have run to put a second name on a finding. `question` is now declared
  on the class, `EXECUTION_TIERS` is gone, and the partition is unchanged.

  The test covering this recomputed the derivation rule it was checking, so it
  agreed with the rule whatever the rule became. Three tests replace it: the
  partition written out, the one case where question and tier disagree, and the
  `time`-leaves-the-group regression by name.

## [2.45.7] — 2026-09-26

### Fixed

- **The `write` product overflowed a 32-bit int, so the method reported
  `negative` on more than half of the targets it was built for.** RCEKit
  computes `a*b` in Python, where integers do not overflow. The interpreter on
  the other side usually is not Python: JSP and ASPX are 3 of the 5 languages
  this method writes, and both evaluate the expression as a signed 32-bit int.
  A product past 2**31-1 therefore came back wrapped, disagreed with the value
  RCEKit had computed, and the run reported `negative` against a target that is
  fully exploitable -- the one failure this tool exists not to produce.

  Measured against Tomcat 8.5.19 (CVE-2017-12615), writing the probe by PUT and
  fetching it back. `97233*38786` was served as `-523688158` where RCEKit
  expected `3771279138`; `4721*8093` came back as `38207053`, exactly. The
  operand range drew a pair whose product overflows in **56%** of runs, and the
  operands are drawn once per run, so there was no second probe to recover: more
  than half of all runs against a JVM or .NET target lost.

  The operands are now 4 digits apiece, which caps the product at 99,980,001 --
  the range `eval` has always used against these same targets. Nothing about the
  oracle changes: the product is still bracketed by two random tags and still
  differenced against a payload-free control, which is what makes it unforgeable
  rather than its magnitude.

  The same run confirms now. `RKYBRDH<%=3253*8793%>RKICSMR` came back as
  `RKYBRDH28603629RKICSMR` from the fetched file, and `write` reached
  `confirmed` against real software for the first time.

  Two tests, both written first and watched to fail: the drawn operands multiply
  to something a signed 32-bit int can hold, across 400 seeds; and a store whose
  evaluator wraps to 32 bits the way a JVM does reaches `confirmed` rather than
  `negative`. A third test had pinned the operand width with a hard-coded
  `\d{5}`; it reads the declared range now and asserts the operands fall inside
  it, which the digit count had only implied.

## [2.45.6] — 2026-09-26

### Fixed

- **The `write` probe carried whitespace, and some sinks tokenise before they
  write.** The file content this method delivers is a language one-liner, and
  its templates spelled the expression with spaces around it -- `<?= a*b ?>`,
  `<%= a*b %>`. The content goes through the operator's own injection point, and
  a sink that splits its input on whitespace never writes a valid file.

  Measured against RRDtool 1.7.2, reached through Cacti 1.2.28's
  `right_axis_label` (CVE-2025-24367), which builds the file from a
  `LINE1:out:<content>` argument. `RKAAA<?=7*6?>RKBBB` wrote a 47-byte file with
  the content intact. `RKAAA<?= 7*6 ?>RKBBB` wrote no file at all and answered
  `ERROR: '7*6' is not a valid function name in 7*6`. The whitespace was the
  whole difference.

  Whitespace inside `<?= ?>` and `<%= %>` is optional, so the templates drop it:
  nothing is lost and every sink of that shape is gained. Verified end to end
  against the real sink rather than a fixture -- RCEKit generated
  `RKYOOQS<?=69294*83370?>RKGFZQP`, RRDtool wrote it whole, and PHP answered
  `RKYOOQS5777040780RKGFZQP`, which is the value RCEKit had computed for that
  probe.

  `jspx` keeps its spaces: it is an XML document whose root element carries
  namespace attributes, and a sink that tokenises on whitespace was never going
  to carry one. Two tests pin the rest -- the generated probe and the templates
  themselves -- both written first and watched to fail.

## [2.45.5] — 2026-09-25

### Fixed

- **The `deser` shape differential answered from evidence it had not
  validated.** Three ways, each found by pointing the method at a live
  fastjson 1.2.83 endpoint under vulhub and asking why it said what it said.

  **Drift landed on whichever form went last.** The differential is read across
  requests, so anything changing with the request *index* rather than with the
  payload -- a rate limiter backing off, a filling log, a warming cache -- fell
  on the form sent last, and noise was sent last every time. There are two
  noise probes now, first and last, bracketing the structured pair. They are
  one noise body sent twice, byte for byte, because the bracket asks whether
  the endpoint answered *the same probe* alike and anything the target can see
  a difference in it may answer a difference to: a tail beginning `n` made
  fastjson say "error parse new" where every other tail said "syntax error".
  A carrier whose two ends disagree is held at `inconclusive`. The engine
  de-duplicates by payload on the per-probe path but not on the aggregate path
  where `deser` lives, which is what makes one body twice possible; a test pins
  that, because the bracket becomes a single request if it ever changes and a
  drift check comparing an answer with itself passes forever.

  **An endpoint echoing its input looked like a parser.** A response carrying a
  fragment of the payload that begins at the format's magic, and not carrying
  it in the payload-free control, is an echo and the shape channel cannot be
  read through it -- `inconclusive`, not `negative`, because the channel was
  unreadable rather than empty. The sentinels are anchored on the magic's
  position in the payload rather than its start, since a probe is wrapped for
  its injection context first and some wrappers are longer than the magic: an
  `xml_cdata` pickle probe begins `<![CDATA[gASV`. They are matched raw, case
  folded (because `_signature` folds case and the two halves of one oracle must
  agree), and encoded -- base64 aligned on bytes rather than characters and
  read from the first three-byte boundary at or past the magic, hex from the
  magic itself.

  **A format declaring no magic got a verdict anyway.** Without a magic there
  is no sentinel, so an echoing endpoint cannot be told from a parsing one --
  and the differential answers regardless, because the noise form is random
  where a structured pair is not. Every shipped format declares one; a
  `--template-file` need not, and the answer to a control that cannot be
  validated is to say so.

- **The page an operator plans traffic from still described three payloads.**
  The bracket makes the shape oracle send four per ecosystem -- 20 requests per
  carrier rather than 15, with the five the corpus ships -- and
  `docs/reference.md` and the method's own docstring both still said three.
  README advertises an execution plan that prints the exact probe count before
  anything fires, so a page that undercounts it breaks that promise in the one
  place someone reads before a monitored engagement.

  Both now state four, and the arithmetic, and what the repeated probe is for.
  A test holds the page to `SHAPE_FORMS` and to the ecosystem count, in both
  directions: adding a form without updating the page fails it, and reverting
  the page without touching the code fails it too. Nothing compared the two
  before, which is how the count drifted the moment the form was added.

- **The `negative` evidence line described a comparison it had not made.** "The
  endpoint answers all three forms alike" was asserted rather than observed.
  It now names what actually collapsed: every form alike, a truncated stream
  answered as a complete one, or the noise form answered as a structured one.

### Withdrawn before release

- **A second route through the differential, reading noise as the control.** It
  was written for the shape fastjson has -- a format resolving its type name
  before the parse finishes answers a truncated stream exactly as it answers a
  complete one, which collapses the original comparison on the very endpoints
  it exists to find -- and it did reach `needs-review` there.

  It is not in this release. "Noise differs from the structured pair" has too
  many explanations that are not a parser. Drift and echo are closed above. The
  third is not: a filter that refuses the random payload while letting the
  structured ones through produces the same differential, no repetition exposes
  it because the refusal is stable, and this verdict cannot see it -- refusal
  is judged against the probe the verdict is anchored to, and that is the
  well-formed one.

  A format of that shape is reported `negative` by the shape differential and
  reaches `deserialization-sink` through the DNS gadget instead, which is this
  method's real oracle and rests on a callback rather than on the shape of a
  response. Measured on the same target: 14 callbacks, each carrying a token it
  could only have learned by resolving the name it was handed.

## [2.45.4] — 2026-09-25

### Fixed

- **A compressed response body is a body the oracles cannot read, so a target
  that executed the probe was reported `negative`.** Every in-band oracle --
  `reflected`, `eval`, `file`, `write`, `boolean` -- confirms by finding a
  value the target computed in the response. Nothing in the delivery layer
  undid `Content-Encoding`, so a gzipped body arrived as bytes that *contain*
  the computed value and do not spell it, and the search for a decimal number
  came back empty. The verdict was `negative`: not "could not read this", but
  "the probes reached the target and it is not vulnerable".

  Measured against Apache HugeGraph 1.2.0 under vulhub. The probe
  `echo RKPDSWY$((258675+956113))RKIEMTB$(echo RKLUQKL)RKPDSWY`, delivered
  through the Gremlin API, came back HTTP 200 carrying
  `RKPDSWY1214788RKIEMTBRKLUQKLRKPDSWY` -- the sum and the substitution
  collapse, both of `ReflectedMath`'s proofs. Present after gunzip, absent in
  the raw bytes, and the run reported `negative` across 620 probes.

  What made it survive this long is that the same target confirmed on the same
  run's *other* probes: HugeGraph gzips its 200s and leaves its 4xx errors
  plain, so `eval` confirmed through a 400 that carried a Groovy exception
  message while the 200 that carried real command execution was invisible. A
  run that finds something is a run nobody rereads.

  Both HTTP entry points decode now -- the verification/detection path and the
  `--verify-chain` path -- through one helper, on the success body and the
  `HTTPError` body alike, since an evaluator surfacing its value in a 500 is
  the case that path exists for. The header is honoured whether or not RCEKit
  asked for it, because HugeGraph compresses a response to a request that sent
  no `Accept-Encoding` at all.

  `gzip` and `deflate` only, both from the standard library, and `deflate`
  tries the zlib wrapper before the raw stream because servers disagree about
  which one that name means. `br` and `zstd` need a third-party module and this
  tool has none to add; a body in either is returned as its raw bytes. Nothing
  here raises: a body that claims an encoding it is not in comes back
  undecompressed rather than ending a run that has already spent hundreds of
  probes.

  This does not widen what `confirmed` means. The oracle is unchanged -- a
  computed value present in the response and absent from a payload-free
  control -- and nothing is promoted into it. What changes is that the response
  the oracle reads is the response the target sent.

- **Decompression is bounded, because compression is where the target chooses
  how much memory RCEKit allocates.** Reading a body at all is new here, and
  one-shot decompression handed a blank cheque to the one party in the exchange
  that is untrusted by definition -- the thing being tested. Measured: 130,478
  bytes of gzip expand to 134,217,728, and 203,860 bytes hold 200 MB of zeros,
  a ratio of 1:1028. This path runs once per probe.

  The ceiling is 32 MiB per encoding step. Whatever was produced before it is
  kept rather than discarded: the value the oracle wants is short, so searching
  32 MB is a far better answer than searching nothing, and the only risk the
  ceiling carries is a false negative -- never a false `confirmed`. A truncated
  read is logged rather than passed off as a clean one, since a `negative`
  decided on a partial body is not the same claim as a `negative` decided on
  the whole of it.

  Multi-member streams are still followed. `gzip.decompress` followed them, and
  a ceiling that quietly became a truncation for a server that concatenates
  members would be the same false negative in a new place.

## [2.45.3] — 2026-09-24

### Fixed

- **A `deser`-only run started no listener, so its gadgets went out with
  nothing to receive them.** `--methods deser --oob-host <delegated-name>`,
  with neither `oob` nor `lookup` selected, built its two DNS-gadget probes and
  sent them to a target while no listener was running -- with the host
  configured perfectly. `deser` reached `deserialization-sink` only when it
  happened to be selected beside a method that required a host; run on its own,
  the way the docs present it, its strongest oracle was structurally dead and
  it capped at `needs-review` without saying so.

  The gate read `needs_oob_host`, which was answering two questions at once:
  "should the run stop when no host is named" and "does this run need a
  listener". Every other method answers both the same way. `deser` is where
  they come apart -- its shape oracle proves something with no listener at all,
  so a missing host must not stop the run, while its DNS gadget does call back
  and needs one.

  So the second question gets its own attribute, `uses_oob_host`, and the
  listener starts for any selected method that calls back once a host is named.
  It is declared rather than derived: `needs_oob_host or oob_needs_dns_label`
  gives the right answer for every method shipping today and would miss one
  that called back over HTTP without requiring a host -- which is the shape
  `oob` itself would have if its host were optional.

  Two notices could now reach a run with no HTTP shape in it, and said "only
  the HTTP shapes are live" as though `oob`'s channel were the only one. They
  say "only the shapes that need no DNS are live", which is true of `oob`'s
  HTTP probes and of `deser`'s shape oracle alike. The message for an
  unbindable HTTP port no longer names `lookup` as the reason a run continues.

  `uses_oob_host` is the default answer rather than the answer. Whether a
  method calls back can depend on its own flags: `--deser-formats` selects the
  ecosystems, and three of the five -- `php`, `dotnet`, `python_pickle` --
  ship no DNS gadget at all. So both callers ask `builds_callback_probes()` on
  a configured instance instead of reading the class. `--deser-formats php`
  with an address no longer draws a notice blaming the address, because there
  was no callback probe to lose and a delegated domain could not have helped;
  and it no longer starts a listener that nothing would reach.

  Whether the host's *form* is one a method can use is a second question,
  `can_use_oob_host()`, and only the gate asks it. A listener bound for
  `--methods deser --oob-host 10.0.0.9` receives nothing -- `build_probes`
  drops an address and sends no gadget -- and the run announced "the target
  will open outbound connections" directly beneath the notice saying those
  probes are not sent. It stays out of `builds_callback_probes()`, because the
  stranded notice is *about* the address and an address test there would
  silence it for the one case it exists to report.

  `lookup` with an address stops getting a listener too. It built no probes
  with one either way, so nothing is lost, and the stranded notice says more
  about that run than the port-53 warnings it no longer reaches.

  A flaky test met on the way, fixed here because it would have bitten CI
  sooner or later: the fake parsing endpoint behind the `deser` shape
  differential sniffed one byte (`raw[4:5] not in (b"t", b"s")`) to decide
  whether a stream was well-formed. The `noise` form is the format's magic
  followed by random characters, so it passed that check about once in 500
  runs -- measured at 398 in 200,000 -- all three forms answered alike, and
  the oracle's correct `negative` failed a test that wanted `needs-review`.
  The endpoint now reads TC_STRING the way a parser does, a two-byte length
  followed by exactly that many bytes: 0 collisions in 500,000 seeds. Seeding
  the test's RNG would have hidden it instead, and would have gone on hiding a
  real regression in how the noise form is built.

  This is the second half of #94, found while fixing the first and reported as
  #98 rather than folded into #97: same defect -- probes sent that no callback
  could follow -- reached by a different route. The format-dependent part came
  from an automated review of #97 and the host-form part from one of this
  change, both verified before being accepted.

## [2.45.2] — 2026-09-24

### Fixed

- **`deser` fired DNS gadgets at a host that could not resolve, and the warning
  built for exactly that stayed quiet.** `--oob-host` takes a delegated name or
  an address. `oob` uses either: given an address it drops its DNS shapes and
  carries the token in a URL path instead. `lookup` refuses an address
  outright, because a lookup expression has nowhere else to put one.
  `DeserSink` had neither behaviour -- it built `<token>.10.0.0.9` and sent it,
  a real request the target answered from which no callback could follow by
  construction, and then capped at `needs-review` without saying why.

  `oob_channel_warnings` is the function that exists to say a DNS channel is
  structurally dead. It returned early on an address literal, reasoning that
  such a run "never builds DNS probes and has nothing to warn about" -- true of
  `oob`, and written when `oob` was the only method taking the flag. So the one
  mechanism that could have reported this was the one place it was ruled out.

  Both halves are fixed together, because either alone still ships the problem.
  `deser` treats an address as no host and sends its shape oracle alone, which
  is what it can prove without a listener anyway. The notice moves into
  `oob_address_strands`, which names the methods an address stranded and the
  tier that puts out of reach, read off each class.

  It is a separate function rather than another branch of
  `oob_channel_warnings` because the two answer different questions at
  different times. "Can the DNS shapes reach this listener" is only worth
  asking once a listener exists, and that block runs only for a method that
  *requires* a callback host. `deser` does not require one, so it never
  reaches that block -- a notice left there could not have fired for the
  method that prompted it. The new check runs on every verification run that
  names a host.

  Which methods those are is a class attribute now, `oob_needs_dns_label`,
  declared beside `needs_oob_host`. Deciding it at the one place that asked is
  how the two drifted apart to begin with.

  The test that pinned the old silence asserted "no DNS shape is ever built" --
  a claim about `oob` wearing the shape of a claim about the flag. Its scope
  narrows to `oob`, and the stranded case gets tests of its own.

  Found while verifying an automated review finding on #93; reported as #94 and
  deliberately kept out of that documentation-only PR.

## [2.45.1] — 2026-09-24

### Fixed

- **`--max-payloads` is a bound on requests, and it was being checked after
  they had been sent.** The cap was measured against the number of result
  *rows*. For a method that answers from each probe those are the same number,
  so nothing showed. An aggregate method reports one row however many probes it
  cost, so the whole series went out and the cap noticed afterwards:

  | `--max-payloads 1` | the cost line said | requests sent |
  |---|---|---|
  | `reflected`, `eval` | 1 | 1 |
  | `time` | 1 | **12** |
  | `deser` | 1 | **15** |
  | `boolean` | 1 | **27** |

  A clean split: every aggregate method overran and no per-probe method did.
  That line is the only thing an operator bounding a monitored engagement has
  to go on before the traffic starts, and it was wrong in the direction that
  matters — under, not over.

  Rows were the wrong meter in a second way, which the first fix exposed. A
  series the budget declines costs requests and produces no row at all, so the
  next carrier recomputed the same allowance and fired again — `time` at
  `--max-payloads 5` sent 4 requests per carrier with the cap never moving. And
  in a mixed run, a per-probe method never saw what an aggregate one had
  already spent: `boolean,eval` at 30 sent 56. The budget is counted in
  requests for the whole call now. Swept across every method this build can run
  without a callback host, alone and in combination, at seven caps: 63
  combinations, worst overrun 0.

- **A measurement that cannot be finished is no longer started.** What a budget
  may do to a series depends on where the method's answer lives, and the class
  already knows: `DetectionMethod.decides_per_probe()` reads it from whether
  the class overrides `confirm_each`, rather than from a list of names that
  would go stale like every other one in this repository.

  Where each probe answers — `deser`, `lookup`, `oob` — running out of budget
  stops the series and the probes already sent keep their verdicts. Where only
  the series answers — `time`, `boolean` — a part of one is not a weaker answer
  but a wrong one: `time` reports `negative` from a screen with no regression
  behind it and from a regression short of four samples, and a `boolean` series
  whose anchors never went out reads the same way. Both are false cleans, and
  the budget would have been manufacturing them. So a wave that does not fit
  abandons the measurement rather than cutting it short.

- **An abandoned measurement leaves an `inconclusive` row, not a silence.**
  Dropping it quietly let the *other* carriers describe the run, and the other
  carriers are the ones with nothing to find: measured at `--max-payloads 12`
  against a sink that honours an injected sleep, the unix carrier's regression
  was abandoned for budget and a windows carrier's honest "no separator
  delayed" was the only row left — so the run reported `negative` for a target
  that was vulnerable. `inconclusive` is what an abandoned measurement is in
  the word the tool already uses, and it outranks `negative` in the run
  verdict. Swept across 31 caps against a sink that really does delay: no cap
  reports it clean, and none overruns.

- **What the budget declined is reported by name**, in a sixth run-wide tally
  beside the profile drops, the safety holds, the reach notes, the settled
  carriers and the refusals. A ladder that shrinks quietly is indistinguishable
  from a target with nothing to find:

  ```
  [detect] --max-payloads held back 1 measurement(s) that could not have reached a
           verdict within the budget:
  [detect]   1 x boolean/raw needs 7 requests to reach a verdict and --max-payloads left 3
  [!] No probes were built, so NOTHING WAS TESTED - this is not a negative result.
  ```

- **The cost line and the run make the same decision.** `estimate_detection_probes`
  applies the same all-or-nothing rule, so under a cap the figure printed before
  the traffic is the traffic. Uncapped it stays a floor by documented design — a
  wave a method picks after seeing its own timings cannot be predicted from
  there.

- **`sent N probes` is a claim about what the target received**, and it was
  counting result rows. Those are the same number for a method that answers
  from each probe, which is why it read true for so long -- but an aggregate
  method reports one row for a whole series, so a `time` run that put 20
  requests on a target announced 5, and a measurement this release declines
  would have announced one probe for traffic that never left. Both the run
  summary and the per-point line report deliveries now, with the result count
  beside them.

  One figure in the 2.45.0 entry below came from that line and was mislabelled
  with it. Re-measured against the same sink: `--methods reflected,eval,time`
  put **2883** requests on the target, not 2426, which was the number of
  results. Every one of them was still `negative`, so the claim stands; the
  number did not.

- **An evasion retry is a request, and the meter could not see it.** `_escalate`
  fired without incrementing `delivered_probes`, so retries were traffic
  outside the bound this release makes real: measured at `--max-payloads 5
  --evade high` against a filter that refuses whitespace, the target received
  12 requests and the run recorded 5. Counting them was half the fix. The other
  half is that the budget is checked *per rung* rather than once before the
  ladder -- one refused probe is retried at `low` and again at `high`, so it
  can cost three requests, and a check at the call site alone still overshot by
  one at `--max-payloads 10 --evade high`. Swept over caps 1 to 25 at all three
  evasion settings: 75 combinations, no overrun, and the counter equal to the
  requests the target actually received in every one.

### Security

No authorization, deny-by-default or matrix-evaluation boundary moves, and
nothing widens `confirmed`. The effect is one-way: fewer requests than before,
and a run that could not afford to test something now says so instead of
reporting it clean.

## [2.45.0] — 2026-09-23

### Added

- **`--methods boolean` — a sink that evaluates a predicate and renders nothing
  of it.** MongoDB `$where` is the shape, and this repository has carried the
  note for two releases: a JS sandbox with no shell, no egress and no value in
  the response, only a document set that a predicate narrows. Every shipped
  oracle is structurally blind to it. Measured against exactly that sink:

  ```
  [detect] methods: reflected, eval, time
  [detect] sent 2426 probes: negative=2426
  ```

  2426 requests and a clean negative on a target that evaluates whatever it is
  handed. The new method reads the one channel left — whether the *shape* of the
  response changed between a true predicate and a false one.

  **It is `needs-review` and there is no path from here to `confirmed`.** Not
  because the signal is weak, but because of what it cannot distinguish: against
  a sandboxed `eval` sink and against a plain SQLite comparison it produced an
  identical clean differential in 40 runs each, and a query engine comparing two
  numbers is not remote code execution. Extracting a locally computed product
  bit by bit through the channel was tried and does not fix it — it recovers the
  product through both sinks alike, for about 80 requests and a string function
  a sandbox may well deny.

  **The naive form of this oracle is unusable**, which is why none of it is.
  `1==1` against `1==2`, with a changed response read as a finding, called a
  target that only *reflected* its input vulnerable in 40 runs out of 40, and
  one whose response merely wobbled in 32 of 40. Four guards, each a measured
  false-finding rate rather than a precaution:

  - **Compare structure, not the body and not its length.** A reflected payload
    lands in the text between two tags, and the text between two tags is what
    the signature throws away. A length-based signature claimed a differential
    in 13 of 25 runs against a reflect-only target; comparing raw bodies was
    unusable outright, reading `unstable` in 25 of 25 runs against a target that
    *was* vulnerable, because one CSRF token makes every response unique.
  - **Several independently randomised pairs, not one.** Against a target whose
    response varies on its own, one pair claimed a differential in 46 of 200
    runs; two claimed none in 200. `--probe-depth quick` trades four pairs for
    two and never for one.
  - **Randomised firing order.** A target that never reads the payload but
    degrades part-way through a run splits an ordered true-then-false series
    perfectly: at the worst point of a swept degradation, 100 false findings out
    of 100.
  - **An anchor before and after the series, each a different true predicate.**
    Shuffling alone still left 2 in 100, which is just the chance a shuffle
    lands separable. Re-measuring the channel afterwards caught it 100 times in
    100, because a target that moved during the series cannot answer the
    closing anchor the way it answered the opening one. Sending *one* anchor
    payload three times does not merely weaken that: a cache keyed on the query
    string answers the repeats from its store, so the closing anchor agrees
    with the opening one whatever the target did in between. Measured against
    an input-blind target that degrades mid-series, identical anchors caught it
    in 36 of 39 runs live and in 0 of 39 behind a cache. Every probe payload is
    unique, so nothing else in the series is replayable.

  With every guard on, a genuinely evaluating target still read as a
  differential in 100 runs of 100.

- **A channel that cannot carry one bit is `inconclusive`, never `negative`.**
  If the same probe draws two different shapes, or the shape moves while the
  series is being fired, the run says so. `negative` asserts the probes reached
  the target and found nothing; here they reached it and no answer could be read
  out of them, which is the same false clean `blocked` and `nothing-tested`
  exist to prevent, one oracle further in. No new verdict: there are still nine.

- **`response_shape()`** — a response reduced to its structure, with everything
  it said removed. Three readings, because a response is one of three things and
  the wrong reading is not a near miss: a JSON document keeps its keys, nesting
  and list lengths and drops every scalar; markup keeps its tag skeleton;
  anything else keeps one marker per word per line. Measured on a JSON sink, the
  markup reading was unusable — `unstable` in 25 of 25 runs — and the shape tree
  read the differential in 25 of 25.

### Changed

- **`CODE_POSITION_CONTEXTS`** names the contexts that carry the injected value
  as code rather than as a value, and `boolean` is offered every other one. The
  first cut of this asked whether the context had a break-out prefix at all, and
  got both halves wrong: it refused `attribute`, `attribute_unquoted`,
  `xml_cdata` and `yaml`, whose delimiters open and close *around* the value and
  leave a predicate exactly where a predicate belongs, and it offered
  `unix_shell`, `windows_cmd` and `powershell`, which have no delimiters at all
  and run the value as a command. The suite enumerates both sides, so a context
  added to the corpus fails until somebody decides which one it is on.

- **`costly` now asks whether one probe buys an *answer*, not whether it costs
  more than one response.** The two were the same question while every method's
  probe was also its unit of information. `boolean` is the first where they come
  apart: each of its probes is one ordinary request and none of them means
  anything alone, because the answer is the partition across the whole series.
  Read the old way it would have landed in the wave the enumeration driver runs
  *first* — the one that exists to be answered cheaply — ahead of `reflected`
  and `eval` and spending the same per-question budget, at 27 requests before it
  could say a word. It sits with `time` instead, and the suite now holds every
  aggregate method to that.

### Security

- **The `OR` connectives ship behind `--verify-active-risk stateful`.** A
  predicate probe breaks out of a condition the application already wrote, and
  the connective is this method's command separator. `AND` differentiates only
  where the application's own predicate is true and `OR` only where it is false,
  so they are complements and dropping `OR` is a blind spot rather than a
  saving. But a true predicate `OR`-ed into a `DELETE … WHERE` took a table from
  3 rows to 0, where the same predicate `AND`-ed into it left all 3 — so it goes
  at the top rung, held back by default, with the run naming every shape it held
  and the flag that sends it. `AND` and the bare form stay `safe` and change
  nothing.

- **Nothing widens `confirmed`.** The new method's ceiling is one tier below it
  and the suite holds that as behaviour, not as an attribute: `confirm_series`
  is driven across 200 series including the perfect one, and none of them
  reaches `confirmed`.

## [2.44.0] — 2026-09-23

### Fixed

- **`--evade low` substituted inside quoted programs and broke them.** Every
  space became `${IFS}`, including the ones inside `awk 'BEGIN{print "RK" a+b
  "RK"}'` — and inside single quotes `${IFS}` is literal text, not an
  expansion, so awk was handed `BEGIN{print${IFS}"RK"...` and answered with a
  syntax error.

  Measured shape by shape against an unfiltered target: **8 probe shapes that
  the canonical form executes broke at the rung, and none improved.** The
  substitution stops at a quote now. Double quotes are left alone from the
  other side — `${IFS}` *does* expand inside them, so substituting there would
  change the string the target computes rather than the spacing around it.

### Changed

- **A rung is a retry for a refused probe, not a posture for the run.** It was
  applied to every probe regardless of whether anything was being filtered,
  which is a pure loss on a target with no filter. Against a filter that blocks
  whitespace it turned 1 confirmation into 5; against an unfiltered target it
  now costs **zero** extra requests, because nothing was refused.

  `--evade` is therefore a **ceiling**. Every probe goes out canonical, and
  only a refused one is retried, up to that ceiling — at most one request per
  rung. The ladder a run builds no longer depends on the rung at all: all three
  settings build the same 42 probes, of which the same 32 execute. Before, the
  rung built a smaller ladder and 13 fewer of its probes ran.

  The run reports how many retries it made and which rung got through, whatever
  it concluded — including a run that confirmed, where the retry is the reason
  it did.

### Added

- **A second evasion rung, `high`.** The measurement turned up two classes of
  filter and the shipped rung only addressed one. `low` removes whitespace;
  `high` also splits the command word with an expansion that vanishes
  (`ec$@ho`), for a filter matching command names. It is applied before the
  whitespace substitution, because afterwards the split lands inside `${IFS}`
  and makes `${I$@FS}` — neither an expansion nor a command.

  Four boundaries the retry has to respect, each of which was a way to turn a
  vulnerable target into a `negative` — worse than the `blocked` the rung sits
  beside, because `blocked` at least says the run learned nothing:

  - **Unix shell probes only.** `${IFS}` and `$@` are POSIX. A cmd.exe probe
    rewritten with them loses its spaces, so a whitespace filter answers 200
    and the retry counts as a win while cmd.exe cannot run it.
  - **A break-out context opens by *closing* a quote.** Reading that leading
    quote as an opener left `'; echo …` untouched, so the rung did nothing on
    exactly the contexts a filter is most likely to sit in front of.
  - **A followup is read again after a retry that lands.** `file` writes its
    token on the request that arrives, so a body read before the retry is a
    read of a file that did not exist yet.
  - **A redirect is never retried.** The build-time transform took an explicit
    `evade=False` for these, and that parameter stopped doing anything when the
    rung became a retry — a guard lost in the move, restored where the retry
    now happens.

  The aggregate methods escalate too. `time`, `oob`, `lookup` and `deser` take a
  different branch, and leaving it out meant the documented ceiling did nothing
  for four of the eight methods — the same branch, and the same omission, as the
  refusal check one change earlier.

## [2.43.0] — 2026-09-23

### Added

- **A ninth verdict: `blocked`.** A run whose payloads a filter refuses has
  learned nothing about the sink, and it used to say otherwise. Measured
  against a real command injection behind a filter that 403s a space or a
  separator:

  ```
  before:  sent 10 probes: negative=10
  after:   sent 10 probes: blocked=10
  ```

  `negative` asserts that the probes **reached** the target — the project's own
  tier rule says so. They reached a filter. That is the same false clean
  `nothing-tested` exists to prevent, one level further in.

  **The signal is differential**, like everything else this tool decides: the
  payload-free control got through and the probe did not, so what was refused
  is the payload. An endpoint answering 403 to everything — an auth wall, a
  path that does not exist for this session — refuses the control too and is
  not mistaken for a filter. Verified against exactly that case.

  4xx only. A 5xx is as likely to be the payload *breaking* the application,
  which means it reached something, and reading that as blocked would hide the
  one response saying the sink is live. No vendor list and no block-page
  fingerprints: a status the control did not get is the whole signal.

  A run where **some** probes got through stays a real `negative` — the sink
  saw those — and the refusals are reported either way.

  **A refusal never unmakes evidence.** Only a `negative` is replaced, because
  it is the only verdict a refusal contradicts. An application can execute the
  payload and then answer 400 with the output in its body, and the oracle has
  already proven execution from a value random to that probe; overwriting that
  would turn demonstrated RCE into a false negative, which is worse than the
  false clean this verdict removes.

  **Every method is covered, including the three that decide per probe from a
  series.** `oob`, `lookup` and `deser` take a different branch, which returned
  before refusal was considered — so a callback run whose every probe was
  refused reported `negative` for each of them, because no callback arrived.

  Refusals are counted in **requests**, like the status tally beside them: an
  aggregate method fires a whole ladder and reports one row, so counting rows
  described the same run with different arithmetic and hid a partly filtered
  series entirely.

### Fixed

- **The advice on a filtered run pointed at the wrong thing entirely.** "The
  target may be patched" reads as a clean bill of health for a target that was
  never reached; the blind-sink list names methods a filter refuses in exactly
  the same way; and the second-order line said the target *accepted* an input
  it had in fact rejected with a 403. None of the three fires on a refused run
  now. It is replaced by what was actually observed, with the flags that change
  the payload's shape.

## [2.42.0] — 2026-09-23

### Added

- **A run that confirms nothing now names the second-order oracle.** Measured
  against a target that stores on one endpoint and renders through a shell on
  another — a real RCE — every probe read `negative`, and the run answered with
  four methods that are all negative there too, because the execution does not
  happen on the request being measured:

  ```
  --methods time   -> negative=4
  --observe-url    -> confirmed, first run
  ```

  The one flag that works was named nowhere. It is named now, and **not gated
  on which methods have run**: the blind-sink list is, so an operator who had
  already tried the expensive methods — exactly the one with nothing left but
  second order — was told only that the target might be patched.

  The wording follows what the run observed rather than what it assumes. Input
  returned verbatim means a sink that reflects without executing; input that
  never came back means this response cannot show what became of it; and a run
  of aggregate methods alone, which record no per-probe observation, claims
  neither. A swallowed input is equally a blind sink or a stored one — `ping
  <input> >/dev/null` returns nothing either — so both are named and neither is
  picked.

- **Whether the target returned the input is recorded on every probe.** It was
  already computed on the confirmed path, where it becomes "target also
  reflects the payload verbatim"; a negative probe never looked, and the
  negative run is the one that has to say what it saw.

  Measured against the payload that actually went out. A carrier that
  multiplies through a filter never spells the joined `a*b` out — Liquid sends
  `{{ a | times: b }}` and Django `{% widthratio a 1 b %}` — so an endpoint
  echoing the whole payload recorded a measured `False`, and a target profile
  filtering the `*` shapes leaves only those, at which point the run would
  report "returned none of it" about a target that returned everything.

  Recorded only when there was a response to look at. A delivery error is not
  an observation, and a `False` for one would put an unmeasured claim exactly
  where the unobserved branch belongs.

## [2.41.0] — 2026-09-23

### Fixed

- **A candidate that confirmed RCE was never asked whether it was also a
  deserialization or lookup sink.** The enumeration driver split the methods
  into a cheap wave and an expensive one and skipped the expensive wave once
  execution was proven — reasonable for `time` and `oob`, which would only put
  a second name on one finding, and wrong for `lookup` and `deser`, which
  report *different properties* with their own remediation. They sat on the
  expensive side of a hand-written set of names, so the answer was never asked
  for and never reported.

  The split now comes from the tier each method declares. Anything reporting
  `confirmed` or `needs-review` is answering *did this target execute my
  input*; anything else is a different question and is never skipped for an
  answer to that one.

- **`--max-payloads` is spent per question, not per wave and not per
  candidate.** Per wave it quietly doubled: a run capped at 5 sent 10 probes to
  every candidate that did not confirm, while the cost line printed before any
  traffic said 5. Bounding the candidate instead starves the different
  question — the cheap methods eat the whole allowance and `deser` never runs,
  which is the same finding lost by another route. Every method asking about
  execution now shares one allowance, each different property gets its own, and
  the cost line names how many questions are being asked — and **sums** the
  estimate across them. Counting the cap once while the run grants it per
  question advertised 44 requests for a run that sent 80, which is wrong in
  the direction that matters for the operator bounding a monitored engagement.

- **A second-order confirmation settles its carrier too.** With `--observe-url`
  a probe can read negative in the response it drew and `confirmed` on the
  observed channel a moment later. The stop was decided from the pre-poll
  verdict, so the carrier kept probing after it had in fact confirmed —
  spending the budget the stop exists to hand to carriers not yet examined,
  which is the coverage loss this change was written to remove, reappearing on
  the one oracle that needs a second request to answer.

### Changed

- **A carrier that has confirmed stops there** (`--confirm-depth first`, the
  new default). One carrier is one method in one environment and context, and
  once it has confirmed every further shape of it can only say the same thing
  again.

  Measured against an executing target: one candidate spent 115 of its 120
  probes after the first confirmation, and printed 32 confirmations of which 29
  were duplicates inside a single carrier. Those probes were not idle — they
  were spent instead of reaching carriers never examined at all. At the same
  budget the run went from **4 carriers examined to 23**, and from **4
  environments reached to 9**. This buys coverage rather than saving requests.

  The stop is per carrier and **never** per candidate: a candidate may confirm
  as `unix` while a later `nodejs` carrier is the only thing a different target
  would have shown. `--confirm-depth every` maps every shape a sink accepts,
  which is what writing a proof of concept by hand needs, and the run reports
  how many shapes it held back and which carriers stopped — a fourth tally
  beside the profile drops, the safety holds and the reach notes, because it
  says a fourth thing: the probe could have been sent and had nothing left to
  establish.

- **A method declares what one of its probes costs.** `CHEAP_DETECTION_METHODS`
  was a set literal; it is now derived from a `costly` attribute each class sets
  for its own reason — a real sleep, a wait for a callback, a second fetch.
  Every hand-written list naming methods in this repository has gone stale, and
  this one had put `lookup` and `deser` where being skipped cost findings.

## [2.40.0] — 2026-09-22

### Added

- **A carrier may take the operands apart, and two engines need it.** Every
  expression carrier until now substituted `__EXPR__` — the joined `a*b` —
  which quietly assumed the engine has an arithmetic operator. Two widely
  deployed ones do not, and both were measured as false negatives:

  ```
  liquid    every bare form missing; {{ 45013 | times: 45989 }}     -> 2070102857
  django    every bare form missing; {% widthratio 45013 1 45989 %} -> 2070102857
  ```

  Liquid multiplies with a filter and Django with a tag, so neither form can be
  written as a single expression — an application that really does evaluate the
  template was reported `negative`, which is the same shape as `oob` against a
  `${jndi:...}` sink: probes that reach the target and cannot speak its
  language. A carrier template may now use `__A__` and `__B__` as well as
  `__EXPR__`.

  Neither payload contains the product, so a target that merely echoes the
  payload still cannot read as `confirmed`. A test pins that for every shipped
  carrier.

### Changed

- **A carrier template not parameterised by both operands is skipped, not
  sent.** With no token at all it renders the same constant every probe; with
  only one operand the target is never handed the other, so nothing it can
  compute is the product RCEKit is looking for. Either way the product would
  not be evidence the target computed anything — and a probe that cannot
  confirm still counts toward the coverage a run reports, which is the part
  that matters more than the wasted request.

- **`--eval-engines` names every carrier the corpus ships.** Its help listed
  three engines by hand and two were added. An operator narrowing that flag
  reads the list and nothing else, so a stale one says an engine needs no
  carrier when it does, and they cut the only probe that could have confirmed
  it. A test now holds the help text to the corpus.

- **What the survey measured and did not ship is recorded too.**
  `eval_carrier_survey` in the corpus now names the engines that need no
  carrier — nunjucks 3.2.4, tornado 6.5.10, mako 1.4.1, chameleon 4.6.0,
  smarty 5.8.4 and Ruby's ERB all return the product from a bare form — and
  those that are
  out of reach. Handlebars 4.7.9 fails every bare form and, being logic-less
  with no built-in arithmetic helper, has no template text that computes a
  product at all. Go `text/template` 1.23 fails every bare form too, and the
  only forms that do return the product — `{{printf "%d" <product>}}` and
  `{{<product>}}` — hand the target the answer, so a target that merely echoed
  them would read as `confirmed`. That is the rule a carrier lives under: **a
  carrier may not carry its own result.**

  Saying so is worth more than a carrier that cannot work, and it stops the
  next person re-running the same survey — or shipping the Go form, which the
  survey itself produced and which looks like a carrier until you ask what an
  echoing target would return.

## [2.39.0] — 2026-09-22

### Added

- **Every part of a multipart body is an injection point.** None of them were
  before. The form branch matched on `=` appearing anywhere in the body, so a
  `multipart/form-data` capture was split on `&` and yielded exactly one
  candidate, named after a `Content-Disposition` line:

  ```
  form | '--X\r\nContent-Disposition: form-data; name' | body param '...'
  ```

  Every probe for that point rewrote a *part header*, so it could confirm
  nothing, while `user`, `avatar` and `note` — the fields the form actually
  posts — were never reached. The run still printed a point and a probe count,
  which is the part that matters: coverage reported and not delivered reads
  exactly like a clean target.

  Several parts may post under one name — a multi-file input and a checkbox
  array both do — so a part is addressed by its **index**, as a JSON leaf is
  addressed by its token path. Addressing by name alone rewrote the first part
  for every candidate, which is the same failure one level further in: three
  files, three points, the first file probed three times and the other two
  never touched.

  `multipart` is now its own kind, recognised from `Content-Type` and decided
  before the form branch can see the body. A file part is a candidate too — its
  content is the value under test, while its `filename` and `Content-Type` stay
  as captured. Verified end to end against a target that parses with the
  standard library's MIME parser: `multipart field 'note': confirmed`, with the
  non-vulnerable `user` field `negative` beside it.

### Changed

- **A GraphQL request is ordered by what can actually confirm.** Its variables
  were already enumerated — they are JSON leaves — but they were tried in
  document order alongside `query` and `operationName`, and those two cannot
  confirm anything. A payload in `query` *replaces* the operation document, so
  the server answers with a parse error before a resolver runs, and
  `operationName` then names an operation that is no longer there. On the
  capture this was measured against they were two points of five, each one a
  full probe ladder.

  They are moved behind the variables, **not dropped**. A server that logs the
  query document before parsing it is reachable through exactly that field,
  which is the route Log4Shell took through access logs, so a full run still
  tests both and `--max-points` now cuts the least likely to pay first. A plain
  `{"query": ...}` body with no `variables` is left in document order: it is as
  likely to be a search API, and there the query field is the one worth testing.
  Carrying both keys is not enough either — the `query` string has to open like
  a GraphQL document, so `{"query": "red shoes", "variables": {...}}` keeps its
  real injection point where a bounded `--max-points` run will still reach it.

### Fixed

- **The verdict table was missing a verdict.** The README said "seven verdicts
  that are never collapsed into each other" and listed seven, while the tool
  reports eight: `lookup-sink` was absent from the one table whose whole job is
  to enumerate them — in a README that uses the word two tables higher, in the
  Log4Shell CVE row, and again in the methods table. The sentence counted the
  rows the table had rather than the verdicts there are, so the omission never
  contradicted itself and nothing failed.

  Found by reading the README end to end for this change. A test now reads the
  table against `DETECTION_METHODS`, so a verdict a method declares and the
  table does not carry is a failure rather than a silence.

- **A multipart body now goes out with the line endings it needs.** `-r`
  normalises the whole request to LF, so the CRLF delimiters RFC 2046 requires
  were gone by the time anything was sent. Bodies rendered for a multipart point
  are re-serialised canonically — probe and payload-free control alike, so the
  two differ in the field under test and in nothing else. Part content is left
  character for character, so a lone newline inside an uploaded text file
  survives.

## [2.38.0] — 2026-09-21

### Added

- **A probe shape may reach past the run's tier and be sent anyway**, when its
  effect is one the run undoes by saying it happened. `reaches_past` is that
  declaration, beside `safety`, which stays for an effect a notice cannot take
  back.

  Reach wins where the two pull against each other. Detection the tool could
  have done and did not is a false negative wearing a safety label, and it
  costs more than the noise it saves.

  `deser`'s DNS gadget is the first of these, and closes an inconsistency
  recorded a version ago: it makes the target resolve a name -- the very thing
  `oob` and `lookup` are refused for at `safe` -- while its only gate was
  `--oob-host`. Holding it back would have sent fewer probes at the default
  tier. It goes, and the run reports how far it reached.

  Three tallies now, because they say three different things and one number
  would state the wrong one about all of them: the profile dropped it (it could
  not have reached the sink), the tier held it (it could, and was not sent), or
  it reached past the tier (it was sent, further than asked).

  `lookup`'s `ldap://` and `rmi://` are the edge the rule has, and stay at
  `stateful`: a class fetched from an address RCEKit did not choose is not
  something a notice takes back.

- **Two worked examples in the README's Quick start**, because the fullest run
  RCEKit can make was not shown anywhere near the front.

  The first is a captured request: most sinks worth testing sit behind a POST
  with a session cookie, a content type and a body, and `--verify-url` carries
  none of that. The second is everything the tool has -- injection-point
  enumeration across every value in that request, every method, callbacks, the
  top rung -- with a table of what each flag opens up and the cost line that
  prints before it fires.

  Both were run before being written down. The point the Quick start never
  made: `--auto-params` needs `-r`, so the fullest run is not reachable from a
  URL at all, which is worth knowing before concluding a target is clean.

## [2.37.0] — 2026-09-20

### Added

- **A detection method declares the risk rung it needs**, and the engine reads
  it. `SAFETY_ORDER` has labelled corpus payloads `safe` / `intrusive` /
  `stateful` from the start and the query-language bridges followed; detection
  methods did not. Each risky one was gated by a hand-written branch in
  `main()` naming it, so a new method meant remembering to add another -- and a
  probe shape with nowhere to declare its rung was deleted rather than gated.

  | method | rung | |
  |---|---|---|
  | `reflected`, `eval`, `time`, `deser` | `safe` | compute, delay, or parse |
  | `oob`, `lookup` | `intrusive` | makes the target open outbound connections |
  | `file`, `write` | `stateful` | writes to the target |

  `file` and `write` are gated by their own configuration rather than by the
  rung: neither does anything until a directory to write into and a URL to read
  it back from are named, which says more than a tier would, and asking for the
  flag as well would refuse a command that works today. Nothing that runs today
  stops running.

- **A probe shape may need a higher rung than its method**, so coverage that
  only makes sense at the top tier has somewhere to live instead of being
  deleted. **`--methods lookup` sends `ldap://` and `rmi://` again**, at
  `stateful`.

  They were removed in 2.36.0 on the argument that `dns://` resolves wherever
  `ldap://` would. That claim was too strong -- a filter catching the string
  `dns:` and not `ldap:`, or a trimmed runtime without the DNS provider,
  defeats it -- and a sink that takes one scheme and not the other is exactly
  the sink this method is for. The reason they were removed was real: they
  continue *past* resolution and connect to whatever address the answer named,
  which is not an address RCEKit chose. That is a rung, not a reason to drop
  coverage.

- **The run says what the rung held back**, counted apart from the target
  profile's drops and with the flag that would send it. The two say different
  things: a profile drop means the probe *could not have* reached the sink,
  while this means it could and the operator chose not to send it. Reporting
  them together would state the first about the second.

- **A method declares the weaker tiers it really reports**, not only its
  ceiling. `write` reports `needs-review` for a file that is served but not
  interpreted and `deser` for a shape fingerprint, and three separate places
  had to know that -- the documentation tests, the benchmark's expectation
  whitelist, and the advice printed after a clean in-band run. Each kept its
  own answer; the docs test exempted `needs-review` for *every* method, so
  `lookup` could name a verdict it never emits and pass.

### Changed

- **`--methods file` and `--methods write` with nothing configured now say
  so by name.** They were simply not applicable before, so the run built no
  probes and reported `nothing-tested` -- which is the quietest way this tool
  can fail and reads much like a clean target.

- **`docs/reference.md` carries a `Rung` column**, held against the class by a
  test. The tier column already was; this is the same claim one column over.

### Fixed

- **A config-gated method is not re-gated by the rung at runtime.** The
  pre-flight lets `--methods file --webroot ... --web-base-url ...` through
  because the configuration is the gate, but the probe filter read the run's
  default `safe` ceiling and held every probe inheriting the method's
  `stateful` rung. The CLI accepted a documented invocation and then reported
  `nothing-tested` -- the quietest way this tool can fail, and the thing the
  rung work was supposed to remove rather than add.

  Nothing caught it because every `file` test builds the method's config
  directly, without `max_safety`, so the ceiling fell back to the method's own
  rung and the probes went out. A run through the CLI with the channel
  configured is the one thing that would have, and there is one now.

- **The cost estimate applies the risk tier as well as the target profile.** It
  counted every shape a method built, so once a rung could narrow a method the
  pre-flight figure over-counted -- three times over for `lookup` at the
  default tier, which is exactly the operator who narrowed the run on purpose.
  Both paths share one predicate now, and it counts nothing, so an estimate
  never moves the numbers the report prints.

## [2.36.0] — 2026-09-19

### Added

- **`--methods lookup`: confirmation for an expression-lookup sink**, the shape
  Log4Shell has, where the sink resolves a URI instead of running a command.

  `oob` could not reach one. Its `applicable` does admit `java` -- a Java
  application can shell out, so the environment is genuinely shell-capable --
  but every probe it builds is a shell command: `nslookup`, `curl`, `certutil`,
  `iwr`. A sink that interpolates `${jndi:...}` runs none of them, so the method
  applied, sent its whole ladder, and came back `negative` on a target that is
  exploitable. The README's Log4Shell row rested on the standalone listener and
  a generated payload file, which produce no verdict row at all, so nothing in
  the engine could reproduce that claim.

  The probes are lookups and nothing else, and they depend on the injection
  context rather than the environment, exactly as `eval`'s do. The oracle is the
  one `oob` already uses: a token the target could only have learned by
  resolving what it was handed. The expression resolves `<token>.<host>`, so
  the in-process DNS listener is the entire apparatus -- no LDAP or RMI server
  is needed, and none is started.

  **It reports `lookup-sink`, never `confirmed`.** A callback proves the sink
  resolved a URI RCEKit chose -- that it evaluated the expression it was handed.
  It does not prove the target ran attacker code: Log4Shell becomes RCE when the
  LDAP server answers with a loadable class. So the method gets its own
  proven-sink tier beside `deserialization-sink`, with its own section in the
  report, and `confirmed` keeps meaning executed.

  **Only `jndi:dns://` is sent, and that is the security property rather than a
  shortcut.** A name lookup can be nothing else. `ldap://` and `rmi://` continue
  *past* resolution and open a connection to whatever address the answer named
  -- by default `127.0.0.1`, which is the target's own loopback. Whatever
  replies on :389 or :1099 is not RCEKit, so a reference could come back and a
  class be instantiated: the tool would have crossed the line this method exists
  to stop short of, having promised it had not. Dropping the two schemes also
  costs no coverage -- `DnsContextFactory` ships in the JDK, so `dns://`
  resolves wherever `ldap://` would, and on 2.15.0 it still resolves where
  `ldap://` no longer does. The proof is the callback and the finding is "this
  sink resolved a URI I chose" -- the same line `deser` draws, drawn here before
  it can be crossed.

  Behind the same two gates as `oob`, and sharing its listener: it needs
  `--oob-host`, and it is held back at the default safety tier because it makes
  the target open outbound connections. Without `--oob-host` it builds no probes
  at all, which the engine reports as `nothing-tested` -- never `negative`. An
  address literal is a literal whichever family it is from: `::1` and `[::1]`
  build nothing, the same as `10.0.0.1`, because a token can only ride in a DNS
  label. `blind_sink_advice` names the method as proving a lookup sink and not
  execution, in a list where `oob` and `file` mean confirmed execution, and the
  README's Log4Shell demo heading says `lookup-sink` rather than `confirmed` --
  it was left claiming execution beside the table row that no longer does.

## [2.35.5] — 2026-09-19

### Fixed

- **The `--insecure` notice describes the run it is in.** It was printed as
  soon as the flag was seen, so a generation-only run, `--doctor`, or a plain
  HTTP target all announced a TLS downgrade that never happened -- and it named
  both downgrade rungs even on an OpenSSL build that had refused one of them.
  Reporting a downgrade on a run that opened no TLS connection is the same
  defect as reporting a probe that was never sent, in the one line written to
  be an audit of the run.

  Building the context and saying so are now separate questions. The context is
  built whatever the target's scheme is -- urllib follows a redirect with the
  handler it was given, so an `http://` target that lands on a self-signed or
  legacy `https://` one needs it as much as a direct HTTPS target does. The
  notice fires once, when a connection has actually reached TLS, and lists only
  the rungs that took.

- **A benchmark case may set `timeout` to zero.** `timeout or 900.0` replaced
  an explicit `0` with the fifteen-minute default, so a case deliberately
  bounded to no time at all ran for much longer than it asked for.

## [2.35.4] — 2026-09-19

### Fixed

- **A wave the declared profile emptied is no longer read as a finished
  method.** The probe filter drops probes between the method and the wire, and
  when it emptied an adaptive method's *first* screening wave the engine took
  the empty batch for "nothing left to send" and stopped before asking for the
  next wave at all.

  An adaptive method holds separators back in waves precisely because a filter
  is expected: `time` screens two of them first and keeps `||`, `&&`, the
  newline and the bare command for a second wave. A sink that strips `;` and
  `|` removes exactly the first wave and leaves the rest intact -- and the rest
  were never sent. Measured against a sink reachable only through `&&`, the run
  reported **`negative`**: "the probes reached the target and found nothing",
  about probes that were never sent. Worse than `nothing-tested`, which is at
  least true.

  The loop now tracks what the method offered separately from what the profile
  allows to be sent, and ends only when the method itself is done. The round cap
  still bounds it, so a method whose every wave is filtered cannot spin the
  engine.

- **The unit suite runs off Linux.** The fake vulnerable sinks in the tests are
  POSIX command-injection points and every probe built for them is POSIX, but
  they were executed through `os.popen` — which is `cmd.exe` on Windows. The
  sink the test says executes did not execute, so the oracle correctly reported
  no execution and five tests failed for a reason unrelated to the code under
  test. Worse, the tests asserting a *negative* stayed green throughout: a
  broken fixture that keeps its controls passing is the failure this project
  takes seriously everywhere else. The sinks now name a POSIX `sh` explicitly;
  on Linux and macOS that is the `/bin/sh` they always used.

- **A deliberately dead target no longer costs minutes.** A closed loopback port
  answers with a RST on Linux and is silently dropped on Windows, where each
  probe waits out the SYN retry instead — measured at ~2s per probe. The
  benchmark harness's own unreachable-target case paid that for the full ladder
  twice, once for the vulnerable half and once for the control: 1800s for one
  test, longer than the other 534 together. Bounded to three probes it measures
  9.1s, and three probes prove "nothing reached the target" exactly as well as
  forty do.

- **A captured-request fixture reaches disk byte for byte.** The cleartext-capture
  tests write a raw HTTP request whose text already spells its own CRLF line
  endings, through `Path.write_text` — which on Windows translates the newline of
  each one again. The file on disk held a doubled carriage return, the parser
  found no headers, and two tests failed against a fixture that had stopped being
  an HTTP request at all.

  The third test in that class passed throughout, for the wrong reason: it
  asserts that a notice is *absent*, and a request that cannot be built prints no
  notice either. A control that stays green while its fixture rots is precisely
  what this project refuses to accept from a benchmark case, so the fixture now
  has a guard of its own. The capture is written as bytes; the `newline` argument
  that would say the same thing arrived in Python 3.10, and this project
  supports 3.8.

## [2.35.3] — 2026-09-18

The target profile an operator declares now reaches the probe ladder, not just
the corpus.

### Fixed

- **`--deny-chars` / `--max-length` reach the detection probes.** They were
  applied by `_filter_by_profile`, which drops *corpus records* — and stopped
  there. The probes a detection method builds from those records went out
  regardless, so a run that had been told "this target strips quotes" still paid
  for every quote-carrying rung of the ladder, on requests structurally unable
  to confirm. Those requests are not free: on a captured request with `-p all`
  they are the budget the next injection point never got. The filter now sits at
  the engine, where every probe passes through it — deliberately not inside
  `_wrap_variants`, because `_space_free_probes`, the query-language bridges,
  `eval`, `oob` and `deser` each build payloads without going through that
  helper, and a gate that reaches some methods and not others is the side path
  that once left `file`/`time`/`oob` unable to send the raw rung.

  Denying a character narrows the ladder rather than emptying it: a target that
  strips `;` is still probed through `|`, `||`, `&&` and the newline, which is
  what the separator table has always been for.

  Checked on the literal payload, before the delivery layer percent-encodes it
  for its injection point. That is stricter than the corpus check, which is
  applied to the encoded payload and so lets a URL-encoded quote through a quote
  filter. The layers genuinely differ: transport encoding is undone by the
  server before the value reaches the sink, so a percent-encoded quote is still
  a quote when the application's own filter sees it.

- **A profile strict enough to remove every probe reports `nothing-tested`.**
  Not `negative`, which would read as "not vulnerable" from a run that sent
  nothing. The message names the profile as the cause and the characters a probe
  would have to avoid, instead of the generic advice to widen `--environments` —
  which is not what emptied the run.

- **The cost estimate follows the profile.** `[detect] cost:` builds the probes
  and counts them, so it now counts the ones that will actually be sent. An
  estimate that ignores a filter is wrong precisely for the operator who
  narrowed the run on purpose.

### Changed

- A run that dropped probes says so, with the reason and a count per reason. A
  ladder that shrinks quietly is the one way this filter could manufacture a
  false negative, so the removal is stated rather than left to be inferred from
  the traffic.

## [2.35.2] — 2026-09-18

### Fixed

- **`--insecure` now reaches a legacy TLS stack, not just an untrusted one.**
  Turning certificate verification off is not the same as completing a
  handshake. OpenSSL 3.x ships security level 2, which refuses the key sizes and
  signature algorithms that software of the era this tool gets pointed at still
  offers — Webmin 1.910, the build the README's `reflected` row rests on,
  answers a default client with `SSLV3_ALERT_HANDSHAKE_FAILURE` and nothing
  else. Every probe then came back `error`: correct, and useless. The run was
  honest about having measured nothing, and the sink behind that handshake was
  never tested at all. Found by running the coverage benchmark, which failed at
  its readiness gate against a container that was up and answering.

  `--insecure` now also lowers the security level and the minimum protocol
  version. This does not widen exposure: with `check_hostname = False` and
  `CERT_NONE` the connection is already unauthenticated, so an active attacker
  is already unconstrained — accepting a 1024-bit key or a SHA-1 signature on
  top of that gives away nothing that was still being held. What it buys is the
  difference between testing the target and reporting that it could not be
  reached. A run without the flag is untouched and still verifies certificates.

- **The benchmark's readiness gate is as permissive as the tool it gates.**
  `wait_for_target` built its own strict context, so a case against deliberately
  old software reported "target never became ready" about a container that was
  up — a case failure with nothing wrong in it.

### Changed

- A run that passes `--insecure` states the full extent of the downgrade on its
  first line. The flag gives up more than certificate identity now, and an
  operator on a monitored engagement should read that in the transcript rather
  than infer it from the help text.

## [2.35.1] — 2026-08-21

A robustness pass over error handling: no new capability, four ways the tool
could crash or mislead on input it did not choose.

### Fixed

- **A truncated error response no longer ends the run.** Reading an
  `HTTPError`'s body happens *inside* the `except` handler, where the sibling
  `except Exception` cannot reach it — so a target that promised a
  `Content-Length` it never delivered raised `ConnectionResetError` straight out
  of `main()`, taking every probe already fired with it. The read is now
  guarded: the status still comes back, an unreadable body is reported empty.
  A body that *does* arrive is still returned in full — the 500-stack-trace
  confirmations that branch exists for are unaffected.
- **A `--target-profile` is checked before it is used.** A profile is written by
  hand, so a typo in one is ordinary; it surfaced as a traceback. A top level
  that is not a JSON object, `deny_chars` that is not text, a `max_length` that
  is not a number, a selector field that is not a list of names — each is now an
  operator-readable `[!]` message and exit 1, the same way the sink-shape fields
  already behaved. Twelve inputs that produced an `AttributeError` or a
  `TypeError` now produce a sentence.
- **A selector field given as one string means one name.** `"environments":
  "unix"` in a profile was iterated character by character, matched nothing, and
  the empty run that followed was reported as a success. A string is now split
  on commas: `"unix"` is `["unix"]`, `"raw, html"` is `["raw", "html"]`.
- **Unknown `--environments` and `--encodings` are named.** Both were silent, so
  `--environments linux` — the corpus calls it `unix` — produced an empty file
  and exit 0, indistinguishable from a target with no payloads for it. Both now
  warn and list the names that exist, as unknown contexts and categories already
  did. An empty result is also no longer announced as "Successfully generated 0
  payloads"; it says the selection matched nothing and points at the filters.
- **A callback cannot rewrite the operator's terminal.** The host and path of an
  OOB callback are chosen by the target. Printed raw, an ESC byte let that
  target colour, erase and rewrite lines — hiding a genuine `[HIT]` behind
  `\x1b[2K\r`, or forging one that never arrived. Control characters are now
  escaped for display as `\xNN`; the recorded hit and the `--listen-log` JSONL
  keep the bytes verbatim.

## [2.35.0] — 2026-08-20

### Added

- **RCEKit is installable from PyPI**: `pipx install rcekit` (or
  `pip install rcekit`) puts an `rcekit` command on PATH. Published through PyPI
  Trusted Publishing from a GitHub release — no API token, no repository secret.

  It ships as a **single-module distribution**, not a package tree. `rcekit.py`
  stays one file at the repo root and still runs alone from a `curl` on a jump
  box or an air-gapped host; installing is a second supported shape, not a
  replacement for the first.

### Changed

- **`import rcekit` no longer has side effects.** Logging was configured at
  module scope, and `logging.FileHandler` opens its file when it is constructed,
  so merely importing the module wrote `rcekit.log` into whatever directory the
  interpreter happened to be in. Handler setup moved into `configure_logging()`,
  called from `main()`. Running the CLI still writes `rcekit.log` exactly as
  before.

- **`main()` takes an optional `argv`** and returns an explicit `int`, so the
  console-script entry point is a plain zero-argument call and tests can drive
  the CLI in-process. Every exit code is unchanged.

- **The built-in corpus is no longer reported as a missing file.** With nothing
  but `rcekit.py` — an installed wheel, or the single-file copy — there is no
  `templates/` directory, the embedded corpus *is* the corpus, and the run is
  now silent about it; `--doctor` names it `built-in (embedded in rcekit.py)`
  and reports OK. A `templates/` directory that exists *without* its
  `payloads.json` still prints the notice, because that one is a real finding.
  A corpus that is present but corrupt, and an explicit `--template-file` that
  is missing or corrupt, still refuse to run and exit non-zero.

- The log file handler now runs at `DEBUG` while the console stays at `INFO`, so
  detail worth having when reconstructing a run no longer lands on the
  operator's terminal.

## [2.34.1] — 2026-08-17

Documentation only; no behaviour change.

### Changed

- **New tagline: "`confirmed` means the target executed the input. `negative`
  means the probes reached it."** The old one — "prove RCE, don't guess it" —
  claimed the tool always proves. It does not, and does not need to: the value
  is that each verdict has a mechanical meaning, in both directions. A promise
  can be broken; a definition cannot.

  Both halves name their actor and object on purpose. "Executed" alone reads as
  though *RCEKit* executed something; the claim is about the target. And
  `confirmed`/`negative` are the verdict values as the code spells them, not
  looser words like "clean".

- **The README caught up with the engine.** It still described "two verdict
  tiers" when there are seven, and the comparison table predated the last five
  releases. Rewritten around what a verdict asserts, with the tier table as the
  centrepiece and a section on the half no other tool has: `error` and
  `nothing-tested` exist so a run that tested nothing is never reported as
  clean.

  The comparison table gains the classes added since it was written — Windows
  `cmd.exe`/PowerShell sinks, upload → write-then-execute, second-order
  execution, query-language bridges and deserialization sinks — and the "reach
  for something else" note now says plainly that sqlmap owns the database and
  RCEKit's bridges only prove the OS is reachable from a text parameter.

### Fixed

- Two claims in the engagement-controls table were wrong and are now accurate:
  the observed-channel fetch sends **no** credentials unless given a request with
  `--observe-request` (only the `file` read-back inherits them, same-origin), and
  an unanswered `--observe-url` is a warning about a partly blinded run rather
  than a `nothing-tested` verdict.
- The "mechanisms that produce `inconclusive`" list said four and listed five.

## [2.34.0] — 2026-08-17

Deserialization **sink** detection, and a verdict that is deliberately not RCE.

Deserialization RCE (fastjson, shiro, weblogic, jenkins) cannot be confirmed by
the value-oracle model: the payload is a serialized object graph and gadget
selection is classpath-specific, so whether execution is reachable depends on
jars RCEKit cannot see. That stays out of scope. The honest middle step is
showing the endpoint parses the data at all — a real finding, and the
prerequisite for every gadget chain.

### Added

- **`--methods deser`**, which **never emits `confirmed`**. Its strongest
  outcome is a new verdict, `deserialization-sink`, reported in its own section
  that states outright that reaching RCE from there depends on classpath
  gadgets. Collapsing it into `confirmed` would break the one guarantee the tool
  rests on; collapsing it into `needs-review` would throw away a proven finding.

  `deserialization-sink` sits below both RCE tiers in the collapsed verdict: it
  is proven, but a *suspected* RCE outranks a proven non-RCE in triage.

- **Two oracles of deliberately different strength.** `shape` (no listener
  needed) sends a well-formed object stream, the same stream truncated, and the
  format's magic bytes plus random noise of the same length, and asks whether
  the endpoint answers the well-formed one differently from both — a
  fingerprint, so `needs-review` only, never promoted. `dns` (needs
  `--oob-host`) sends a gadget whose only side effect is a name lookup.

- **A URLDNS builder for Java serialization.** A `HashMap` holding one
  `java.net.URL`: `HashMap.readObject` hashes the key, `URL.hashCode` asks for
  the host address, the JVM resolves the name. It references no class outside
  `java.util`/`java.net`, so there is nothing in it that can run — the callback
  proves the object graph was reconstructed and no more.

  Built in Python rather than declared in the corpus because the URL host is
  length-prefixed *inside* the stream and changes per probe. Its constant parts
  are the exact bytes OpenJDK's own `ObjectOutputStream` emits for that graph,
  and the result was **verified against OpenJDK 21**: it deserializes to
  `HashMap{http://<host>/=rk}` and issues a DNS query for `<host>`, with no code
  execution.

- **A `deser_probes` corpus section** with `java`, `php`, `dotnet`,
  `python_pickle` and `fastjson`, plus `--deser-formats` to narrow it. Only
  `java` and `fastjson` carry a DNS gadget: PHP and .NET chains all run through
  magic methods or type confusion, so there is no honest DNS-only probe for them
  and they get the shape oracle alone.

- Response signatures for the shape differential drop long digit and hex runs,
  so request ids and timestamps on an otherwise identical error page do not make
  every endpoint fingerprint as a parser.

### Changed

- The README's scope note now says precisely what changed and what did not:
  deserialization **gadget chains** remain out of scope, while the **sink** is
  now reported in its own tier.

## [2.33.0] — 2026-08-17

Query-language bridges. Several RCEs pass through a query language before
reaching the OS — Postgres `COPY … FROM PROGRAM`, MSSQL `xp_cmdshell`, XXE
`expect://` — and the injection point is an ordinary text value, so the oracle
model already fitted. Only the carriers were missing.

### Added

- **A `bridges` section in the corpus**, declared like `eval_carriers` so
  coverage grows without touching Python. Each bridge names the shell it
  reaches, its safety tier, its prerequisites and, where it creates something,
  the statement that removes it: `postgres_copy_program` (`/bin/sh`,
  `stateful`), `mssql_xp_cmdshell` (`cmd.exe`, `intrusive`) and `xxe_expect`
  (`/bin/sh`, `intrusive`).

- **`--bridges none|auto|NAMES`** rides the command probes through them. A
  bridge is a **carrier, not an oracle**: it wraps the command `reflected`,
  `time` and `oob` already build, so those methods prove execution through it
  and inherit every tier guarantee rather than re-deriving one. Off by default,
  because a bridge payload is SQL or XML syntax and on an ordinary shell sink it
  is a request that cannot confirm.

  Three properties follow from that framing. A bridge only gets a core written
  in its own dialect — `xp_cmdshell` hands its argument to `cmd.exe`, so pairing
  it with a POSIX `$((a+b))` would send inert text. No separator is prepended:
  inside `COPY … FROM PROGRAM '…'` there is no running command to break out of.
  And the record's context still applies, so `--contexts sql` and a bridge
  compose instead of each reinventing the other.

- **The safety ordering governs bridges** exactly as it governs every corpus
  payload: a `stateful` bridge needs `--verify-active-risk stateful`, and the
  pre-flight names the tier each held-back bridge actually requires rather than
  sending the operator to raise the ceiling further than the run needs.

### Changed

- **An aggregate method's result now carries its cleanup line.** `time` reports
  one row for a whole probe series, so a stateful bridge on the one oracle that
  reliably proves a query-language sink was the one that never said how to clean
  up after itself.

### Not built, deliberately

- **MySQL UDF execution** is a multi-stage chain — write a shared object into the
  plugin directory, then `CREATE FUNCTION` — not something a single probe can
  carry. There is no stub for it.
- **MongoDB `$where`** is a boolean-only channel (its JS sandbox cannot reach a
  shell), so it needs a different oracle rather than this one.
  `mongo-express/CVE-2019-10758` is a plain JS `eval` sink that `--methods eval`
  already covers.

The three shipped bridges are documented syntax but **not validated against live
databases here** — this build environment has no container runtime. Each corpus
entry says so in its `verified` field rather than implying a test that did not
happen.

## [2.32.0] — 2026-08-17

The second-order oracle. Execution frequently happens on a **different request**
than injection — stored SSTI rendered on a profile page, a payload written to a
log a template engine later renders, a queued job run asynchronously. The engine
diffs the response it injected into, so every one of those read `negative`
however exploitable the target was.

### Added

- **`--observe-url URL`** names the endpoint where the execution surfaces. It is
  read after each probe and then polled after the batch, and a probe whose
  computed value turns up there is upgraded to `confirmed`.

  It stays fully differential, which is why it reaches `confirmed` rather than
  `needs-review`: the value was computed locally from operands random to that
  probe, it must be absent from a snapshot of the endpoint taken **before any
  probe was sent**, and — the rule that carries the weight — a probe's value is
  looked for there **only when the probe's own payload does not contain it**.

  Without that last rule the oracle would be a false-positive generator: `file`
  and `oob` expect a random token that sits verbatim in the payload, so a target
  that merely stores the payload and renders it back would hand that token
  straight to the observed page and every such probe would confirm without
  executing anything. Measured against a store-and-echo target: **0**
  confirmations. The computed-value methods pass the same rule for the opposite
  reason — reflection returns `$((a+b))`, never the sum — so it selects them
  without naming them, and a method added later inherits the right answer.

- **`--observe-request FILE`** takes a captured request instead, for the common
  case where the page a stored payload renders on is behind a login. It needs no
  `FUZZ` marker: the observed endpoint is read, never injected into.

- **`--observe-poll` / `--observe-timeout`** control the polling window
  (defaults 5s and 60s). One poll always happens, even at a zero timeout.

- Every probe result carries an `observe_status` in `--detect-json`:
  `confirmed`, `polled` (read, value not there), `in-control`, `not-observed`
  (not eligible) or `unreachable`. When the endpoint never answered, the run
  says so outright — negatives decided without ever reading the observed channel
  are not second-order negatives.

### Changed

- The observed channel is read once after **each** probe as well as polled after
  the batch, so a run with `--observe-url` sends roughly twice the requests.
  Batch-then-poll alone is only correct for a channel that *accumulates* (a log,
  a comment list); where the store overwrites — a profile field, which is the
  shape this oracle most exists for — every probe but the last is gone by the
  time the batch poll runs, and the oracle confirmed nothing. The extra read is
  skipped for probes that are already confirmed in-band or not eligible, so
  `file` and `oob` add none.

Observing is additive throughout: the in-band verdict is computed exactly as
before and only a non-`confirmed` one can be upgraded, so a run without the flag
is byte-for-byte unchanged and a run with it can only gain findings.

## [2.31.0] — 2026-08-17

The `write` method: a write primitive proven to be RCE by executing what it
wrote. A whole family of targets was invisible — `tomcat/CVE-2017-12615` (PUT a
JSP), `activemq/CVE-2016-3088`, `weblogic/CVE-2018-2894` — because the vulnerable
request *stores a file* rather than evaluating anything. Nothing is computed in
its response, so `reflected` and `eval` correctly returned `negative` on targets
that are fully exploitable.

### Added

- **`--methods write`** — the inverse of `file`. `file` assumes execution exists
  and uses a write as proof of it; `write` assumes a write primitive exists and
  uses execution of the written file as proof of RCE. The probe is the file's
  *content*: a one-liner computing a product on random operands, delivered
  through the ordinary injection point.

  The fetched file is read in three tiers, and the middle one is the reason the
  method exists:

  | fetched file contains | verdict | means |
  |---|---|---|
  | the product | `confirmed` | written **and** executed |
  | the one-liner, verbatim | `needs-review` | arbitrary file write, not interpreted |
  | neither | `negative` | no write, or not served there |

  An upload directory that is served but not interpreted is a real finding and
  is not remote code execution, so the tiers are never merged.

- **`--write-url-template URL`** names where the stored file is served — the
  channel the proof comes back on, and the flag the method is gated on.

- **`--write-lang`** picks the file types: `auto` (default) reads the extension
  off the read-back URL, or name any of `jsp`, `jspx`, `php`, `aspx`, `erb`.
  `jsp`/`aspx`/`erb` share the `<%= %>` delimiters, so their probes are
  byte-identical and cost one request between them; with no extension to read,
  `auto` writes all five in three requests.

### Changed

- **A `needs-review` finding now prints its cleanup line too.** It used to
  appear only under `confirmed`, which was already thin and is wrong for this
  method: a `write` reaching `needs-review` means the file *is* on the target,
  just not interpreted, so the artifact would have been left there unmentioned.

- The write method's operands are drawn once per run rather than once per
  carrier, so the file is written once instead of once for each of the ~13
  `(environment, context)` carriers. For a state-changing method that is not a
  request-count saving, it is a blast radius. Still fresh per run, which is what
  makes the product unforgeable.

- The write method declines the break-out contexts (`sql`, `javascript`,
  `shell_*`, …) and keeps the transport ones. Its payload is a whole file body:
  there is nothing to break out of, and wrapping it in `'; … -- ` would write a
  broken file. A run narrowed past `raw` and the transport contexts is told so
  rather than reporting a clean negative.

## [2.30.0] — 2026-08-17

Per-dialect shell probes. `$((a+b))`, `sleep` and `$(echo TAG)` are POSIX
constructs: on a cmd.exe or PowerShell sink they are inert literal text. The
dialect was inferred from the corpus environment alone, so a run could send a
probe no shell on the target would ever execute — including on the carrier whose
context is literally named `powershell`.

### Added

- **`--sink-env auto|unix|windows|powershell`** states which shell runs the
  injected command. The computed-value core, the separators and the break-out
  contexts are all chosen from it. `auto` (the default) infers it per carrier;
  pin it when the corpus environment names the *application runtime* rather than
  the OS — `--environments php --sink-env windows` is a PHP application on IIS,
  which no inference can see.

- **A PowerShell probe shape for every shell method**, validated against
  pwsh 7.4: `Write-Output T1$(a*b)T2` for `reflected` (an unquoted argument is an
  expandable string, so the core carries no quote and the quote-wrapping
  contexts can still carry it), `Start-Sleep -Milliseconds N` for `time`,
  `Set-Content` for `file` and `iwr -useb` for `oob`. PowerShell was previously
  reachable by no probe in any method.

- **cmd.exe and PowerShell carriers for the `dotnet` environment.** It is the
  one corpus environment that names a platform, and it was taking the POSIX
  shape — so .NET on Windows, the case the environment exists for, was the case
  it could not confirm on. Every other runtime keeps the POSIX shape: a language
  does not say which OS it runs on.

### Fixed

- **The `powershell` carrier was written in cmd.exe.** Every `windows` carrier
  took the `for /f ... ('set /a a+b')` core regardless of context, so the one
  carrier explicitly shaped for PowerShell sent a payload PowerShell cannot
  execute. The dialect now follows the carrier's context first, and a carrier's
  break-out variants stay in its dialect rather than re-deriving from the
  environment.

- **`Set-Content`, not `>`, for the PowerShell write.** In Windows PowerShell
  5.1 the redirect is `Out-File`, whose default encoding is UTF-16LE: the write
  lands and the read-back still does not find the token, so the probe reports
  negative on a target it owns.

### Changed

- **cmd.exe no longer gets the `sq`, `dq` and `subshell` carriers.** It has
  neither a comment character to swallow the sink's tail nor a
  command-substitution syntax, so those four carriers per Windows run were
  requests that could only come back negative. PowerShell takes the quote
  break-outs and `$( )` — both measured — but not the backtick, which is its
  escape character rather than a substitution.

- **PowerShell's separator sweep carries no pipe.** `cmd | Start-Sleep
  -Milliseconds 500` is a parameter-binding error, not a fresh command with
  stdin attached the way a POSIX pipe is, and it fails that way for every cmdlet
  the probes use. `;`, a newline and (on PowerShell 7) `&&`/`||` remain.

- The pre-flight plan prints the sink shell alongside the sink shapes, and a
  pinned dialect narrows the printed ladder to the rungs it has syntax for.

## [2.29.0] — 2026-08-17

Generalised read-back for the `file` method. It required a writable **web root**
the tester already knew, which ruled out every other way a target can hand a
file back — on exactly the internal, no-egress targets the method exists for.

### Added

- **`--file-write-path DIR` + `--file-read-url URL`** name the two halves of the
  read-back channel directly, so an LFI endpoint, a download or export handler,
  an attachment fetcher or a `/tmp`-backed preview all work. The template takes
  `{name}` (the filename), `{path}` (the full server-side path) and `{path_enc}`
  (that path percent-encoded); only those three are substituted, so a URL that
  legitimately contains braces survives unchanged.

  Measured against a target with a download handler and nothing serving the
  write directory: the web-root form confirms **0** — reporting an exploitable
  target clean — and the general form confirms **7**.

### Fixed

- **The read-back fetch now carries the run's headers**, so an authenticated
  download, export, attachment or LFI handler can actually be read. It went out
  bare, which barely mattered while the channel had to be a web root — static
  file serving is rarely authenticated — and became the likely case the moment
  the channel could be an application endpoint. Measured against a handler
  behind a bearer token: the write executed on every probe and the verdict was
  `negative`, "token absent from the fetched file". Now 7 confirmations on the
  same target.
- **Credentials are carried only to the same origin.** A read-back URL on
  another host is someone else's server, and replaying the target's session
  cookie or bearer token to it would leak the credential, so those headers are
  dropped there while the rest still go — and the run says so, because the
  symptom would otherwise look like a clean target. `Content-Type` and
  `Content-Length` are dropped from the fetch too: they describe a body the GET
  does not have.

### Changed

- **`--webroot` / `--web-base-url` are now the web-root alias** for the general
  form: a web root is just the case where the read URL is the base plus the
  filename. Existing command lines are unaffected. Both are resolved in one
  place inside the method, so the alias and the general form cannot drift — and
  the gate, the pre-flight banner and the blind-sink advice all ask that same
  resolver instead of testing for the webroot pair.
- `blind_sink_advice` reads its flags defensively, so an args-like object
  missing a newer field costs a line of advice rather than a traceback.

## [2.28.0] — 2026-08-17

Injection-point enumeration. `-p NAME` needed the tester to already know which
parameter was the sink, so a capture's other candidates — including the headers
and nested JSON leaves that carry some of the highest-value classes — were never
tried.

### Added

- **`-p all` / `--auto-params KINDS`** expands one captured request into every
  candidate injection point and runs the selected `--methods` against each.
  Query values, JSON leaves addressed by path (`user.profile.name`, `tags[1]`),
  form fields, cookie crumbs and headers, each rewritten in **its own**
  serialization rather than blanket-encoded. Verified end to end: a sink
  reachable only through `User-Agent` is confirmed from `-r request.txt -p all`
  with no manual header selection.
- **`--point-order fast|thorough`** — `fast` tries a curated high-yield header
  list (the headers real published RCEs inject through); `thorough` adds every
  remaining non-hop-by-hop header. **`--max-points N`** bounds the run and
  reports what it dropped. **`--include-path-segments`** is opt-in, because
  rewriting a path segment usually just produces a 404.
- **The run states its cost before sending it** —
  `6 points x ~61 probes = at least 372 requests` — via a new
  `estimate_detection_probes`, which builds the probes and counts them without
  firing any. Enumeration multiplies an already-laddered probe count by the
  candidate count, and an operator on a monitored engagement has to see that
  before it happens rather than infer it from the traffic.
- **Findings name the point they came from**: `[reflected/unix/raw] at header
  'User-Agent' ...`.

### Changed

- **Each candidate carries its own payload-free control.** Differencing a header
  probe against a query probe's control would compare two different responses
  and prove nothing.
- **Cheap methods run first per candidate, and a candidate stops at its first
  confirmation.** `reflected` and `eval` cost one response each; `time` sleeps
  and `oob` waits for a callback, and on a candidate that has already proven
  execution those buy a second name for the same finding. Candidates that stay
  clean still get every method, and single-point runs are unchanged.
- A JSON leaf is **replaced, never created**. Assigning to a missing key would
  have injected into a field the application never sends — a probe that cannot
  say anything about the parameter that does exist. Caught by its own test.
- **JSON points are addressed by tokens, not by a joined path string.** A key may
  itself contain the separator: `{"user.name": ..., "user": {"name": ...}}`
  rendered *both* leaves as `user.name`, so the literal key was never probed and
  both candidates mutated the nested field — a false negative and a misattributed
  finding at once. Tokens remove the ambiguity, and the display form
  bracket-quotes such a key (`["user.name"]`) so the two stay distinguishable on
  screen.
- **A deeply nested captured body no longer ends `-p all` with a traceback.**
  `json.loads` recurses in C, so `RecursionError` joins the caught exceptions in
  both the enumerator and the placer, as it already had in the response-channel
  parser. The body yields no candidates; the rest of the request still enumerates.
- **The cost estimate honours `--max-payloads`.** It counted every probe the
  carriers could produce while the run stops at the cap, so the figure was wrong
  exactly when the operator had reached for the budget guard.
- `Host`, `Content-Length`, `Cookie` and the hop-by-hop headers are never
  candidates: injecting into those changes the request's plumbing rather than
  testing the application, and two of them are rebuilt by the delivery layer.

## [2.27.0] — 2026-08-17

Engine carriers for the `eval` probe. Three template engines evaluate the
injected expression perfectly and still made RCEKit report `negative`, because
what came back was not the bare product the oracle searches for.

### Added

- **`eval_carriers` in the corpus**, and `--eval-engines auto|<names>` to select
  them. A carrier wraps the same random-operand arithmetic in an engine-specific
  form; it never changes the oracle, and the bare probes still run first. Each
  entry records `notes` (why it exists) and `verified` (what it was measured
  against). Declarative, so a new carrier is a JSON entry rather than a code
  change.

  | Engine | Bare `${a*b}` returned | Carrier | Carrier returned |
  |---|---|---|---|
  | Freemarker | `2,070,761,401` (locale grouping) | `${(a*b)?c}` | `2070761401` |
  | Velocity | `${a*b}` verbatim — a *reference*, not an expression | `#set($rk=a*b)$rk` | `2070761401` |
  | Thymeleaf | `${a*b}` verbatim — needs inlining brackets | `[[${a*b}]]` | `2070761401` |

  Measured against freemarker 2.3.32, velocity-engine-core 2.3 and thymeleaf
  3.1.2, running RCEKit's own generated probes through each engine: bare form
  `CONFIRMS=no`, carrier `CONFIRMS=YES`, for all three.
- **The evidence line names the carrier** — `target computed '3979016' via the
  freemarker carrier` — so a finding says which engine quirk it worked around.
  A bare confirmation reads exactly as before.

### Notes

- **Carriers are not sandbox escapes, and no sandbox-escape carrier ships.** The
  premise that a sandboxed engine blocks the arithmetic probe did not survive
  measurement: a member-access sandbox restricts method and field access, and
  arithmetic needs neither. With OGNL member access denied for *everything*,
  `40277*51413` still returned `2070761401` while `@java.lang.Math@max(1,2)` was
  blocked; SpEL's restricted `SimpleEvaluationContext` and Jinja2's
  `SandboxedEnvironment` behaved the same way. The bare probes already cover
  those engines.
- The frequently-cited OGNL escape `(#_memberAccess=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)`
  additionally targets a field that **no longer exists in OGNL 3.3.4**, so on a
  current engine it is a probe that can only come back negative.

## [2.26.0] — 2026-08-16

The sink-shape ladder. An injected value lands in a *shape* — mid-command,
inside quotes, as the whole command — and the shape decides what can reach it.
Two shapes had no probe that fitted, so a genuinely exploitable target reported
clean.

### Added

- **`--sink-shape auto|sep|raw|chain|newline|dq|sq|subshell`** (comma-separated)
  names which shapes the shell probes try. `auto` is the whole ladder and the
  default. Underneath it selects the existing separator sweep and break-out
  contexts, so naming a rung narrows a supported run rather than switching on a
  parallel path. The plan is printed before anything is sent, because the ladder
  multiplies request count and an operator on a monitored engagement needs to
  see the cost first.
- **The `subshell` rung — `$(...)` and backticks.** Reaches a value sitting
  inside double quotes *without closing the quote*, which is the one case a
  quoted break-out loses to a filter on the quote character itself. Measured
  against `system("echo PING \"$input\"")`: with `"` stripped, `dq` is inert and
  both substitution forms execute; with `$` stripped, `dq` executes and the
  backtick form still does. Both ship because they survive different filters.

  **Which method it helps is the counter-intuitive part.** `reflected`'s core is
  `$((a+b))`, which the shell expands inside double quotes anyway, so that
  method already confirmed there. The methods whose core must actually *run* —
  `time` (a sleep), `file` (a redirect), `oob` (a fetch) — are completely inert
  inside those quotes. On a quote-filtering sink, `--methods file` went from **0
  confirmations to 2**: it had been reporting an exploitable target as clean.
- **The `raw` rung is now part of `auto`, for every shell method.** A
  `qx/$input/`-style sink, where the input is the whole command, previously
  needed `--sink-raw` — so it reported clean unless the operator already
  suspected the shape. One extra probe per carrier buys it. `--sink-raw` keeps
  its meaning as the narrowing alias for `--sink-shape raw`, and no existing
  command line changes behaviour. `reflected`, `file`, `time` and `oob` all
  build their candidates through one `_separator_candidates` helper, so a rung
  cannot reach some methods and not others; `time` screens it in its second
  wave, alongside the separators it holds back.

### Fixed

- **A method that builds no probes no longer reports `negative`.** An aggregate
  method asked to judge zero samples answers honestly — "no delay was observed",
  "no callback arrived" — and that reads as "not vulnerable" from a run that
  tested nothing. The engine now emits no row for a carrier that produced no
  probes, which lets its own loud nothing-tested path fire instead. Reachable
  through any narrowing that leaves a carrier with nothing to send.

### Changed

- **The pre-flight sink-shape plan is computed from the effective run**, not
  from the `--sink-shape` value. `--separators`, `--contexts` and `--sink-raw`
  each narrow the ladder, so printing the flag described a run that would not
  happen — and this output is presented as an audit of the traffic about to be
  sent. `effective_sink_shapes` is the single source of truth the engine and the
  plan both read.
- **The backtick context drops probe shapes that carry their own backtick.**
  Backticks do not nest, so such a probe closes the outer substitution early and
  could only ever come back negative. `$( )` does nest and keeps every shape.
- **Naming `--separators` now implies the sink is separator-led**, so the `raw`
  rung is dropped unless `--sink-shape` names it explicitly. A profile with
  `sink_needs_separator` drops it for the same reason. Both keep an explicitly
  narrowed run from being widened behind the operator's back.

## [2.25.0] — 2026-08-16

A coverage benchmark, so a claim about what RCEKit confirms can be checked
instead of asserted. The unit suite proves the tool reaches the right verdict
from a given response; it cannot prove it confirms Webmin.

### Added

- **`--detect-json PATH`** writes a detection run as JSON: the run's overall
  verdict, per-verdict counts, and every probe with its payload, method, context
  and evidence. Text output is unchanged. This is the supported way to consume a
  run programmatically — scraping stdout cannot be made reliable, because a
  probe payload may contain a literal newline (the newline separator is a real
  one, so line-oriented parsing splits a payload in half) and the detection path
  exits 0 whether it confirmed or came back clean.
- **`tests/bench/` — the coverage benchmark harness.** Each case brings a real
  vulnerable build up, runs RCEKit as an operator would, checks the verdict, and
  tears it down; `--markdown` emits the coverage table. Not part of
  `python -m unittest discover -s tests` — cases need Docker and pull real
  images — so it runs by hand or in a dedicated job, and exits non-zero if any
  case fails. Two cases ship, transcribed from `docs/verify-it-yourself.md`:
  Webmin CVE-2019-15107 and Struts2 S2-001.
- **A negative control is a required key.** A benchmark without controls measures
  nothing: a tool that shouted `confirmed` at every target would score full marks
  on the vulnerable half. Three kinds are supported — a patched build, the same
  target probed for the wrong class, and a weaker method that must stay below
  `confirmed` on a target where it happens to be right. The runner refuses four
  shapes of non-control: no control at all; one expecting `confirmed`; one that
  runs the identical invocation against an identical target (judged on what it
  would actually run, so an explicit copy of the vulnerable invocation is caught
  as well as an omitted one); and one expecting `error` or `nothing-tested`,
  since both mean the target was never exercised and such a control would stay
  green with the detection engine entirely broken. Validation and execution
  share one `control_plan` so they cannot drift.
- **`overall_detection_verdict`** collapses a run to one verdict, ordered by what
  an operator must not miss rather than by frequency: one `confirmed` among a
  hundred negatives is the finding. `error` is reported only when *nothing*
  reached the target, and a run that built no probes is `nothing-tested` —
  never `negative`, which would read as "not vulnerable".

### Changed

- `CONTRIBUTING.md` asks for a bench case alongside new detection coverage, and
  for the README table to state the tier the case actually reached.

### Notes

- The two shipped cases have **not yet been executed through the harness** — it
  was written where no Docker daemon was available. Their invocations come from
  a documented, reproduced guide, but the case files themselves are unvalidated;
  `tests/bench/README.md` says so and flags the one field that is a guess. No
  README claim was changed to assert benchmark results.

## [2.24.0] — 2026-08-16

The computed value is no longer looked for in the response body alone. A sink
whose output surfaces anywhere else in the response was reported `negative` — a
false negative on a class RCEKit already claims to cover, which is worse than a
missing class. The oracle, the random operands and the control differential are
unchanged; only the set of places searched is wider.

### Added

- **Whole-response evidence search.** Every confirmation now sweeps the response
  body, the application response headers, individual cookie values, the redirect
  target RCEKit actually landed on, the HTTP reason phrase, and each leaf of a
  parsed JSON body. Real sinks put command output in a debug header or a
  `Set-Cookie`, and API targets surface an evaluator's result inside a nested
  error envelope — `{"error": {"detail": "cannot render 2058898001"}}` — where a
  substring search of the serialised body misses a value the encoder escaped.
- **The evidence line names the channel that carried the value**, e.g.
  `target computed 'RK…' in header X-Cmd-Out (random operands, absent from
  control)`, so the finding stays reproducible by hand. A body-carried
  confirmation reads exactly as it did before.

### Changed

- **The control differential now covers every channel, not just the body.** A
  value present anywhere in the payload-free control is not attributable to
  execution, so it yields `inconclusive` wherever it turned up. This is stricter
  than comparing only the channel that matched, and it is what keeps a wider
  search from becoming a looser verdict.
- **The `file` method's control check covers every channel too**, on the same
  reasoning: its token is random, so its presence in any control channel means
  it did not get there by being written and served.

### Security

- **A deeply nested JSON response can no longer silence detection.** Channels are
  built inside the delivery `try`/`except`, so a `RecursionError` while parsing
  or walking the body escaped as a network failure: a response that arrived
  perfectly well was reported "request never reached the target". Measured:
  every one of the 46 probes in a default `reflected` run turned into `error`,
  which a target could induce deliberately to hide a live sink behind a thousand
  nested arrays. Version-independent, though the source moves — CPython 3.12
  raised the C recursion limit its JSON scanner runs under, so on 3.12/3.13 the
  parser survives a depth that breaks it on 3.8–3.11 and the recursive leaf walk
  hit the ordinary Python limit instead. The walk is now iterative and
  depth-capped, `RecursionError` from the parser costs the JSON channels only,
  and building channels can never turn a delivered response into a delivery
  failure.
- **Transport headers are excluded from the sweep.** `Content-Length`, `Date`,
  `Age`, `ETag` and their neighbours are generated below the application and can
  never carry a computed value, but they *are* numeric — and the `expr` probe's
  expected value is a bare boundary-fenced number. Searching them would let a
  byte count collide with an arithmetic result and read as execution. Locked in
  by a test that puts the expected value in `Content-Length` and requires
  `negative`.

## [2.23.3] — 2026-08-04

Four items from the same review: requests and seconds spent on work that could
not produce a result. No verdict changes — the lab still confirms 15 of 15
vulnerable sinks with nothing on the clean five — the run just stops paying for
probes that were structurally unable to confirm.

### Changed

- **The `awk` probe is no longer sent into a context that wraps the payload in
  quotes.** It carries double quotes, so in `attribute` the quote closed early
  and the rest was not a command: 5 requests per carrier that could only ever
  come back negative. Measured on a verbose shell sink, that shape confirmed 8
  times in `raw` and 0 times in `attribute`. Break-out contexts such as
  `shell_double_quoted` *close* the sink's quote and comment its tail, so they
  still get it. The same guard covers the PowerShell out-of-band shape.
- **The timing screen runs in two waves.** Every delayed screen probe costs a
  real sleep, so screening all five separators up front spent `5 × base` seconds
  on every carrier, including the ones that cannot break out at all. `; ` and
  `| ` are screened first and the rest only if neither delayed — a sink that
  filters both is still swept, it is just no longer the price everyone pays.
- **The out-of-band callback window is no longer paid per carrier.** Callbacks
  land in a burst once the channel works, so a target that has not produced one
  across every probe fired so far is not going to. The first carrier still gets
  the full window, so a target that does call back is never cut short before its
  first hit. On a clean target with the default carriers this was 30s of pure
  waiting; it is now ~12s.
- **`--probe-depth` documents what it does on Windows**, which is nothing:
  `cmd.exe` has no `#` comment, no `${IFS}` and no `awk`, so both depths send
  the single `set /a` probe. The docs promised three extra shapes per sink
  without that caveat.

## [2.23.2] — 2026-08-04

Three findings from a review of the detection work in 2.22.0 and 2.23.0. All
three are the same shape: the run said something that was not true — about what
it had done, about what it had looked for, or about which channel was live.

### Fixed

- **`--methods oob` ignored `--verify-active-risk`.** Detection methods build
  their own probes and so bypass every corpus-level safety filter. That was
  harmless while every method was inert, but this one makes the target open
  outbound connections — and the same run printed *"low-impact (safe) payloads
  only; pass `--verify-active-risk intrusive` to also fire … OOB"* and then fired
  OOB anyway. It now needs `--verify-active-risk intrusive`, the same tier that
  holds back the corpus OOB payloads, and refuses before the listener binds.
- **`--probe-depth quick` silently narrowed the timing separator screen to
  `; `.** That put back the exact blind spot the screen was added to remove, so
  a sink that merely filters `;` reported negative — and only for the operator
  who chose `quick` to be gentle on a rate-limited target. Both depths now screen
  every candidate separator; `--probe-depth` governs probe *shapes* only, and
  `--separators` remains the way to narrow break-outs deliberately.
- **The DNS out-of-band probes could not call back on the default port, and
  nothing said so.** A DNS callback travels the real resolver hierarchy, so it
  only arrives if the listener *is* the authority for the OOB domain — port 53
  plus NS delegation. On `--listen-dns-port 5335` the DNS shapes were still sent,
  never fired, and the startup line reported `DNS :5335` with no caveat. Since
  most of the shapes are DNS ones — a resolver is often the only egress a
  hardened target has — the silence was expensive. RCEKit now says which channel
  is live.
- The blind-sink advice added in 2.23.0 suggested an `oob` command without the
  risk flag, which the gate above would refuse. Naming a command the tool then
  declines to run is a small version of the same problem, so it now spells out
  `--verify-active-risk intrusive`.

## [2.23.1] — 2026-08-03

### Added

- **[Verify it yourself](docs/verify-it-yourself.md)** — reproduce the README's
  confirmations locally against dockerised [vulhub](https://github.com/vulhub/vulhub)
  targets. Webmin CVE-2019-15107 driven from a captured request (`reflected` →
  `confirmed`, then `time` → `needs-review` on the *same* sink, which is the
  clearest demonstration that the tiers are not merged), and Struts2 S2-001
  (`eval` confirms, `reflected` does not, on a target where both were tried).

  Log4Shell is documented as an advanced case rather than a five-minute one: its
  sink is a JNDI lookup inside a logging library, so `--methods oob` does not
  apply — that method builds shell probes for shell-capable environments. The
  `${jndi:…}` payloads come from the `oob` *category* with the listener
  correlating the callback, and the token rides in a DNS label, which needs a
  delegated domain. Saying so is cheaper than a reader discovering it mid-demo.

## [2.23.0] — 2026-08-03

The three sinks v2.22.0 still could not reach. One was a real gap in the probe
set; the other two were a reporting problem, not a detection one. With both
closed, a single `--methods reflected,eval,oob` run confirms **all fifteen**
vulnerable sinks in the lab and still reports nothing on any of the five clean
ones.

### Added

- **A space-free probe, sent at both probe depths.** Stripping spaces is a filter
  of the same family as stripping `;` — it looks like it disarms command
  injection and does not, because `${IFS}` is a space as far as the shell is
  concerned. Every other probe carries a space, so that one filter silenced all
  of them and the sink was only reachable if the operator thought to pass
  `--evade low`. The separator's trailing space is trimmed with it (`;echo…`, not
  `; echo…`); the newline separator is unaffected. It costs one shape, so it is
  not part of the `--probe-depth` trade-off, and it is skipped under
  `--evade low`, which already applies the same transform everywhere.
- **Guidance when every in-band probe comes back negative.** A results-based
  method cannot confirm a sink that returns no output — there is nowhere for the
  computed value to appear — so that negative is not evidence the target is
  clean. A run of `reflected`/`eval` alone that confirms nothing now says exactly
  that and names the methods that could still reach a blind sink, with the flags
  each one needs. It is suppressed once a blind-capable method has already run,
  and the `file` line is dropped once a web root is known.

## [2.22.0] — 2026-08-03

Detection coverage. Measured against a lab of twenty sinks — fifteen genuinely
vulnerable, five deliberately clean — the results-based methods went from
confirming 8 of the 15 to confirming 12, with no new false positives on any of
the clean ones.

### ⚠️ A blind-timing candidate could be pure latency drift

`--methods time` fired its probes in a fixed ascending delay order
(`0,0,N,N,2N,2N`), which makes the injected delay collinear with the request
index. A target that simply gets **slower during the run** — progressive load, a
rate limiter backing off, a filling log — therefore produced a textbook-perfect
linear fit while being entirely un-injectable. In the lab this reproduced on 8
of 8 runs against a sink with no command execution anywhere in it.

The probe order is now randomised, and the request index enters the regression
as a nuisance term, so drift loads onto a drift coefficient instead of
masquerading as a sleep. The same lab sink now reports negative on 9 of 9 runs,
with every genuine timing detection preserved. If you have a `needs-review`
timing candidate from an earlier version against a target that was under load,
it is worth re-running.

### Added

- **`--methods oob`** — out-of-band detection, the first `confirmed`-tier method
  for a sink that returns nothing *and* has no writable web root. Starts the
  built-in HTTP+DNS listener in-process and asks the target to resolve or fetch
  `<token>.<oob-host>`; a callback carrying a token the target could only have
  learned by running the command is proof of execution. Each probe gets its own
  token, so the finding names the break-out that actually worked. One shape puts
  a computed value in the DNS label, so the callback proves the shell evaluated
  arithmetic rather than merely resolving a name. Requires `--oob-host`, since
  it makes the target open outbound connections.
- **`--probe-depth quick|full`** (default `full`) — trades requests for
  coverage. `full` adds three probe shapes, each aimed at a filter that silenced
  the canonical ones: substitution-free (`awk`, bare `expr`) for sinks that strip
  `$(` and backticks; keyword-diverse (`awk`) for filters on `echo`/`expr`; and
  comment-terminated (`… #`) for applications that append a redirect, extra
  arguments or a pipe after the injection point. `quick` keeps the old probe set
  at roughly half the requests.

### Fixed

- **A `ping '<input>'` sink could not be detected at all.** The
  `shell_single_quoted`/`shell_double_quoted` contexts exist precisely for input
  interpolated inside quotes, but they are not in `default_contexts`, so no
  record carried them and the detection engine never tried them — the one sink
  shape they exist for was the one shape that always reported clean. They are now
  probed by default, and skipped when `--contexts` names a selection explicitly.
- **`--methods time` reported a `;`-filtering sink as negative.** A regression
  blends its probes into one measurement, so it could not sweep separators the
  way the results-based methods do and was locked to `; ` alone — while
  `| sleep 3` delayed on the same sink. It now screens every candidate separator
  with one cheap probe each, then runs the regression through whichever one
  actually delayed.
- **A trailing redirect or pipe in the sink hid a working probe.**
  `<cmd> <input> 2>/dev/null` and `<cmd> <input> | grep …` swallow the probe's
  output, so it executed and still read as negative. The comment-terminated
  shapes comment that tail out.

## [2.21.1] — 2026-08-02

First release since v2.15.2. The headline is not a new feature — it is that
detection is now correct in cases where it previously was not.

### ⚠️ Re-check findings from v2.15.2 and earlier

**A reflection could be reported as `confirmed`.** The paired same-token control
in `run_verification` was gated on a plain `re.search`, while the verdict itself
used the encoding-aware search. A target that only echoes input but wraps its
output — base64, hex, URL- or HTML-encoded — skipped the control entirely and was
reported as proven execution: precisely the case the encoding-aware search was
added for. If you ran an earlier version against a target that encodes its
responses, a `confirmed` verdict from that run is worth re-testing.

### Fixed — false negatives on exploitable targets

- **Separator sweep.** Shell probes always broke out with a single hardcoded
  `; `, so a sink that strips `;` — the most common partial mitigation there is,
  and one that stops nothing on its own — defeated every probe. Measured against
  nine deliberately vulnerable local sinks, detection was correct on 5 of 9;
  three of the four misses were exploitable targets reported clean. Probes now
  sweep `; `, `| `, `|| `, `&& ` and a newline, narrowable with `--separators`.
- **Language runtimes.** An environment names what runs the application, not what
  executes the injected command: PHP's `system()`, Python's `os.system()`,
  Node's `child_process.exec()`, Ruby's `system()`, Perl's backticks and Go's
  `os/exec` all hand the string to `/bin/sh`. Scoping a run to the language the
  application is written in — the natural thing to do — used to send no shell
  probes at all.
- **Whole-command sinks.** `--sink-raw` sends probes as bare commands for sinks
  that execute the input as the entire command (`qx/$input/`, `sh -c "$input"`),
  where a leading `;` is a syntax error that guaranteed a false negative.
- **Captured requests.** A trailing newline in a saved request body is no longer
  sent as part of the body.

### Fixed — a failed request is not a clean result

- A request that never reached the target is reported `error`, not `negative`.
- Runs that build no probes at all exit non-zero and say so, instead of ending
  in silence and exit 0 — which read exactly like a target that came back clean.
- The OOB DNS listener no longer dies on a malformed query, and write failures
  surface instead of being swallowed.

### Fixed — safety and audit

- **Multi-step chains now carry the same safeguards as single requests.** The
  chain path delivered to live targets without sink-shape filters, destructive
  hold-back or a pre-flight plan, so `--verify-active-risk stateful` fired
  persistence and irreversible file operations that `--verify-url` refuses to
  send without `--verify-allow-destructive`. Both paths now share one hold-back
  and print the same plan.
- **The audit trail redacts credentials** — it records that a credential header
  was sent, never its value.
- A capture carrying `Authorization` or `Cookie` over plain `http` is flagged
  before anything is sent.

### Added

- **The payload corpus is embedded in `rcekit.py`**, so the single file runs on
  its own — a jump box, an air-gapped host, a bare `curl` of the raw script.
  Resolution order is `--template-file` → `templates/payloads.json` beside the
  script → the built-in copy, and falling back to the built-in copy is
  announced. A corpus that exists but does not parse still hard-fails: that
  check exists for truncated and tampered corpora. `tools/embed_corpus.py`
  regenerates the embedded copy, and the test suite fails if the two drift.
- **`--insecure`** skips TLS verification for internal targets with self-signed
  or mismatched certificates — opt-in and explicit, like `curl -k`.
- **`--sink-raw`** for whole-command injection sinks, also readable from a
  target profile.
- **`--separators`** to narrow the break-out sweep once the sink's shape is
  known.
- **Documentation split into a task-oriented tree.** The README is half its
  former length and now leads with what RCEKit is for:
  [field guide](docs/guide.md) (worked examples by situation),
  [payload generation & exports](docs/generation.md), and
  [reference](docs/reference.md) (every flag grouped by task, plus the full
  taxonomies and exit codes).
- **A "How RCEKit compares" section** covering commix, SSTImap, Nuclei and
  interactsh, with every claim traceable to that project's own documentation.
- Four confirmation demos against real, publicly documented CVEs (Webmin
  CVE-2019-15107, Struts2 S2-001, Log4Shell CVE-2021-44228).

### Changed

- **Expect more requests per run.** The separator sweep and the language-runtime
  fix both widen the probe set. Narrow with `--separators`, `--contexts` and
  `--environments` once the sink's shape is known.
- **`--doctor` output.** Its first line now names the corpus in use
  (`corpus: …`) rather than a path (`template: …`), since the corpus is no
  longer necessarily a file, and `[ok] file loaded and parsed` is now
  `[ok] corpus loaded and parsed`.

No breaking changes to the CLI, output formats, or the template schema.
Standard library only, Python 3.8–3.13.

## Earlier releases

Release notes for these live on the
[Releases page](https://github.com/kabiri-labs/rcekit/releases); they predate
this file and have not been restated here.

- **[2.15.2]** — Multi-method RCE detection &amp; confirmation
- **[2.7.0]**
- **[2.1.0]**



[Unreleased]: https://github.com/kabiri-labs/rcekit/compare/v2.36.0...HEAD
[3.20.0]: https://github.com/kabiri-labs/rcekit/compare/v3.19.1...v3.20.0
[3.19.1]: https://github.com/kabiri-labs/rcekit/compare/v3.19.0...v3.19.1
[3.19.0]: https://github.com/kabiri-labs/rcekit/compare/v3.18.2...v3.19.0
[3.18.2]: https://github.com/kabiri-labs/rcekit/compare/v3.18.1...v3.18.2
[3.18.1]: https://github.com/kabiri-labs/rcekit/compare/v3.18.0...v3.18.1
[3.18.0]: https://github.com/kabiri-labs/rcekit/compare/v3.17.0...v3.18.0
[3.17.0]: https://github.com/kabiri-labs/rcekit/compare/v3.16.0...v3.17.0
[3.16.0]: https://github.com/kabiri-labs/rcekit/compare/v3.15.0...v3.16.0
[3.15.0]: https://github.com/kabiri-labs/rcekit/compare/v3.14.0...v3.15.0
[3.14.0]: https://github.com/kabiri-labs/rcekit/compare/v3.13.0...v3.14.0
[3.13.0]: https://github.com/kabiri-labs/rcekit/compare/v3.12.2...v3.13.0
[3.12.2]: https://github.com/kabiri-labs/rcekit/compare/v3.12.1...v3.12.2
[3.12.1]: https://github.com/kabiri-labs/rcekit/compare/v3.12.0...v3.12.1
[3.12.0]: https://github.com/kabiri-labs/rcekit/compare/v3.11.0...v3.12.0
[3.11.0]: https://github.com/kabiri-labs/rcekit/compare/v3.10.0...v3.11.0
[3.10.0]: https://github.com/kabiri-labs/rcekit/compare/v3.9.0...v3.10.0
[3.9.0]: https://github.com/kabiri-labs/rcekit/compare/v3.8.0...v3.9.0
[3.8.0]: https://github.com/kabiri-labs/rcekit/compare/v3.7.1...v3.8.0
[3.7.1]: https://github.com/kabiri-labs/rcekit/compare/v3.7.0...v3.7.1
[3.7.0]: https://github.com/kabiri-labs/rcekit/compare/v3.6.1...v3.7.0
[3.6.1]: https://github.com/kabiri-labs/rcekit/compare/v3.6.0...v3.6.1
[3.6.0]: https://github.com/kabiri-labs/rcekit/compare/v3.5.0...v3.6.0
[3.5.0]: https://github.com/kabiri-labs/rcekit/compare/v3.4.0...v3.5.0
[3.4.0]: https://github.com/kabiri-labs/rcekit/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/kabiri-labs/rcekit/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/kabiri-labs/rcekit/compare/v3.1.2...v3.2.0
[3.1.2]: https://github.com/kabiri-labs/rcekit/compare/v3.1.1...v3.1.2
[3.1.1]: https://github.com/kabiri-labs/rcekit/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/kabiri-labs/rcekit/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/kabiri-labs/rcekit/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/kabiri-labs/rcekit/compare/v2.45.7...v3.0.0
[2.45.7]: https://github.com/kabiri-labs/rcekit/compare/v2.45.6...v2.45.7
[2.45.6]: https://github.com/kabiri-labs/rcekit/compare/v2.45.5...v2.45.6
[2.45.5]: https://github.com/kabiri-labs/rcekit/compare/v2.45.4...v2.45.5
[2.45.4]: https://github.com/kabiri-labs/rcekit/compare/v2.45.3...v2.45.4
[2.45.3]: https://github.com/kabiri-labs/rcekit/compare/v2.45.2...v2.45.3
[2.45.2]: https://github.com/kabiri-labs/rcekit/compare/v2.45.1...v2.45.2
[2.45.1]: https://github.com/kabiri-labs/rcekit/compare/v2.45.0...v2.45.1
[2.45.0]: https://github.com/kabiri-labs/rcekit/compare/v2.44.0...v2.45.0
[2.44.0]: https://github.com/kabiri-labs/rcekit/compare/v2.43.0...v2.44.0
[2.43.0]: https://github.com/kabiri-labs/rcekit/compare/v2.42.0...v2.43.0
[2.42.0]: https://github.com/kabiri-labs/rcekit/compare/v2.41.0...v2.42.0
[2.41.0]: https://github.com/kabiri-labs/rcekit/compare/v2.40.0...v2.41.0
[2.40.0]: https://github.com/kabiri-labs/rcekit/compare/v2.39.0...v2.40.0
[2.39.0]: https://github.com/kabiri-labs/rcekit/compare/v2.38.0...v2.39.0
[2.38.0]: https://github.com/kabiri-labs/rcekit/compare/v2.37.0...v2.38.0
[2.37.0]: https://github.com/kabiri-labs/rcekit/compare/v2.36.0...v2.37.0
[2.36.0]: https://github.com/kabiri-labs/rcekit/compare/v2.35.5...v2.36.0
[2.35.5]: https://github.com/kabiri-labs/rcekit/compare/v2.35.4...v2.35.5
[2.35.4]: https://github.com/kabiri-labs/rcekit/compare/v2.35.3...v2.35.4
[2.35.3]: https://github.com/kabiri-labs/rcekit/compare/v2.35.2...v2.35.3
[2.35.2]: https://github.com/kabiri-labs/rcekit/compare/v2.35.1...v2.35.2
[2.35.1]: https://github.com/kabiri-labs/rcekit/compare/v2.35.0...v2.35.1
[2.35.0]: https://github.com/kabiri-labs/rcekit/compare/v2.34.1...v2.35.0
[2.34.1]: https://github.com/kabiri-labs/rcekit/compare/v2.34.0...v2.34.1
[2.34.0]: https://github.com/kabiri-labs/rcekit/compare/v2.33.0...v2.34.0
[2.33.0]: https://github.com/kabiri-labs/rcekit/compare/v2.32.0...v2.33.0
[2.32.0]: https://github.com/kabiri-labs/rcekit/compare/v2.31.0...v2.32.0
[2.31.0]: https://github.com/kabiri-labs/rcekit/compare/v2.30.0...v2.31.0
[2.30.0]: https://github.com/kabiri-labs/rcekit/compare/v2.29.0...v2.30.0
[2.29.0]: https://github.com/kabiri-labs/rcekit/compare/v2.28.0...v2.29.0
[2.28.0]: https://github.com/kabiri-labs/rcekit/compare/v2.27.0...v2.28.0
[2.27.0]: https://github.com/kabiri-labs/rcekit/compare/v2.26.0...v2.27.0
[2.26.0]: https://github.com/kabiri-labs/rcekit/compare/v2.25.0...v2.26.0
[2.25.0]: https://github.com/kabiri-labs/rcekit/compare/v2.24.0...v2.25.0
[2.24.0]: https://github.com/kabiri-labs/rcekit/compare/v2.23.3...v2.24.0
[2.23.3]: https://github.com/kabiri-labs/rcekit/compare/v2.23.2...v2.23.3
[2.23.2]: https://github.com/kabiri-labs/rcekit/compare/v2.23.1...v2.23.2
[2.23.1]: https://github.com/kabiri-labs/rcekit/compare/v2.23.0...v2.23.1
[2.23.0]: https://github.com/kabiri-labs/rcekit/compare/v2.22.0...v2.23.0
[2.22.0]: https://github.com/kabiri-labs/rcekit/compare/v2.21.1...v2.22.0
[2.21.1]: https://github.com/kabiri-labs/rcekit/compare/v2.15.2...v2.21.1
[2.15.2]: https://github.com/kabiri-labs/rcekit/releases/tag/v2.15.2
[2.7.0]: https://github.com/kabiri-labs/rcekit/releases/tag/v2.7.0
[2.1.0]: https://github.com/kabiri-labs/rcekit/releases/tag/v2.1.0
