# Project explanation: everything we built and why

This document explains the whole project in simple language. Read it from top to bottom once. Afterwards you can use the sections as a reference.

Research question: *How can a dashboard be developed to detect command-injection attempts in a web application?*

---

## 1. The idea in one minute

The test app has one feature: "tell me how many lines are in this file". It does that by asking the **shell** to run `wc -l <filename>`.

The shell is a program that reads text and runs it as commands. It has its own grammar. For example, `;` means "this command is finished, the next one starts here". The app glues the user's filename into the command text, so if the filename contains shell grammar, the shell obeys it.

```
user sends:     notes.txt; echo TEST
app builds:     wc -l notes.txt; echo TEST
shell runs:     wc -l notes.txt        and then        echo TEST
```

That is **command injection**: input that should be *data* (a filename) becomes *instructions*. `echo TEST` only prints the word TEST. We use it as a harmless **marker**: if TEST appears, an extra command ran.

The project answers three sub-questions:

| Sub-question | In short | Branch |
|---|---|---|
| SQ1 | How does it work? | `feat/subquestion-1` |
| SQ2 | Why and how do attackers do it? | `feat/subquestion-2` |
| SQ3 | How can we detect it and show it in a dashboard? | `feat/subquestion-3` |

Each branch builds on the one before it. `feat/subquestion-3` contains everything.

---

## 2. What is where

```
app/
  vulnerable.cpp       the vulnerable app (port 8081): uses the shell
  safe.cpp             the repaired app (port 8082): no shell
  request_log.*        writes one log line per request (used by both apps)
  filename_policy.*    the rule for what a "good filename" is (used by safe app and detector)
detector/
  log_reader.*         reads the log lines
  rules.*              decides what is suspicious and explains why
dashboard/
  dashboard.cpp        the web page (port 8090)
tests/
  run_injection_tests.sh    SQ1 tests: vulnerable vs. safe app
  run_attack_scenarios.sh   SQ2 tests: scenarios A1-A3 from the plan
  detector_tests.cpp        unit tests for the detector rules
  common.sh                 helpers shared by the two test scripts
samples/               the disposable files the apps are allowed to read
docs/                  results and write-ups
logs/                  the request logs (created when the apps run, not in git)
```

Everything is C++17, built with CMake. Two libraries are downloaded automatically when you build:

- **cpp-httplib** for the web servers
- **nlohmann/json** for reading the JSON log

---

## 3. How to build and run

All commands run from the repo folder.

```bash
cmake -S . -B build          # set up the build (once)
cmake --build build          # compile everything

./build/app_vulnerable       # terminal 1: vulnerable app, http://127.0.0.1:8081
./build/app_safe             # terminal 2: safe app,       http://127.0.0.1:8082
./build/dashboard            # terminal 3: dashboard,      http://127.0.0.1:8090
```

Send requests from a fourth terminal or from the browser:

```bash
curl "http://127.0.0.1:8081/api/lines?file=notes.txt"                   # normal
curl "http://127.0.0.1:8081/api/lines?file=notes.txt%3B%20echo%20TEST"  # attack
```

Then open http://127.0.0.1:8090. New alerts appear at the top within 5 seconds.

| What | Command |
|---|---|
| SQ1 tests | `./tests/run_injection_tests.sh`, which writes `docs/subquestion-1-results.md` |
| SQ2 tests | `./tests/run_attack_scenarios.sh`, which writes `docs/subquestion-2-results.md` |
| Detector unit tests | `ctest --test-dir build` |
| Start with an empty dashboard | `rm logs/*.log` (the logs are only test output) |

Stop a program with `Ctrl+C`.

**Safety:** every server listens only on `127.0.0.1`, so only your own computer can reach it. The apps only work inside `samples/`, and the tests only use harmless markers.

---

## 4. Sub-question 1: How do command-injection attacks work on a deeper level?

### 4.1 The vulnerable app (`app/vulnerable.cpp`)

It started as your own program, which read a filename from the keyboard. We turned it into a small web server with **cpp-httplib**. The only real change is where the filename comes from: `req.get_param_value("file")` (the `?file=` part of the URL) instead of `std::cin`. Your lines that build `"wc -l " + filename` and run it with `std::system` are unchanged.

`std::system` does not run `wc` directly. It hands the whole text to `/bin/sh`, and the shell decides what is a command and what is data. That is the weak spot.

### 4.2 Following one request

```
URL sent:     /api/lines?file=notes.txt%3B%20echo%20TEST     (%3B is ";", %20 is a space)
library:      decodes it to  notes.txt; echo TEST
the code:     builds         wc -l notes.txt; echo TEST
the shell:    sees ";" and runs two commands
result:       "3 notes.txt" and then "TEST"
```

The library decodes `%3B` into `;` **before** the code sees it. Hiding characters with URL encoding therefore does not stop the attack.

### 4.3 The tests (`tests/run_injection_tests.sh`)

The script sends 11 requests, using the shell symbols from OWASP's testing guide (WSTG-INPV-12): `;` `&&` `||` `|` `&`, backticks, `$( )`, newline, `../README.md` and a missing file. For each request it saves the input, the HTTP status, the response, what the server printed, and whether TEST appeared. It writes everything to a table.

### 4.4 The safe app (`app/safe.cpp`)

It makes two changes:

1. **No shell.** C++ opens the file itself and counts the newline characters, which is what `wc -l` counts. With no shell there is no shell grammar, so `;` is just a character. This is the real fix.
2. **Only simple filenames.** Letters, digits, `.`, `_` and `-` are allowed, it may not start with `.`, and it can be at most 100 characters. Anything else gets "400 invalid filename". A file that does not exist gets "404 file not found". This is an extra layer, called an **allowlist**.

### 4.5 What we found

- On the vulnerable app, **all 8 attack inputs** ran the marker. On the safe app, **none** did.
- **Every attack returned "200 OK".** From the outside nothing looked wrong.
- `../README.md` let the vulnerable app read a file outside `samples/`. That is a second bug, **path traversal**.

**Answer:** command injection happens because fixed code and user input are glued into one piece of text, and an interpreter (the shell) reads it. The shell cannot tell which part the developer wrote and which part the user wrote. The best fix is to remove the interpreter.

Files: `docs/subquestion-1.md` (write-up), `docs/subquestion-1-results.md` (test table).

---

## 5. Sub-question 2: Why and how do attackers perform command-injection attacks?

### 5.1 Literature: why

According to MITRE CAPEC-88, the attack has **high likelihood** and **high severity**. The attacker's commands run with the app's permissions, so they can:

- read data
- change files
- go further into the system

They do not need their own malware, because the tools already installed are enough. The only requirement is user input that ends up inside an operating-system command.

### 5.2 Literature: how

CAPEC-88 describes three phases:

1. **Explore:** find an input that might reach a command.
2. **Experiment:** try shell symbols and watch what changes.
3. **Exploit:** do what they came for.

### 5.3 The request log (`app/request_log.*`)

The plan needed "the saved log entry" for scenario A3, so the app writes one JSON line per request to `logs/app_vulnerable.log`:

```json
{"time":"2026-12-15T09:26:17+01:00","request_id":1,"endpoint":"/api/lines",
 "raw_target":"/api/lines?file=notes.txt%3B%20echo%20TEST","file":"notes.txt; echo TEST","status":200}
```

- `raw_target` is the URL **as sent**. `file` is the filename **after decoding**.
- The time is **Dutch time** (Europe/Amsterdam), with the offset `+01:00` in winter or `+02:00` in summer. The app sets this itself, so it is also correct on a machine set to UTC, like NetLab may be.
- Quotes and newlines in the input are escaped. A malicious filename cannot break a log line or fake a second entry.

### 5.4 The tests (`tests/run_attack_scenarios.sh`)

This time the marker is stronger: the injected command creates the empty file `samples/sq2_marker`. A file appearing on disk is proof that a command ran. The script removes it before each test, records that the start was clean, checks afterwards, and removes it again.

| Test | What it tried | Result |
|---|---|---|
| N1–N3 | Normal filenames (`notes.txt`, `my-notes_v2.txt`, `notes.backup.txt`) | Worked |
| N4 | `notes (copy).txt` | **Broke** the command (the shell does not like brackets), but still returned 200 |
| A1 | Extra command after `;` | TEST printed and the marker file was created |
| A2 | Command inside `$( )` or backticks | Ran. `$(echo notes.txt)` even made the shell produce the filename |
| A3 | Same attack, encoded in four ways | Partly encoded, fully encoded and `+` for space all worked. Double encoding (`%253B`) did not, because the library decodes only once |

**Quoting experiment:** we also tried putting quotes around the input. Double quotes still allow `$( )`, and any quote can be closed from inside the input. Quotes are not a fix; attackers adapt to whatever quoting the app uses.

### 5.5 What we found

Attackers do it because it turns a small feature into a way to run their own commands. They do it step by step: find, probe, prove, exploit. In our app every tested technique worked.

This gives three lessons for the detector:

1. Check the **decoded** filename, because `;` is often hidden as `%3B` in the URL.
2. Look for separators, pipes and substitution.
3. Call an alert a **"suspected attempt"**, because the HTTP status tells you nothing about whether a command ran.

Files: `docs/subquestion-2.md` (write-up), `docs/subquestion-2-results.md` (test table). The log times in that table are UTC, because they were made before we switched to Dutch time.

---

## 6. Sub-question 3: How can attempts be detected and shown in a dashboard? (in progress)

The flow follows the diagram in the research plan:

```
1 test app  →  2 structured log  →  3 C++ detector  →  4 dashboard
(8081/8082)    (logs/*.log)         (detector/)        (8090)
```

### 6.1 Both apps log

The plan says the detector must also see attacks sent to the **safe** app, so both apps now use the same logging code (`app/request_log`):

- the vulnerable app writes to `logs/app_vulnerable.log`
- the safe app writes to `logs/app_safe.log`

### 6.2 The detector (`detector/`)

As the plan asks, reading and deciding are separate parts:

- **`log_reader`** only reads lines. Broken lines are counted and skipped, so they don't crash it.
- **`rules`** only decides. It checks the decoded `file` value of every request to `/api/lines` with the three rules from the plan:

| Rule | Looks for | Example explanation |
|---|---|---|
| Command separator or pipe | `;` `&` `\|` newline | `';' at position 10: ends one command and starts the next` |
| Command substitution | `$(` or a backtick | `'$(' at position 1: the shell runs the command inside and inserts its output` |
| Not an allowed filename | anything the safe app would reject | `the input contains a space at position 6; allowed are letters, digits, '.', '_' and '-'...` |

The third rule uses **the same filename rule as the safe app** (`app/filename_policy`), so the two can never disagree.

The unit tests (`tests/detector_tests.cpp`) check the rules against the inputs from SQ1 and SQ2. No new attack variations are used, because the plan keeps those back for the final test.

### 6.3 The dashboard (`dashboard/dashboard.cpp`)

It is a basic web page with no styling, as simple as possible for a first version. It reads the logs again on every page load, and the list page reloads itself every 5 seconds, so a new attack appears within 5 seconds without clicking anything.

- **List page** (`/`): how many requests were read, how many suspected attempts there are, and a table with one row per alert. Each row shows "Suspected attempt", the request ID, time, app, endpoint, an input preview, the reasons and a Details link. Alerts from both apps are sorted together by time, newest first.
- **Detail page** (`/alert?...`): the full input, the URL as sent, the response status, where it is in the log, and every rule that matched with its explanation.
- **Times** are shown in Dutch time and format, for example `15-12-2026 09:27:01`. Older log lines that were saved in UTC are converted.
- **Every page says** that an alert does not prove a command ran.

**Safety of the page itself:** the logged input comes from attackers. It is always shown as plain text, so `<b>` appears as the characters `<b>` and is not treated as HTML (OWASP Logging Cheat Sheet). The page also tells the browser not to run any scripts at all.

### 6.4 What is still to do for SQ3

The final evaluation from plan section 4.2:

1. Choose request variations that were **not** used while building the rules. You choose these, so the test is fair.
2. Send normal and attack requests to **both** apps.
3. For each one, record: should an alert appear? Did it? Does it explain which input was suspicious?
4. Count missed attacks and false alarms.
5. Take screenshots of the dashboard.
6. Write `docs/subquestion-3.md`.

A known false alarm already: `notes (copy).txt` is a real filename but is flagged by the "not an allowed filename" rule. That is a trade-off to discuss in the report.

---

## 7. Decisions and why

| Decision | Why |
|---|---|
| cpp-httplib instead of writing our own HTTP code | A hand-written HTTP parser adds bugs that have nothing to do with the research |
| Keep the vulnerable app unchanged once it worked | It is the evidence; the safe version is a separate file |
| Test scripts instead of typing requests by hand | Same requests every time, exact output saved, can be repeated on NetLab |
| JSON lines for the log | Easy to read back safely; escaping stops input from breaking the log |
| Log both the raw URL and the decoded value | SQ2 showed that the attack is only visible after decoding |
| Dutch time with offset | You are in the Netherlands; the offset keeps times correct when summer time changes |
| One shared filename rule | The safe app and the detector use the same definition of "allowed" |
| Basic dashboard first | The plan's Workshop method: build the simplest version, then improve |

---

## 8. Git history

Commits follow Conventional Commits (`feat:`, `test:`, `docs:`, `refactor:`), one change per commit. Each sub-question has its own branch, and nothing has been pushed yet.

---

## 9. Still open

- **NetLab:** run both test scripts as a restricted Linux account and add the results. On the Mac, `/bin/sh` is bash; on Linux it is usually dash.
- **SQ3:** the final evaluation and write-up (section 6.4).
- **Screenshots and code excerpts** for the report, as promised in the plan.
- **Method sections in the report** should mention that the tests were run with scripts.

---

## 10. Words used

| Word | Meaning |
|---|---|
| Shell | The program (`/bin/sh`) that reads command text and runs it |
| Command injection | User input changes the command the app runs |
| Endpoint | An address of the app, here `/api/lines` |
| URL encoding | Writing characters as `%` plus a code, e.g. `%3B` for `;` |
| Marker | A harmless sign that a command ran (printing TEST, creating `sq2_marker`) |
| Allowlist | A list of what *is* allowed; everything else is refused |
| Path traversal | Using `../` to reach files outside the intended folder |
| False alarm (false positive) | An alert for harmless input |
| Missed attack (false negative) | An attack that got no alert |
