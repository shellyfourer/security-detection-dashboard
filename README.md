# Security Detection Dashboard

This is the applied part of my Personal Research Project (Cyber Security Attack & Defend, Fontys). The goal is a dashboard that detects signs of attacks in application logs. The first attack type is command injection.

The research question is: *How can a dashboard be developed to detect command-injection attempts in a web application?*

I build this one research question at a time. This repo starts with the first one.

## Sub-question 1: How do command-injection attacks work on a deeper level?

Command injection happens when an application puts user input into a system command, and the shell reads part of that input as instructions. For example, a feature that counts lines can run `wc -l notes.txt`. If the user sends the filename `notes.txt; echo TEST`, the shell also runs `echo TEST`.

To see this myself, I build a small local feature that counts the lines of files in a sample folder. I follow one filename from the user's request to the C++ code that builds and runs the command. I use a harmless marker (printing `TEST`) to check whether an extra command runs. Then I replace the shell with file reading in C++ and repeat the same requests.

For every request I save the input, the relevant code, the constructed command and the visible result. The test follows OWASP WSTG-INPV-12.

## Run it

You need CMake and a C++ compiler.

```bash
cmake -S . -B build
cmake --build build
./build/app_vulnerable           # vulnerable version, port 8081 (run from the repo root)
./build/app_safe                 # safe version, port 8082 (run from the repo root)
```

Then, in a second terminal:

```bash
curl "http://127.0.0.1:8081/api/lines?file=notes.txt"
```

The server prints the command it built, and the output of that command, to its own terminal. For example `wc -l notes.txt` and then `3 notes.txt`.

The safe version reads the file in C++ instead of using the shell, and returns the line count in the response.

To run all sub-question 1 tests against both versions and save the results to `docs/subquestion-1-results.md`:

```bash
./tests/run_injection_tests.sh
```

## Sub-question 2: Why and how do attackers perform command-injection attacks?

I tested the attack scenarios from my plan against the vulnerable version: an extra command (A1), command substitution (A2) and URL encoding (A3), plus normal filenames. Harmless markers only: printing `TEST` or creating the empty file `samples/sq2_marker`, which the script removes after every test.

The vulnerable version now saves one JSON line per request to `logs/app_vulnerable.log` (time, request ID, endpoint, the URL as sent, the decoded filename, status). Sub-question 3 will read this log.

```bash
./tests/run_attack_scenarios.sh   # writes docs/subquestion-2-results.md
```

Write-up: [docs/subquestion-2.md](docs/subquestion-2.md).

## Sub-question 3: How can command-injection attempts be detected and displayed in a dashboard?

Both versions of the app write one JSON line per request to `logs/`. The detector (C++, in `detector/`) reads those lines and checks the decoded filename with three rules: command separators or pipes, command substitution, and input that does not match the allowed filename format. Every alert says which rule matched and where. The dashboard is a basic web page that shows the alerts as "suspected attempt", because an alert does not prove that a command ran. All times are Dutch time (Europe/Amsterdam).

```bash
./build/dashboard                # dashboard on http://127.0.0.1:8090 (run from the repo root)
ctest --test-dir build           # unit tests for the detector rules
```

Open http://127.0.0.1:8090 in a browser. It reads the logs again on every page load.

## Safety rules

- Both versions only listen on `127.0.0.1`.
- It only works on the disposable files in `samples/`.
- Tests only use harmless markers. No real malware.
- On my Mac the app runs as my normal user. In the NetLab Linux run it runs as a restricted account. The report says which one each test used.

## Status

Work in progress. The plan is on the GitHub Project board.

Done: sub-question 1. The vulnerable and safe line count endpoints, the injection tests and the write-up in [docs/subquestion-1.md](docs/subquestion-1.md).

Done: sub-question 2. The request log, the attack scenario tests and the write-up in [docs/subquestion-2.md](docs/subquestion-2.md).

In progress: sub-question 3. The detector and the dashboard prototype are built. Still to do: the final evaluation from the plan (expected vs. actual alerts, request variations kept back for the final test, the same requests against the safe version) and the write-up.

Still to do for sub-questions 1 and 2: run `tests/run_injection_tests.sh` and `tests/run_attack_scenarios.sh` in NetLab as a restricted account and add the results.

## Workflow

- `main` is the stable branch. Changes go in through pull requests from `feat/<name>` branches.
- Commits follow Conventional Commits, for example `feat(app): add line count endpoint`.
