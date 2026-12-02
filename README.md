# wsscan: AI-powered web security scanner

MSc project (Simran, B01847721): *AI-Powered Web Security Scanner for Detecting
and Prioritising Common Web Application Vulnerabilities*.

A small Python scanner checks for **reflected XSS**, **error-based SQL injection**
and **weak security headers and cookie settings**. Its findings are labelled with
an answer key of known vulnerabilities, and **Logistic Regression** and a
**Random Forest** are trained to rank them by risk and filter out likely false
alarms. They are compared with a rule-based ranking and with **OWASP ZAP**.

> **Only scan applications in the isolated lab.** The safety guard refuses any
> target that does not resolve to a loopback or private address, and there is no
> switch to turn it off.

## Set up

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest          # 16 tests, uses the tiny app in testapp/
```

## Try it on the included test application

```bash
.venv/bin/python testapp/app.py --port 5055          # terminal 1
.venv/bin/python -m wsscan pipeline --config config/testapp.yaml
.venv/bin/python -m wsscan report --config config/testapp.yaml   # http://127.0.0.1:5000
```

The test application only shows that the pipeline works. Its numbers are **not**
project results.

## Class demo website

```bash
.venv/bin/python demo/app.py          # http://127.0.0.1:8050
```

One page that walks through the project step by step (← → keys move between
steps): live XSS and SQL injection attacks on the test application at each
security level, the safety guard, a live scan of the test application, the lab
results and ZAP comparison, the report page and the automated tests. It starts
the test application itself. The live scan writes only to `data_testapp/` and
`results_testapp/`. On Windows use `.venv\Scripts\python.exe demo\app.py`.

## Run the real experiments

1. Start the lab: `docker compose up -d` (DVWA on :4280, Juice Shop on :3000,
   WebGoat on :8080, all bound to 127.0.0.1). On DVWA, open
   http://127.0.0.1:4280/setup.php once and create the database.
2. Check `config/lab.yaml` (logins, Juice Shop and WebGoat endpoints) and the
   answer keys in `answer_keys/` against the versions you run.
3. `python -m wsscan pipeline --config config/lab.yaml`
4. Look through `data/unlabelled_for_review.csv` and add any confirmed
   vulnerabilities to the answer keys, then run `python -m wsscan pipeline --skip-scan`.
5. Run ZAP (2.17.0, in Docker) on the same pages, with the same login session
   and security level and an active-scan policy limited to Reflected XSS and
   SQL Injection: `python scripts/run_zap.py --config config/lab.yaml --only dvwa`
   (and `--only juiceshop`). It saves the ZAP plans, logs and reports in
   `results/zap/` and the imported alerts in `data/zap_findings_*.csv`.
   Then run `python -m wsscan compare`.
   (A ZAP report made by hand can be imported with
   `python -m wsscan zap-import report.json --app dvwa --level low --seconds <scan time>`.)
6. `python scripts/make_figures.py` draws the report figures into `figures/`.

DVWA only needs one manual step: create its database once (step 1). WebGoat
needs a user registered in the browser, and its login filled in `config/lab.yaml`.

## Output files

| File | Contents |
| --- | --- |
| `data/findings.csv` | every candidate finding with its scanner-visible properties |
| `data/labelled.csv` | the same with `label` (1 real, 0 false, empty = not in key) |
| `data/unlabelled_for_review.csv` | findings on pages not in the answer key |
| `results/scan_stats.csv` | pages, requests, candidates and seconds for every scan run |
| `results/metrics_app_level.csv` | leave-one-application-out (or one-level-out) results |
| `results/metrics_stratified.csv` | stratified 5-fold results (more optimistic) |
| `results/predictions_*.csv` | out-of-fold scores of every method for every finding |
| `results/scored_findings.csv` | final model's probability, risk score and fix advice |
| `results/zap_metrics.csv` | ZAP and the prototype on the same pages and answer key |

Methods compared: `report_all`, `strict_rule`, `fixed_severity` (reports medium
severity and above), `logistic_regression`, `random_forest`. Measures:
precision, recall, F1, false positive rate, average precision, precision at 10,
and `key_coverage` (share of known vulnerabilities in the answer key that were found).

## Code map (report Chapter 4)

| Report section | Code |
| --- | --- |
| 4.2 Safety and the HTTP client | `wsscan/safety.py`, `wsscan/client.py` |
| 4.3 Crawler | `wsscan/crawler.py` |
| 4.4 The checks | `wsscan/checks/xss.py`, `sqli.py`, `headers.py` |
| 4.5 Labelling, features and models | `wsscan/keys.py`, `labelling.py`, `features.py`, `models.py`, `scoring.py` |
| 4.6 Validation and evaluation | `wsscan/evaluation.py`, `wsscan/zap.py` |
| 4.7 Report page and fix advice | `wsscan/report_app.py`, `wsscan/advice.py` |
| 5.1 Automated tests | `tests/`, `testapp/app.py` |
