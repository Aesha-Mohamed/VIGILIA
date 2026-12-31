# VIGILIA
## Phishing Detection, Investigation & Security Monitoring Platform

VIGILIA is a modular, Python-based email phishing detection and analysis platform. It combines explainable, rule-based email inspection with local threat intelligence, attachment metadata analysis, MITRE ATT&CK mapping, incident reporting, analyst triage, a web-based SOC dashboard, and optional Splunk SIEM forwarding.

The platform is designed to help an analyst move from a suspicious `.eml` file to a structured investigation case: identify evidence across several email layers, understand how the risk score was calculated, review related indicators and ATT&CK techniques, record an analyst verdict, and optionally send selected event data to Splunk.

> **Core design principle:** individual analyzers collect evidence. The Detection Engine is responsible for applying the detection rules, combining their weighted findings, and producing the final rule-based risk score and severity. The experimental URL machine-learning assessment is separate and does not change that decision.

---

## Contents

- [Project goals](#project-goals)
- [Platform capabilities](#platform-capabilities)
- [Architecture and processing workflow](#architecture-and-processing-workflow)
- [Detection layers](#detection-layers)
- [Risk scoring](#risk-scoring)
- [Threat intelligence and feed management](#threat-intelligence-and-feed-management)
- [MITRE ATT&CK mapping](#mitre-attck-mapping)
- [Experimental machine learning](#experimental-machine-learning)
- [Incident reports](#incident-reports)
- [VIGILIA SOC dashboard](#vigilia-soc-dashboard)
- [Splunk integration](#splunk-integration)
- [Project structure](#project-structure)
- [Installation](#installation)
- [Configuration](#configuration)
- [Running VIGILIA](#running-vigilia)
- [Threat-feed operations](#threat-feed-operations)
- [Machine-learning workflow](#machine-learning-workflow)
- [Testing](#testing)
- [Security, privacy, and safe handling](#security-privacy-and-safe-handling)
- [Known limitations](#known-limitations)
- [Future development](#future-development)
- [Technology stack](#technology-stack)

---

## Project goals

VIGILIA was developed to bring multiple email-security analysis functions together in one coherent investigation workflow.

Its goals are to:

1. Parse email messages and extract structured information for analysis.
2. Examine sender authentication and header inconsistencies.
3. inspect message text and HTML for suspicious language and deceptive elements.
4. Identify suspicious URL characteristics without opening the destination.
5. Inspect attachment names, metadata, hashes, and a limited set of file signatures without executing files.
6. Enrich indicators using a local threat-intelligence database and configured feeds.
7. Correlate the collected evidence through a centralized, explainable detection engine.
8. Assign a risk score and severity based on weighted detection rules.
9. Map supported evidence to relevant MITRE ATT&CK techniques.
10. Produce structured case reports for investigation and record keeping.
11. Present cases, indicators, trends, and triage information in a web dashboard.
12. Optionally forward selected case information to Splunk for SIEM monitoring.
13. Experiment with URL-based machine learning without allowing the model to override the primary detection engine.

## Platform capabilities

| Area | Implemented capability |
|---|---|
| Email input | Parse raw email bytes and `.eml` files |
| Header analysis | SPF, DKIM, DMARC, authentication alignment, and Reply-To mismatch checks |
| Content analysis | Phishing language indicators and suspicious HTML structures |
| URL analysis | IP-hosted URLs, URL shorteners, excessive subdomains, encoded characters, and lookalike domains |
| Attachment analysis | Risky extensions, double extensions, file-signature checks, size, content type, and SHA-256 |
| Threat intelligence | Local lookup of URLs, domains/hostnames, and IP addresses; separate malicious and allowlist results |
| Feed management | Configured text feeds and TAXII 2.1/STIX feed handling |
| Detection | Centralized weighted rules, evidence records, score cap, and severity classification |
| MITRE ATT&CK | Evidence-based mappings, including supported link, attachment, callback, impersonation, and masquerading scenarios |
| Reporting | JSON, Markdown, and HTML case reports |
| Dashboard | Case overview, statistics, search/filter, IOC views, threat-intel lookup, MITRE and campaign views, and analyst triage |
| SIEM | Optional Splunk HTTP Event Collector (HEC) integration |
| Machine learning | Experimental URL classification and model evaluation |
| Testing | Automated pytest suite covering core modules and pipeline behavior |

---

## Architecture and processing workflow

VIGILIA uses a modular architecture. Each component has a focused responsibility and passes structured evidence to the next stage.

### High-level workflow

```text
                    Suspicious email (.eml / raw bytes)
                                  |
                                  v
                           Email Parser
                                  |
              +-------------------+-------------------+
              |                   |                   |
              v                   v                   v
        Header Analyzer     Content Analyzer      URL Analyzer
              |                   |                   |
              +-------------------+-------------------+
                                  |
                                  v
                         Attachment Analyzer
                                  |
                                  v
                     Threat Intelligence Enrichment
                       (local database and feeds)
                                  |
                                  v
                         Detection Engine
                  (rules, weights, evidence correlation)
                                  |
                                  v
                     Risk Score and Severity
                                  |
                    +-------------+-------------+
                    |             |             |
                    v             v             v
                MITRE ATT&CK   Case Reports   Dashboard Case
                    |             |             |
                    +-------------+-------------+
                                  |
                                  v
                        Optional Splunk HEC
```

The diagram is conceptual: analyzers operate on the parsed message and the detection engine coordinates the findings. Threat-feed downloads and database updates are separate maintenance operations; they are not performed as part of every email analysis.

### Processing stages

1. **Input:** the system accepts a path to an `.eml` file or raw email bytes through the Python pipeline.
2. **Parsing:** the parser extracts headers, authentication results, body representations, URLs, and attachment metadata.
3. **Evidence collection:** the header, content, URL, and attachment analyzers inspect their respective data.
4. **Threat-intelligence enrichment:** extracted indicators are checked against the local database and configured intelligence.
5. **Rule evaluation:** the Detection Engine converts supported signals into standardized findings with rule IDs, explanations, evidence, and risk points.
6. **Risk assessment:** rule points are combined and capped at 100; the final score is mapped to a severity.
7. **ATT&CK context:** supported findings are mapped to techniques where the evidence meets the mapping conditions.
8. **Case generation:** the report generator creates the structured case and report outputs.
9. **Investigation:** the dashboard displays cases and allows an analyst to record status, verdict, and notes.
10. **SIEM forwarding:** when enabled, selected analysis information is sent to Splunk. Report saving occurs before forwarding, so a Splunk delivery failure does not discard the local report.

### Main orchestration

`main.py` exposes `run_pipeline(...)` and a command-line entry point. The pipeline accepts an email source and supports options for the output directory, trusted authentication server identity, Splunk forwarding, and optional ML/VT assessment parameters through the Python function.

---

## Detection layers

### 1. Email parsing

`src/email_parser.py` is responsible for extracting the message data used by the other modules. The parser handles `.eml` input and raw message bytes and provides structured information including:

- Email headers and sender-related fields.
- Authentication-Results information.
- Plain-text and HTML body representations.
- URLs found in the message.
- Attachment metadata and extracted attachment bytes for in-memory inspection.

The parser prepares data; it does not make the final phishing decision.

### 2. Header and email authentication analysis

`src/header_analyzer.py` evaluates sender authentication and identity-related evidence.

| Mechanism | What it checks | Why it matters |
|---|---|---|
| SPF | Whether the sending server is authorized by the sender domain's SPF policy | A failure can indicate unauthorized sending infrastructure |
| DKIM | Whether the message's DKIM signature validation result is successful | A failure can indicate a signature or message-integrity problem |
| DMARC | Whether the visible From domain passes DMARC alignment and policy evaluation | A failure can be relevant to sender-domain spoofing |
| Reply-To | Whether the Reply-To identity differs from the visible From identity | A mismatch may redirect replies to a different domain |

Authentication results are not blindly trusted. The pipeline supports a configured `trusted_authserv_id`; results from untrusted authentication services are not treated as authoritative. Missing or unknown authentication results are not automatically scored as failures.

### 3. Content and HTML analysis

`src/content_analyzer.py` inspects message text and HTML for indicators such as:

- Urgency and pressure language.
- Requests to verify credentials or passwords.
- Impersonation-related language.
- HTML password input fields.
- Hidden HTML elements.
- Iframes.
- Mismatches between displayed link text and actual link destinations.

`src/keyword_intel.py` loads and validates the local keyword-intelligence database in `datasets/phishing_keywords.json`. This keeps keyword indicators and their source metadata in a data file rather than embedding the complete keyword list in the analyzer.

Keyword and HTML indicators are evidence. Their meaning and contribution to the final score are determined by the Detection Engine.

### 4. URL analysis

`src/url_analyzer.py` extracts URL features and detects suspicious URL patterns. Current checks include:

- IP addresses used as URL hostnames.
- Known URL-shortening services.
- Three or more subdomains.
- Encoded characters that may obscure a URL.
- Lookalike domains resembling trusted brands.

The analyzer also provides lexical URL features used by the experimental ML model.

**VIGILIA does not automatically visit suspicious URLs as part of its normal analysis.** It does not need to load a phishing page or follow a redirect to produce its local URL findings.

### 5. Attachment analysis

`src/attachment_analyzer.py` performs limited static inspection. It examines attachment metadata and selected byte signatures without executing the file.

It records or detects:

- Filename and extension.
- Declared content type.
- File size.
- SHA-256 hash.
- A limited set of recognizable file signatures, such as PDF, common image formats, ZIP, OLE, PE, ELF, RTF, and gzip.
- Dangerous executable or script-related extensions.
- Deceptive double extensions, such as a document-like extension followed by an executable extension.
- Mismatches between a recognized file signature and the filename extension.

Attachment analysis is deliberately limited. A signature-prefix check is not a complete file-format validator, and a suspicious extension does not by itself prove that a file is malicious.

The attachment analyzer returns signals; it does not independently assign the overall email verdict. The Detection Engine applies the attachment rules and their weights.

### 6. Threat-intelligence enrichment

`src/threat_intel.py` and `src/threat_intel_database.py` perform lookups against the local SQLite threat-intelligence database.

Supported indicator categories include:

- URLs.
- Domains and hostnames.
- IPv4 addresses.
- IPv6 addresses.

The system maintains malicious intelligence separately from allowlist entries. This distinction is important: an allowlist match is not the same thing as a malicious match.

A positive match adds useful evidence. A no-match result does **not** prove that an indicator is safe; it only means that the configured local intelligence did not identify it.

---

## Risk scoring

The Detection Engine is the only component responsible for the final rule-based risk assessment.

Each triggered rule creates a structured finding containing a rule ID, category, title, description, points, and supporting evidence. The score is calculated from the triggered findings and capped at 100.

### Severity levels

| Severity | Score |
|---|---:|
| Low | 0–29 |
| Medium | 30–59 |
| High | 60–84 |
| Critical | 85–100 |

### Examples of implemented rule weights

The following are examples of the configured rules in the current implementation. They are not a complete list of every finding condition.

| Rule ID | Detection | Points |
|---|---|---:|
| HDR-001 | SPF authentication failed | 15 |
| HDR-002 | DKIM authentication failed | 15 |
| HDR-003 | DMARC authentication failed | 20 |
| HDR-004 | Reply-To address mismatch | 20 |
| CNT-001 | Urgency language detected | 5 |
| CNT-002 | Credential request detected | 10 |
| CNT-003 | Impersonation language detected | 10 |
| CNT-004 | HTML password field detected | 20 |
| CNT-005 | Hidden HTML elements detected | 5 |
| CNT-006 | HTML iframe detected | 5 |
| URL-001 | URL uses an IP address | 15 |
| URL-002 | URL uses a shortening service | 10 |
| URL-003 | URL contains excessive subdomains | 10 |
| URL-004 | URL contains encoded characters | 5 |
| URL-005 | Potential lookalike domain detected | 25 |
| TI-001 | Known malicious indicator detected | 50 |
| ATT-002 | Potentially misleading double extension | 15 |
| ATT-003 | Attachment extension/signature mismatch | 15 |

A dangerous attachment extension is also evaluated by the attachment rule logic. The exact finding set depends on the attachment characteristics and the rule implementation.

The dashboard's case report exposes the triggered rules and their individual contributions. This makes the score more transparent than a single unexplained classification label.

---

## Threat intelligence and feed management

VIGILIA uses a local database so that indicator checks can be performed during email analysis without downloading a feed for every message.

The feed-management modules are:

- `src/threat_feed_manager.py` — loads and validates feed configuration and handles supported feed downloads.
- `src/threat_feed_parser.py` — normalizes and parses feed indicators.
- `src/threat_feed_updater.py` — coordinates downloading, parsing, and database updates.
- `src/threat_intel_database.py` — stores and queries indicator records.
- `src/threat_intel.py` — enriches indicators during analysis.

### Configured feed sources

The supplied `datasets/threat_feeds.json` includes configuration entries for:

| Feed | Indicator type / format | Configuration |
|---|---|---|
| OpenPhish Community Feed | URL / text | Enabled |
| PhishStats | Mixed / JSON API | Disabled |
| Phishing.Database active URLs | URL / text | Enabled |
| Phishing.Database active domains | Domain / text | Enabled |
| Phishing.Database active IPs | IP / text | Enabled |
| Feodo Tracker | IP / text | Enabled |
| dPhish | STIX / TAXII 2.1 | Enabled |

Feed configuration and feed support are not the same as a guarantee that every remote service is always available. Updates depend on the feed endpoint, network access, and valid feed content.

Feed downloads are separate from the per-email detection pipeline. The updater validates and parses feed data before storing indicators.

### Allowlist support

The database also supports allowlist entries. This helps distinguish known trusted indicators from malicious intelligence and reduces the risk of treating every database match as a threat.

The dashboard includes an analyst triage area for adding and removing blocklist or allowlist entries with a reason and author. The triage history is recorded locally.

---

## MITRE ATT&CK mapping

`src/mitre_attack_mapper.py` maps supported findings to MITRE ATT&CK techniques.

The mapping is evidence-driven: severity alone is not sufficient to assign a technique. For example, the link-based phishing mapping requires a URL plus corroborating phishing evidence or a relevant threat-intelligence confirmation.

The implementation includes mappings for supported scenarios such as:

- Spearphishing Link (`T1566.002`).
- Spearphishing Attachment (`T1566.001`) when the attachment evidence and mapping conditions support it.
- Spearphishing Voice / callback-style phishing (`T1566.004`).
- Phishing for Information (`T1598.003`).
- Social engineering and impersonation-related techniques.
- Email spoofing-related evidence.
- Masquerading through double file extensions and mismatched file types.
- Domain infrastructure-related context for lookalike domains.

Mappings include supporting reasons, related detection rules, and qualitative confidence labels. These confidence labels describe evidence strength; they are not statistically calibrated probabilities.

A mapping is an analytical interpretation of the observed evidence, not proof that a real-world adversary executed the technique.

---

## Experimental machine learning

VIGILIA includes an experimental URL phishing classification component designed to improve detection research through multiple datasets, machine-learning algorithms, and comparative evaluation.

Unlike a standalone classifier, the ML component operates as a supporting assessment layer. The Detection Engine remains responsible for the final rule-based risk score and severity.

### Dataset diversity and preparation

To improve model generalization and reduce dependence on a single dataset, the training workflow has been expanded to support multiple publicly available data sources.

The datasets include:

- **PhiUSIIL:** A phishing URL dataset containing legitimate and phishing URL samples.
- **LegitPhish:** An additional source of phishing and legitimate URL data for broader training coverage.
- **Faizann24:** An additional phishing URL data source used to expand the training samples.
- **Tranco:** A source of popular domain information that can support legitimate-domain representation and dataset preparation.

Dataset preparation includes data cleaning, URL normalization, duplicate handling, label standardization, and feature extraction.

The project uses the following label convention:

- `0` = legitimate.
- `1` = phishing.

Dataset-specific preparation is important because different sources may use different label conventions, formats, and levels of data quality.

### Machine-learning models

VIGILIA supports the training and evaluation of multiple classification algorithms rather than relying exclusively on a single model.

The evaluated models include:

- Logistic Regression.
- Random Forest.
- [Add other models actually trained.]

Models are evaluated using consistent feature preparation and documented dataset splits wherever applicable.

### Feature engineering

The classifier uses lexical and structural URL characteristics, including:

- URL and hostname length.
- Path and query length.
- Number of dots, hyphens, underscores, and digits.
- Number of subdomains.
- IP-address usage.
- Punycode presence.
- Special character usage.
- HTTPS usage.
- URL encoding characteristics.
- Query parameter count.
- Suspicious keyword indicators.

These features allow the models to identify patterns associated with phishing URLs without needing to visit the destination website.

### Model evaluation and comparison

Model performance is assessed using multiple evaluation metrics:

- Accuracy.
- Precision.
- Recall.
- F1-score.
- False-positive rate (FPR).
- ROC-AUC.
- PR-AUC.
- Confusion matrix.
- Inference latency.

The purpose of comparing multiple models is to identify a suitable classifier based on detection performance, false-positive behavior, and practical inference requirements.

| Evaluation metric | Purpose |
|---|---|
| Accuracy | Overall classification correctness |
| Precision | How many predicted phishing URLs are actually phishing |
| Recall | How many phishing URLs are successfully detected |
| F1-score | Balance between precision and recall |
| False-positive rate | How frequently legitimate URLs are incorrectly flagged |
| ROC-AUC | Ability to distinguish between the two classes |
| PR-AUC | Precision-recall performance, particularly useful with class imbalance |
| Inference latency | Time required to produce a prediction |

**Actual model comparison results:** See the model evaluation results generated by the training pipeline. Performance figures should be reported alongside the corresponding dataset and test-split configuration.

### Inference and integration

The trained classifier is integrated through the `models/` package.

The inference component extracts the required URL features and returns a classification with associated model confidence scores.

Predictions are performed locally without automatically visiting suspicious URLs.

### Separation from the primary detection verdict

The ML component is an experimental and informational assessment layer:

- ML predictions do not independently determine the final email verdict.
- They do not override the Detection Engine.
- They do not automatically change the rule-based risk score or severity.
- Their results provide additional context for investigation and future detection improvements.

This separation preserves the explainability of VIGILIA's primary detection pipeline while allowing machine-learning models to be independently trained, evaluated, and improved.

### Feature set

The current URL model uses 18 lexical and structural features:

1. URL length.
2. Hostname length.
3. Path length.
4. Query length.
5. Number of dots.
6. Number of hyphens.
7. Number of underscores.
8. Number of digits.
9. Number of subdomains.
10. Whether the URL uses an IP address.
11. Whether punycode is present.
12. Whether an `@` symbol is present.
13. Whether a port is present.
14. Whether a fragment is present.
15. Whether HTTPS is used.
16. Number of encoded characters.
17. Number of query parameters.
18. Whether suspicious keywords are present.

### Training and evaluation

The model code includes:

- Logistic Regression.
- Random Forest.
- Shared dataset preparation and evaluation utilities.
- Feature-ablation experiments.
- Hostname/domain grouping experiments.
- Model artifact and metrics persistence.

The grouped split uses `StratifiedGroupKFold` with five folds and a fixed random seed. It selects one fold as the test partition and checks that registered-domain groups do not overlap between training and testing. This is intended to reduce domain leakage compared with a purely random URL-level split.

The evaluation code records accuracy, precision, recall, F1 score, false-positive rate, ROC-AUC, PR-AUC, confusion-matrix values, and inference latency.

The repository contains prepared PhiUSIIL training/test data and trained model artifacts. The combined-dataset preparation code also supports PhiUSIIL and LegitPhish, but the required LegitPhish source file must be supplied separately. The standard `train_models` entry point uses the default prepared train/test data; do not assume that the combined dataset has been used to train the currently deployed model unless you have explicitly prepared and trained from it.

### Inference

`models/inference.py` loads the Random Forest artifact and returns a phishing or legitimate prediction with class probabilities. Its URL prediction path uses locally extracted URL features and does not make a network request.

### Important separation from the main verdict

The ML assessment is informational only:

- It does not add points to the rule-based score.
- It does not change the severity.
- It does not override the Detection Engine.
- Its aggregate URL probability should not be interpreted as a calibrated probability that the entire email is phishing.

This separation preserves the explainability and consistency of the main detection pipeline while allowing model performance to be researched independently.

---

## Incident reports

`src/report_generator.py` creates structured case reports.

The report generator supports:

- JSON output for structured processing.
- Markdown output for readable analyst documentation.
- HTML output for browser-based viewing.

Reports can include:

- Case identifier and creation information.
- Selected email header metadata.
- Risk score and severity.
- Findings grouped by detection category.
- Rule identifiers, explanations, points, and evidence.
- Extracted indicators and threat-intelligence results.
- Attachment metadata and hashes.
- MITRE ATT&CK mappings.
- Recommendations for analyst investigation.
- Experimental ML assessment information when available.

Raw email body content and attachment bytes are deliberately excluded from the report. The report contains selected metadata and findings rather than copying the complete message or its attached files.

The pipeline saves local report files before attempting Splunk forwarding. This keeps the local investigation output available even if the SIEM endpoint is unavailable.

---

## VIGILIA SOC dashboard

The Flask dashboard is the analyst-facing interface for exploring the cases produced by the pipeline.

### Dashboard overview

The overview page provides visual summaries such as:

- Case and risk KPIs.
- Severity distribution.
- Findings by detection layer.
- Most frequently triggered rules.
- SPF, DKIM, and DMARC failure statistics.
- Content indicators.
- MITRE ATT&CK technique counts.
- Case activity over time.

### Cases and investigation reports

The Cases view supports searching and filtering cases by text, severity, and date. An individual case report presents the score, triggered rules, evidence, threat-intelligence context, attachment findings, MITRE mappings, and ML assessment information where available.

### Threat intelligence and IOCs

The dashboard provides:

- Indicator lookup for URLs, domains, and IP addresses.
- Malicious and allowlist match context.
- Database coverage information.
- Indicators observed in analyzed cases.
- CSV export of IOC information.

### MITRE and campaign views

Dedicated views present MITRE ATT&CK mappings and campaign-oriented groupings derived from available case information. These are investigation aids, not claims that all related cases have been attributed to the same actor.

### Analyst triage

The triage interface allows an analyst to add or remove blocklist and allowlist entries and record a reason and author. It also displays the local history of these actions.

### Analyst review

Case review supports:

- Status: open, investigating, or closed.
- Verdict: undetermined, true positive, or false positive.
- Analyst notes.

This provides a basic investigation workflow beyond simply displaying an automated score.

---

## Splunk integration

`src/splunk_integration.py` supports forwarding analysis events to Splunk through the HTTP Event Collector (HEC).

Splunk can be used to search and monitor VIGILIA's selected analysis events alongside other SIEM data.

Configuration is provided through environment variables, including:

- `SPLUNK_HEC_URL`
- `SPLUNK_HEC_TOKEN`
- `SPLUNK_INDEX`
- `SPLUNK_SOURCE`
- `SPLUNK_SOURCETYPE`
- `SPLUNK_TIMEOUT`
- `SPLUNK_CA_CERT`

The integration is optional. Use `--no-splunk` to run the command-line pipeline without forwarding.

The project is designed to forward selected metadata and analysis information rather than raw email bodies or attachment contents. The main pipeline's approved email metadata includes sender, subject, and message ID.

---

## Project structure

The following is a simplified view of the main source tree. Dataset files, model artifacts, generated reports, and sample emails are omitted from this overview.

```text
VIGILIA/
├── main.py
├── requirements.txt
├── pytest.ini
├── .env.example
├── README.md
│
├── src/
│   ├── email_parser.py
│   ├── header_analyzer.py
│   ├── content_analyzer.py
│   ├── url_analyzer.py
│   ├── attachment_analyzer.py
│   ├── detection_engine.py
│   ├── keyword_intel.py
│   ├── threat_intel.py
│   ├── threat_intel_database.py
│   ├── threat_feed_manager.py
│   ├── threat_feed_parser.py
│   ├── threat_feed_updater.py
│   ├── mitre_attack_mapper.py
│   ├── report_generator.py
│   ├── splunk_integration.py
│   └── virus_total_client.py
│
├── models/
│   ├── model_utils.py
│   ├── train_models.py
│   ├── random_forest.py
│   ├── logistic_regression.py
│   ├── inference.py
│   ├── evaluation.py
│   ├── feature_ablation.py
│   ├── hostname_features.py
│   ├── hostname_experiment.py
│   └── hostname_ablation.py
│
├── dashboard/
│   ├── app.py
│   ├── templates/
│   └── static/
│
├── datasets/
│   ├── phishing_keywords.json
│   ├── threat_feeds.json
│   ├── demo_allowlist.csv
│   ├── raw/
│   └── processed/
│
├── tests/
│   ├── test_email_parser.py
│   ├── test_header_analyzer.py
│   ├── test_content_analyzer.py
│   ├── test_url_analyzer.py
│   ├── test_detection_engine.py
│   ├── test_mitre_attack_mapper.py
│   ├── test_report_generator.py
│   ├── test_pipeline.py
│   ├── test_threat_intel.py
│   ├── test_threat_intel_database.py
│   ├── test_threat_feed_manager.py
│   ├── test_threat_feed_parser.py
│   ├── test_threat_feed_updater.py
│   ├── test_splunk_integration.py
│   └── test_models.py
│
├── mitre_emails/
└── output/
```

### Important directories

| Directory | Purpose |
|---|---|
| `src/` | Core parsing, analysis, detection, enrichment, mapping, and reporting modules |
| `models/` | ML dataset preparation, training, evaluation, experiments, and inference |
| `dashboard/` | Flask application, HTML templates, CSS, and branding assets |
| `datasets/` | Keyword intelligence, feed configuration, allowlist data, and ML datasets |
| `tests/` | Automated unit and integration tests |
| `mitre_emails/` | Sample `.eml` messages used to exercise different ATT&CK and detection scenarios |
| `output/` | Generated case reports, dashboard case data, and ML evaluation reports |

---

## Installation

### Requirements

- Python 3.13 is the development environment used for the project.
- pip.
- Git (if cloning the repository).
- Splunk with HTTP Event Collector enabled (optional).
- Network access only when installing dependencies or updating remote threat feeds.

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd VIGILIA
```

Replace the URL with the actual repository URL.

### 2. Create and activate a virtual environment

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux/macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The requirements include Flask, pytest, pandas, NumPy, scikit-learn, joblib, requests, tldextract, BeautifulSoup, NLTK, and python-dotenv.

### 4. Configure the environment

Copy the example configuration:

**Windows PowerShell**

```powershell
Copy-Item .env.example .env
```

**Linux/macOS**

```bash
cp .env.example .env
```

Edit `.env` with the values for your own environment. Do not commit `.env`, real tokens, passwords, private keys, or local certificates.

### 5. Check the command-line options

```powershell
python main.py --help
```

---

## Configuration

The `.env.example` file documents the available Splunk and optional VirusTotal settings.

### Splunk

Set the HEC URL, token, index, source, sourcetype, timeout, and certificate path if required by your deployment.

Keep TLS verification enabled. Configure a trusted CA certificate when your Splunk deployment uses a private CA; do not disable certificate verification as a routine workaround.

### VirusTotal

A VirusTotal client and optional pipeline parameter are present in the codebase. VirusTotal is not required for the standard local detection workflow described in this README. The primary attachment checks described above are static local checks and do not depend on VirusTotal.

---

## Running VIGILIA

### Analyze an email from the command line

```powershell
python main.py "datasets/sample_phishing_email.eml"
```

By default, the CLI attempts Splunk forwarding. To perform local analysis without Splunk:

```powershell
python main.py "datasets/sample_phishing_email.eml" --no-splunk
```

Choose a different output directory:

```powershell
python main.py "datasets/sample_phishing_email.eml" --output-dir "output"
```

If you have a trusted authentication-results service identifier configured for your mail environment, you can supply it:

```powershell
python main.py "datasets/sample_phishing_email.eml" --trusted-authserv-id "mail.example.org" --no-splunk
```

Use a real trusted identifier appropriate to your mail infrastructure; the example above is illustrative.

### Start the web dashboard

From the project root, with the virtual environment activated:

```powershell
python -m dashboard.app
```

Then open:

```text
http://127.0.0.1:5000
```

The dashboard reads generated cases from the local output directory. Analyze an `.eml` file through the dashboard's upload form or run the CLI pipeline first to populate cases.

For local development, keep the dashboard bound to localhost unless you have configured appropriate authentication, access controls, and deployment security.

---

## Threat-feed operations

Feed configuration is stored in:

```text
datasets/threat_feeds.json
```

The updater module exposes operations for updating a configured feed and importing local domain blocklists or allowlist CSV data. These operations are separate from email analysis.

The project includes tests for feed configuration, parsing, and update behavior. Before relying on a feed operationally, check its current availability and confirm that the resulting database update completed successfully.

---

## Machine-learning workflow

VIGILIA uses a dedicated machine-learning workflow for dataset preparation, feature extraction, model training, evaluation, and inference.

The workflow consists of:

1. **Dataset collection:** Obtain phishing and legitimate URL samples from supported public datasets.
2. **Dataset preparation:** Clean, normalize, deduplicate, and standardize labels.
3. **Feature extraction:** Convert URLs into numerical lexical and structural features.
4. **Dataset splitting:** Separate training and testing data to evaluate model performance on unseen samples.
5. **Model training:** Train multiple classification algorithms using the prepared features.
6. **Model evaluation:** Compare models using accuracy, precision, recall, F1-score, false-positive rate, ROC-AUC, PR-AUC, and inference latency.
7. **Model selection:** Identify an appropriate model based on evaluation results and detection requirements.
8. **Model persistence:** Save trained model artifacts and associated evaluation information.
9. **Inference:** Load the selected trained model and classify URLs locally.

The training and evaluation scripts are maintained under `models/`, while prepared datasets and model artifacts are stored separately.

Refer to the individual model scripts and their generated evaluation reports for the exact training configuration and results.

**Reproducibility:** Dataset versions, preprocessing settings, feature definitions, model parameters, and train/test partitions should be retained alongside evaluation results to support consistent comparisons.

---

## Testing

The project uses pytest.

Run the full test suite from the project root:

```powershell
pytest -q
```

Run with verbose output:

```powershell
pytest -v
```

Run a focused module test:

```powershell
pytest tests/test_detection_engine.py -v
pytest tests/test_pipeline.py -v
pytest tests/test_splunk_integration.py -v
```

The development history includes a reported run of **566 passing tests on 28 December 2026**. This is a historical project result, not a claim that the exact uploaded archive has just been executed in a clean environment. Re-run the suite after installation and before publishing a release.

---

## Security, privacy, and safe handling

VIGILIA is a defensive analysis and educational platform. Its current safeguards and design choices include:

- Suspicious URLs are analyzed locally and are not automatically visited.
- Attachments are not executed.
- Attachment bytes are inspected in memory for limited static characteristics.
- Attachment contents are not included in generated reports.
- Raw email body content is excluded from generated reports.
- Selected metadata, rather than raw email content, is forwarded to Splunk.
- Threat-intelligence downloads are separate from per-email analysis.
- Missing threat-intelligence matches are not interpreted as proof of safety.
- Missing or unknown email authentication results are not automatically treated as failures.
- ML predictions do not override the main rule-based risk assessment.

### Before publishing to GitHub

Review the repository carefully before pushing it to a public remote.

Do not publish:

- `.env` or any real API/HEC tokens.
- Private keys, certificates, or local credential material.
- Local databases or backups unless you intentionally want to distribute them and have reviewed their contents and licensing.
- Private email samples or reports containing personal or sensitive information.
- Large raw datasets or trained artifacts unless their redistribution is permitted and their size is appropriate.

The project `.gitignore` is intended to exclude environment files, local databases, backups, certificates, generated output, and model artifacts. However, `.gitignore` does not remove files that are already tracked by Git. Check the Git index and repository history before publishing. If a real credential was ever committed, rotate it; deleting the file in a later commit is not sufficient.

---

## Known limitations

VIGILIA is a project and prototype platform, not a replacement for a production secure email gateway or a fully managed enterprise SOC.

Current limitations include:

1. **Static attachment inspection:** file-signature checks cover selected formats and are not equivalent to antivirus scanning, sandboxing, or full file-format validation.
2. **No URL detonation:** suspicious links are not opened, so the platform does not discover live page behavior or redirect chains through browsing.
3. **Threat-intelligence coverage:** local database results depend on the sources imported and the freshness of the last successful feed update.
4. **Heuristic detection:** keyword, HTML, header, and URL rules can produce false positives or miss new phishing techniques.
5. **MITRE mapping:** mappings are evidence-based interpretations and are limited to the techniques and conditions implemented in the mapper.
6. **ML generalization:** model metrics depend on the selected dataset, label quality, split strategy, and feature set. Strong benchmark results do not guarantee performance on future real-world URLs.
7. **Dashboard deployment:** the Flask dashboard is intended for controlled local/project use; production deployment would require additional authentication, authorization, operational hardening, and monitoring.
8. **SIEM availability:** Splunk forwarding depends on correct HEC configuration, connectivity, certificate trust, and token permissions.

---

## Future development

Potential next steps include:

- Add broader attachment-format identification and optional safe sandbox integration.
- Expand and validate threat-intelligence sources and update monitoring.
- Continue evaluating models on multiple appropriately licensed datasets and independent test sets.
- Compare model performance using false-positive rate, precision, recall, F1, ROC-AUC, PR-AUC, and domain-separated testing.
- Improve dashboard case correlation, analyst workflow, and export capabilities.
- Expand evidence-backed MITRE ATT&CK mappings with additional carefully tested scenarios.
- Add authentication and role-based access controls before any shared or production deployment.
- Add reproducible model/data versioning and documented evaluation reports.

---

## Technology stack

| Technology | Role |
|---|---|
| Python | Main application and analysis logic |
| Flask | Web dashboard |
| SQLite | Local threat-intelligence storage |
| pandas and NumPy | Dataset preparation and numerical processing |
| scikit-learn | Machine-learning models and evaluation |
| joblib | Model persistence |
| BeautifulSoup | HTML email content inspection |
| tldextract | Domain parsing and grouping |
| requests | Threat-feed and integration HTTP requests |
| NLTK | NLP-related dependency |
| pytest | Automated testing |
| Splunk HEC | Optional SIEM event forwarding |
| MITRE ATT&CK | Adversary technique context |
| JSON / Markdown / HTML | Case report formats |

---

## Project status

VIGILIA brings together email parsing, multi-layer phishing evidence collection, centralized risk scoring, local threat intelligence, attachment metadata checks, ATT&CK context, incident reporting, analyst triage, dashboard visualization, optional SIEM forwarding, and experimental URL machine learning.

The key architectural decision is the separation between evidence collection and final risk assessment. This makes the system easier to test, explain, extend, and demonstrate.

**Project name:** VIGILIA  
**Project type:** Email phishing detection, investigation, and security monitoring platform  
**Primary language:** Python  
**Dashboard:** Flask  
**Testing:** pytest

<img width="1888" height="922" alt="image" src="https://github.com/user-attachments/assets/98d4b725-cd98-4af1-9c9e-ebb109a411c5" />
<img width="1889" height="919" alt="image" src="https://github.com/user-attachments/assets/f9f8d05e-8da4-47fc-9a83-a669d4f0fe7d" />
<img width="1882" height="924" alt="image" src="https://github.com/user-attachments/assets/40a40e5c-f3fa-4337-97aa-7f59f0c39fe3" />
<img width="1882" height="924" alt="image" src="https://github.com/user-attachments/assets/332c4358-6677-4b73-a8d2-87d01f9a0434" />
<img width="1886" height="923" alt="image" src="https://github.com/user-attachments/assets/764a733d-d9ff-47de-bd75-56fb83ae92c5" />
<img width="1884" height="920" alt="image" src="https://github.com/user-attachments/assets/a5d45f24-ea88-4368-a20c-156fa843ecf4" />
<img width="1884" height="921" alt="image" src="https://github.com/user-attachments/assets/24397f43-d076-48cc-a6d8-08f374b0643a" />
<img width="1881" height="921" alt="image" src="https://github.com/user-attachments/assets/f5e6e8fb-74a3-40e5-b7d8-0c08c7ca28d8" />
<img width="1886" height="923" alt="image" src="https://github.com/user-attachments/assets/9f221487-c245-47a6-b38e-a62f5da59528" />
<img width="1887" height="920" alt="image" src="https://github.com/user-attachments/assets/0ff06305-d89a-41ee-a397-65e0c5728092" />
<img width="1882" height="921" alt="image" src="https://github.com/user-attachments/assets/74c7d596-7f38-4a2f-af4b-492d6f1f7949" />
<img width="1882" height="921" alt="image" src="https://github.com/user-attachments/assets/565611e2-a4dc-4ce8-9484-739575b65b6e" />
<img width="1881" height="921" alt="image" src="https://github.com/user-attachments/assets/4f68e050-3647-403e-9eee-51825a7cf489" />
<img width="1888" height="918" alt="image" src="https://github.com/user-attachments/assets/94a64acf-8466-4113-8fc7-a6936437673d" />
<img width="1890" height="919" alt="image" src="https://github.com/user-attachments/assets/94f4167c-865d-43c0-899b-dc1be318a325" />
<img width="1884" height="922" alt="image" src="https://github.com/user-attachments/assets/7ddf22a8-fdce-44ee-a59c-afe3ca3d63cd" />
<img width="1885" height="924" alt="image" src="https://github.com/user-attachments/assets/ffc67f3c-0666-4429-ad9f-9b10fe871fbf" />
<img width="1886" height="921" alt="image" src="https://github.com/user-attachments/assets/19c5822e-6054-48b7-92d1-18cdbc088d2e" />
<img width="1883" height="921" alt="image" src="https://github.com/user-attachments/assets/82d00756-0f47-47a1-92d3-120d435a8a99" />
<img width="1885" height="920" alt="image" src="https://github.com/user-attachments/assets/76b05fb7-a03c-46d5-ac1a-00d408f01811" />
<img width="1885" height="923" alt="image" src="https://github.com/user-attachments/assets/b85cc681-9b5f-4bad-a829-7235d2bfd9c8" />
<img width="1886" height="916" alt="image" src="https://github.com/user-attachments/assets/40987464-1c25-48b8-947e-8e5b2f0b17ab" />
<img width="1887" height="921" alt="image" src="https://github.com/user-attachments/assets/552d2636-52ef-4632-9d44-ef4b2c51f272" />
<img width="1884" height="919" alt="image" src="https://github.com/user-attachments/assets/6ccac9ea-44f6-4e14-9b1b-71ec2635279a" />


















