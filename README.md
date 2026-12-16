
# Mini-SIEM Security Analyzer

A lightweight Python-based security log analyzer designed to explore SIEM fundamentals, authentication monitoring, and rule-based threat detection.

## Overview

This project processes simulated authentication logs and identifies suspicious login patterns using rule-based detection logic.

It demonstrates a basic security monitoring workflow:

**Log ingestion → Event parsing → Detection rules → Alerts → JSON reporting**

## Features

- Parse authentication events from CSV files
- Detect 5 failed login attempts from the same IP within 5 minutes
- Detect successful logins preceded by 5 or more failed attempts from the same IP within 5 minutes
- Generate structured security alerts
- Export alerts to a JSON report
- Validate detection behavior using suspicious and benign test scenarios

## Technologies

- Python 3
- Python standard library (`csv`, `datetime`, `collections`, `json`, `pathlib`)
- CSV authentication logs
- JSON reporting

No external Python dependencies are required.

## Detection Rules

| Rule | Description | Severity |
|------|-------------|----------|
| BRUTE_FORCE | 5 failed login attempts from one IP within 5 minutes | MEDIUM |
| SUSPICIOUS_SUCCESSFUL_LOGIN | Successful login following at least 5 failures from the same IP within 5 minutes | HIGH |

Severity levels are illustrative and do not represent a production risk assessment.

### When does the same IP trigger another alert?

The analyzer raises one `BRUTE_FORCE` alert when five failures from one IP fall within a five-minute window, including the exact five-minute boundary. Further failures belong to the same burst until **more than five minutes** pass between consecutive failures from that IP. After that gap, the next burst needs five failures of its own.

For example, five failures at 10:00 and another five at 11:00 generate two alerts if there are no intervening failures. Twelve failures in twelve seconds generate one. A continuous stream can stay in the same burst indefinitely. Successful logins are evaluated separately.

## Project Structure

```text
mini-siem-security-analyzer/
├── logs/
│   └── auth_logs.csv
├── reports/
│   └── security_alerts.json  (generated locally)
├── main.py
├── test_analyzer.py
├── .gitignore
└── README.md
```

## How to Run

Clone the repository:

```bash
git clone https://github.com/GonzzaloBarbosa/mini-siem-security-analyzer.git
cd mini-siem-security-analyzer
```

Run the analyzer:

```bash
python main.py
```

The application generates a JSON report at:

`reports/security_alerts.json`

## Testing

Run the automated tests from the repository root with Python's standard library.

```bash
python -m unittest -v
```

Each test runs the analyzer in a temporary directory with simulated CSV events and checks the resulting JSON. The tests cover repeated bursts, overlapping windows, exact time boundaries, out-of-order input, separate source IPs, and successful logins after both normal and suspicious activity. They leave the sample logs and local report untouched.

## Limitations

This is an educational security log analyzer, not a full SIEM platform.

- Uses simulated CSV logs rather than live event ingestion
- Does not integrate with Splunk or Elasticsearch
- Does not include dashboards or real-time monitoring
- Detection rules are simplified and may produce false positives or false negatives
- Login correlation is based on source IP, not necessarily the same user account

## Future Improvements

- Parse Linux SSH authentication logs
- Make detection thresholds configurable
- Introduce additional detection rules
- Explore integration with Splunk or the Elastic Stack

## Learning Objectives

This project was developed to strengthen practical knowledge of security monitoring, event correlation, and detection engineering while preparing for the CompTIA Security+ certification.
