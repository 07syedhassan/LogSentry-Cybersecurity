
# LogSentry - Authentication Log Analyzer

## Overview

LogSentry is a Python-based cybersecurity project
that analyzes authentication logs and detects
suspicious login activity.

## Week 3 Features

- Linux SSH authentication log parsing
- CSV authentication log parsing
- Multiple log format support
- Brute-force attack detection
- Configurable detection threshold
- Time-window-based detection
- Malformed input handling
- Missing and empty file handling
- CSV alert report generation
- JSON alert report generation
- Terminal security summaries

## Technologies

- Python
- Regular Expressions
- CSV
- JSON
- Argparse
- Pytest
- Datetime

## Project Structure

```text
Login_Log_Analyzer/
├── logsentry.py
├── detector.py
├── linux_parser.py
├── report_generator.py
├── test_detector.py
├── test_linux_parser.py
├── test_reports.py
├── sample_auth.log
├── sample_auth.csv
├── sample_auth_linux.log
├── alerts.csv
├── alerts.json
├── requirements.txt
└── README.md
```

## How to Run

### Original text format

python logsentry.py sample_auth.log --format text

### CSV format

python logsentry.py sample_auth.csv --format csv

### Linux authentication format

python logsentry.py sample_auth_linux.log --format linux

## Detection Rule

Threshold: 5 failed attempts

Time Window: 2 minutes

Rule Name: BRUTE_FORCE_DETECTED

## Generated Reports

- alerts.csv
- alerts.json

## Run Automated Tests

python -m pytest -v

## Disclaimer

This project uses synthetic authentication
logs for educational and testing purposes.
