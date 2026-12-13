
# LogSentry - Authentication Log Analyzer

## Project Overview
LogSentry is a beginner-level cybersecurity project developed
during Week 1 of my SkillMe Cybersecurity Internship.

It is a Python-based tool that reads authentication log files,
extracts important login information, and generates a summary.

## Features
- Reads authentication logs line by line.
- Uses Regular Expressions to extract log information.
- Extracts timestamps, usernames, IP addresses and login results.
- Stores parsed records as Python dictionaries.
- Counts successful and failed login attempts.
- Detects and skips malformed log entries.
- Accepts a log file path through command-line arguments.

## Technologies Used
- Python 3
- Regular Expressions (re)
- Dictionaries and Lists
- File Handling
- Argparse

## Project Structure

Login_Log_Analyzer/
- sample_auth.log
- logsentry.py
- README.md
- requirements.txt

## How to Run

1. Install Python 3.
2. Open the project folder in VS Code.
3. Open the terminal.
4. Run:

python logsentry.py

To provide a different log file:

python logsentry.py another_file.log

## Sample Output
The program displays:
- Total lines read
- Valid records parsed
- Successful login attempts
- Failed login attempts
- Malformed lines skipped

## Ethical and Legal Statement

This project uses only generated sample authentication logs.

I will only analyze logs from systems that I own
or have explicit permission to access.

Scanning, accessing or attacking systems without
authorization is unethical and may be illegal.

## Learning Outcomes

Through this project, I learned:
- Authentication log analysis
- Python file handling
- Regular expression parsing
- Data extraction and structuring
- Basic security log analysis
- Error handling

## Author
Hassan Mustafa Syed

SkillMe Cybersecurity Internship
Week 1 Project

## Week 2: Detecting Repeated Failed Logins

### New Features
- Failed login counting per IP address.
- Failed login counting per username.
- Top 5 failed login IP addresses.
- Sliding time-window detection.
- Brute-force detection (5 failures within 2 minutes).
- Configurable threshold and time window.
- Automated testing using pytest.

### How to Run

python detector.py

### Run Tests

python -m pytest -v

### Internship
SkillMe Remote Cybersecurity Internship – Week 2