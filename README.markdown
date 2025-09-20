# Phishing Email Detection System

## Overview

This is a Python-based phishing email detection system that analyzes email files (`.eml`) for suspicious phrases based on configurable rules. It uses SQLite to store detection results and provides an interactive interface to analyze emails, view flagged records, and display database statistics.

The system checks email content for predefined suspicious phrases within specified segments (e.g., HTML body or email headers) and logs any matches to a SQLite database (`phishing_reports.db`). It supports CSV, TXT, and Excel files for rule configuration and includes sample email files for testing.

## Features

- Analyze `.eml` files for phishing indicators.
- Configurable rules to define suspicious phrases and search segments.
- Store detection results in a SQLite database.
- View detailed database records with optional filtering by email file or phrase.
- Display statistics on total reports, common phrases, and recent activity.
- Interactive command-line interface for ease of use.

## Requirements

To run this program, you need the following:

### Software

- **Python 3.6+**: Ensure Python is installed on your system.
- **SQLite**: Typically bundled with Python, but can be installed separately if needed:
  - Ubuntu/Debian: `sudo apt-get install sqlite3`
  - CentOS/RHEL: `sudo yum install sqlite`
  - macOS: `brew install sqlite`

### Python Libraries

- **pandas**: For reading Excel files (optional, only if using `.xlsx` setup files).
- **openpyxl**: For Excel file support (required if using pandas with `.xlsx`). Install these libraries using pip:

```bash
pip install pandas openpyxl
```

## Installation

1. **Clone the Repository**:

   ```bash
   git clone https://github.com/yourusername/phishing-detector.git
   cd phishing-detector
   ```

2. **Install Dependencies**:

   ```bash
   pip install pandas openpyxl
   ```

3. **Ensure Files Are Present**: The repository includes the following files:

   - `phishing_detector.py`: The main Python script.
   - `setup_rules.csv`: Configuration file with rules for detecting suspicious phrases.
   - `sample_email.eml`: Sample phishing email for testing.
   - `legitimate_email.eml`: Sample legitimate email for testing.
   - `test_phishing_email.eml`: Additional phishing email for testing.

   If any files are missing, the script will create them automatically when run.

## Usage

1. **Run the Program**:

   ```bash
   python3 phishing_detector.py
   ```

2. **Interactive Menu**: The program presents a menu with the following options:

   - **1. Analyze an email file**: Enter the path to an `.eml` file to check for phishing indicators.
     - Example: `test_phishing_email.eml` (for files in the current directory).
     - Use full paths for files elsewhere, e.g., `/home/user/emails/my_email.eml`.
     - Type `cancel` to return to the main menu.
   - **2. View database records**: Display flagged records in `phishing_reports.db`.
     - Optionally filter by email file name or suspicious phrase (press Enter for all records).
   - **3. View database statistics**: Show total reports, most common phrases, and recent activity.
   - **4. Exit**: Quit the program.

3. **Example Interaction**:

   ```plaintext
   Phishing Email Detection System
   ==================================================
   Database initialized: phishing_reports.db
   Loaded 8 rules from setup_rules.csv
   Setup rules loaded successfully!
   
   Choose an option:
   1. Analyze an email file
   2. View database records
   3. View database statistics
   4. Exit
   >> 1
   Enter the path to an email file (.eml) to analyze (or type 'cancel' to return):
   >> test_phishing_email.eml
   [Analysis output showing detected phrases]
   >> 2
   Enter email file name to filter (or press Enter for all):
   >> test_phishing_email.eml
   Enter suspicious phrase to filter (or press Enter for all):
   >>
   ============================================================
   DATABASE RECORDS
   ============================================================
   ID: 1
   Email File: test_phishing_email.eml
   Segment: <body ... </body>
   Suspicious Phrase: click here
   Line Number: 9
   Detection Time: 2025-09-20 19:45:00
   ...
   ```

## Files

- **phishing_detector.py**: Main script implementing the `PhishingDetector` class and interactive interface.
- **setup_rules.csv**: Defines rules for detecting suspicious phrases, with columns:
  - `segment_start`: Start tag/marker (e.g., `<body` or `from:`).
  - `segment_end`: End tag/marker (e.g., `</body>` or `\n`).
  - `phrase`: Suspicious phrase to detect (e.g., `click here`).
  - `segment_type`: `single` (single line) or `multiple` (multi-line).
  - `is_html`: `true` if the segment is HTML, `false` otherwise.
- **sample_email.eml**: Sample phishing email with phrases like "click here," "urgent action," and "verify account."
- **legitimate_email.eml**: Sample legitimate email with no phishing indicators.
- **test_phishing_email.eml**: Additional phishing email to trigger multiple rules.
- **phishing_reports.db**: SQLite database storing flagged records (created automatically).

## Database Access

The program stores flagged phishing detections in `phishing_reports.db`. Each record includes:

- `id`: Unique record ID.
- `email_file`: Path to the analyzed email file.
- `segment_start`: Start tag of the segment.
- `segment_end`: End tag of the segment.
- `suspicious_phrase`: Detected phrase.
- `line_number`: Line number where the phrase was found.
- `detection_time`: Timestamp of detection.

### Accessing Flagged Data

1. **Using the Script**:

   - Select menu option `2` to view database records.
   - Filter by email file (e.g., `test_phishing_email.eml`) or phrase (e.g., `click here`), or press Enter for all records.

2. **Using SQLite Command Line**:

   ```bash
   sqlite3 phishing_reports.db
   ```

   Run queries like:

   ```sql
   .mode column
   .headers on
   SELECT * FROM phishing_reports;
   ```

   Example output:

   ```plaintext
   id          email_file                segment_start  segment_end  suspicious_phrase  line_number  detection_time
   ----------  ------------------------  -------------  -----------  ----------------  -----------  -------------------
   1           test_phishing_email.eml   <body          </body>      click here        9            2025-09-20 19:45:00
   2           test_phishing_email.eml   <body          </body>      urgent action     7            2025-09-20 19:45:00
   ```

3. **Using a GUI Tool**:

   - Install **DB Browser for SQLite** (https://sqlitebrowser.org/).
   - Open `phishing_reports.db` and browse the `phishing_reports` table.
   - Run custom SQL queries for filtering, e.g., `SELECT * FROM phishing_reports WHERE suspicious_phrase = 'click here';`.

## Creating Custom Emails

To test with your own emails:

1. Export emails from an email client (e.g., Outlook, Thunderbird) as `.eml` files.
2. Or create `.eml` files manually, following the format of the provided samples (include headers like `From:`, `To:`, `Subject:`, and HTML/plain text body).
3. Place the `.eml` files in the project directory or specify their full path when prompted.

## Troubleshooting

- **Database Not Found**: Ensure `phishing_reports.db` is in the same directory as `phishing_detector.py`.
- **No Records in Database**: Analyze phishing emails (e.g., `test_phishing_email.eml`) using option 1 to populate the database.
- **File Path Issues**:
  - Use relative paths (e.g., `test_phishing_email.eml`) for files in the project directory.
  - Use absolute paths (e.g., `/home/user/phishing_detector/test_phishing_email.eml`) for files elsewhere.
  - Enclose paths with spaces in quotes: `"C:\My Folder\test email.eml"`.
- **Dependencies**: Install `pandas` and `openpyxl` if using Excel setup files (not required for `setup_rules.csv`).

## Contributing

Feel free to fork this repository, make improvements, and submit pull requests. Suggestions for new features or bug reports are welcome via GitHub issues.