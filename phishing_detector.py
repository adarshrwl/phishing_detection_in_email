
"""
Phishing Email Detection System
Author: Student
Description: A program to detect suspicious phrases in email files based on configurable rules
"""

import re
import csv
import sqlite3
import os
from datetime import datetime
from typing import List, Dict, Tuple, Optional
import pandas as pd

class PhishingDetector:
    """Main class for phishing email detection"""
    
    def __init__(self, db_path: str = "phishing_reports.db"):
        """
        Initialize the PhishingDetector
        Args:
            db_path (str): Path to SQLite database for storing failure reports
        """
        self.setup_rules = []
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize SQLite database for storing phishing reports"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS phishing_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email_file TEXT NOT NULL,
                    segment_start TEXT NOT NULL,
                    segment_end TEXT NOT NULL,
                    suspicious_phrase TEXT NOT NULL,
                    line_number INTEGER,
                    detection_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            conn.close()
            print(f"Database initialized: {self.db_path}")
        except Exception as e:
            print(f"Error initializing database: {e}")
    
    def load_setup_file(self, file_path: str) -> bool:
        """
        Load setup file containing suspicious words/phrases and their search segments
        Supports CSV, TXT, and Excel files
        
        Args:
            file_path (str): Path to the setup file
            
        Returns:
            bool: True if loaded successfully, False otherwise
        """
        try:
            if not os.path.exists(file_path):
                print(f"Setup file not found: {file_path}")
                return False
            
            file_extension = os.path.splitext(file_path)[1].lower()
            
            if file_extension == '.xlsx' or file_extension == '.xls':
                # Load Excel file
                df = pd.read_excel(file_path)
                for _, row in df.iterrows():
                    if len(row) >= 3:
                        rule = {
                            'segment_start': str(row.iloc[0]).strip(),
                            'segment_end': str(row.iloc[1]).strip(),
                            'phrase': str(row.iloc[2]).strip(),
                            'segment_type': str(row.iloc[3]).strip() if len(row) > 3 else 'single',
                            'is_html': str(row.iloc[4]).strip().lower() == 'true' if len(row) > 4 else True
                        }
                        self.setup_rules.append(rule)
                        
            elif file_extension == '.csv':
                # Load CSV file
                with open(file_path, 'r', encoding='utf-8') as csvfile:
                    reader = csv.reader(csvfile)
                    for row in reader:
                        if len(row) >= 3:
                            rule = {
                                'segment_start': row[0].strip(),
                                'segment_end': row[1].strip(),
                                'phrase': row[2].strip(),
                                'segment_type': row[3].strip() if len(row) > 3 else 'single',
                                'is_html': row[4].strip().lower() == 'true' if len(row) > 4 else True
                            }
                            self.setup_rules.append(rule)
                            
            elif file_extension == '.txt':
                # Load text file (assuming comma-separated format)
                with open(file_path, 'r', encoding='utf-8') as txtfile:
                    for line in txtfile:
                        parts = line.strip().split(',')
                        if len(parts) >= 3:
                            rule = {
                                'segment_start': parts[0].strip(),
                                'segment_end': parts[1].strip(),
                                'phrase': parts[2].strip(),
                                'segment_type': parts[3].strip() if len(parts) > 3 else 'single',
                                'is_html': parts[4].strip().lower() == 'true' if len(parts) > 4 else True
                            }
                            self.setup_rules.append(rule)
            
            print(f"Loaded {len(self.setup_rules)} rules from {file_path}")
            return True
            
        except Exception as e:
            print(f"Error loading setup file {file_path}: {e}")
            return False
    
    def load_email_file(self, email_path: str) -> Optional[Dict]:
        """
        Load and parse email file (.eml format)
        
        Args:
            email_path (str): Path to the email file
            
        Returns:
            Dict: Parsed email data with headers and body, or None if failed
        """
        try:
            if not os.path.exists(email_path):
                print(f"Email file not found: {email_path}")
                return None
                
            with open(email_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Split headers and body
            if '\n\n' in content:
                headers_part, body_part = content.split('\n\n', 1)
            else:
                headers_part = content
                body_part = ""
            
            # Parse headers
            headers = {}
            current_header = None
            
            for line in headers_part.split('\n'):
                if line.startswith((' ', '\t')) and current_header:
                    # Continuation of previous header
                    headers[current_header] += ' ' + line.strip()
                elif ':' in line:
                    # New header
                    key, value = line.split(':', 1)
                    current_header = key.strip().lower()
                    headers[current_header] = value.strip()
            
            # Create email data structure
            email_data = {
                'headers': headers,
                'body': body_part,
                'full_content': content,
                'lines': content.split('\n')
            }
            
            print(f"Successfully loaded email: {email_path}")
            return email_data
            
        except Exception as e:
            print(f"Error loading email file {email_path}: {e}")
            return None
    
    def extract_segment(self, email_data: Dict, start_tag: str, end_tag: str, 
                       segment_type: str = 'single') -> List[Tuple[str, int]]:
        """
        Extract content between specified tags from email
        
        Args:
            email_data (Dict): Email data structure
            start_tag (str): Starting tag/marker
            end_tag (str): Ending tag/marker  
            segment_type (str): 'single' for single line, 'multiple' for multi-line
            
        Returns:
            List[Tuple[str, int]]: List of (segment_content, line_number) tuples
        """
        segments = []
        content = email_data['full_content']
        lines = email_data['lines']
        
        try:
            if segment_type == 'single':
                # Single line segment extraction
                for i, line in enumerate(lines, 1):
                    if start_tag.lower() in line.lower():
                        if end_tag.lower() in line.lower():
                            # Both tags in same line
                            start_idx = line.lower().find(start_tag.lower())
                            end_idx = line.lower().find(end_tag.lower(), start_idx + len(start_tag))
                            if end_idx != -1:
                                segment = line[start_idx:end_idx + len(end_tag)]
                                segments.append((segment, i))
                        else:
                            # Only start tag found, take whole line
                            segments.append((line, i))
                            
            else:
                # Multi-line segment extraction
                in_segment = False
                current_segment = ""
                segment_start_line = 0
                
                for i, line in enumerate(lines, 1):
                    if not in_segment and start_tag.lower() in line.lower():
                        in_segment = True
                        segment_start_line = i
                        current_segment = line
                    elif in_segment:
                        current_segment += "\n" + line
                        if end_tag.lower() in line.lower():
                            segments.append((current_segment, segment_start_line))
                            in_segment = False
                            current_segment = ""
                            segment_start_line = 0
                            
        except Exception as e:
            print(f"Error extracting segment: {e}")
            
        return segments
    
    def check_suspicious_phrases(self, segment_content: str, phrase: str) -> bool:
        """
        Check if suspicious phrase exists in segment content
        
        Args:
            segment_content (str): Content to search
            phrase (str): Phrase to search for
            
        Returns:
            bool: True if phrase found, False otherwise
        """
        return phrase.lower() in segment_content.lower()
    
    def save_failure_to_db(self, email_file: str, segment_start: str, segment_end: str, 
                          phrase: str, line_number: int):
        """
        Save phishing detection failure to database
        
        Args:
            email_file (str): Email file path
            segment_start (str): Start tag of segment
            segment_end (str): End tag of segment  
            phrase (str): Suspicious phrase found
            line_number (int): Line number where found
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO phishing_reports 
                (email_file, segment_start, segment_end, suspicious_phrase, line_number)
                VALUES (?, ?, ?, ?, ?)
            ''', (email_file, segment_start, segment_end, phrase, line_number))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            print(f"Error saving to database: {e}")
    
    def analyze_email(self, email_path: str) -> Dict:
        """
        Main method to analyze an email for phishing content
        
        Args:
            email_path (str): Path to email file
            
        Returns:
            Dict: Analysis results
        """
        results = {
            'email_file': email_path,
            'total_checks': 0,
            'failures': [],
            'passes': [],
            'overall_status': 'PASS'
        }
        
        # Load email
        email_data = self.load_email_file(email_path)
        if not email_data:
            results['error'] = 'Failed to load email'
            return results
        
        print(f"\n{'='*60}")
        print(f"ANALYZING EMAIL: {os.path.basename(email_path)}")
        print(f"{'='*60}")
        
        # Process each rule
        for rule in self.setup_rules:
            results['total_checks'] += 1
            
            # Extract segments based on rule
            segments = self.extract_segment(
                email_data, 
                rule['segment_start'], 
                rule['segment_end'],
                rule.get('segment_type', 'single')
            )
            
            if not segments:
                # No segments found for this rule
                pass_info = {
                    'rule': rule,
                    'reason': 'No matching segment found'
                }
                results['passes'].append(pass_info)
                continue
            
            # Check each segment for suspicious phrases
            for segment_content, line_number in segments:
                print(f"\nChecking segment starting at line {line_number}:")
                print(f"Segment: {rule['segment_start']} ... {rule['segment_end']}")
                print(f"Content: {segment_content[:200]}{'...' if len(segment_content) > 200 else ''}")
                
                if self.check_suspicious_phrases(segment_content, rule['phrase']):
                    # Suspicious phrase found - FAILURE
                    failure_info = {
                        'rule': rule,
                        'segment_content': segment_content,
                        'line_number': line_number,
                        'phrase_found': rule['phrase']
                    }
                    results['failures'].append(failure_info)
                    results['overall_status'] = 'FAIL'
                    
                    # Save to database
                    self.save_failure_to_db(
                        email_path,
                        rule['segment_start'],
                        rule['segment_end'], 
                        rule['phrase'],
                        line_number
                    )
                    
                    print(f"❌ FAILURE: Found suspicious phrase '{rule['phrase']}' at line {line_number}")
                    
                else:
                    # No suspicious phrase found - PASS
                    pass_info = {
                        'rule': rule,
                        'segment_content': segment_content,
                        'line_number': line_number
                    }
                    results['passes'].append(pass_info)
                    print(f"✅ PASS: No suspicious phrase '{rule['phrase']}' found")
        
        return results
    
    def print_analysis_summary(self, results: Dict):
        """
        Print summary of email analysis results
        
        Args:
            results (Dict): Analysis results from analyze_email()
        """
        print(f"\n{'='*60}")
        print(f"ANALYSIS SUMMARY")
        print(f"{'='*60}")
        print(f"Email: {os.path.basename(results['email_file'])}")
        print(f"Total Checks: {results['total_checks']}")
        print(f"Failures: {len(results['failures'])}")
        print(f"Passes: {len(results['passes'])}")
        print(f"Overall Status: {results['overall_status']}")
        
        if results['failures']:
            print(f"\n⚠️  PHISHING THREATS DETECTED:")
            for i, failure in enumerate(results['failures'], 1):
                print(f"  {i}. Line {failure['line_number']}: '{failure['phrase_found']}'")
        else:
            print(f"\n✅ No phishing threats detected.")
    
    def get_database_stats(self) -> Dict:
        """
        Get statistics from the phishing reports database
        
        Returns:
            Dict: Database statistics
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Total reports
            cursor.execute("SELECT COUNT(*) FROM phishing_reports")
            total_reports = cursor.fetchone()[0]
            
            # Most common phrases
            cursor.execute('''
                SELECT suspicious_phrase, COUNT(*) as count 
                FROM phishing_reports 
                GROUP BY suspicious_phrase 
                ORDER BY count DESC 
                LIMIT 10
            ''')
            common_phrases = cursor.fetchall()
            
            # Reports by date
            cursor.execute('''
                SELECT DATE(detection_time) as date, COUNT(*) as count 
                FROM phishing_reports 
                GROUP BY DATE(detection_time) 
                ORDER BY date DESC 
                LIMIT 7
            ''')
            recent_activity = cursor.fetchall()
            
            conn.close()
            
            return {
                'total_reports': total_reports,
                'common_phrases': common_phrases,
                'recent_activity': recent_activity
            }
            
        except Exception as e:
            print(f"Error getting database stats: {e}")
            return {}
    
    def print_database_stats(self):
        """Print database statistics"""
        stats = self.get_database_stats()
        
        print(f"\n{'='*60}")
        print(f"DATABASE STATISTICS")
        print(f"{'='*60}")
        print(f"Total Phishing Reports: {stats.get('total_reports', 0)}")
        
        if stats.get('common_phrases'):
            print(f"\nMost Common Suspicious Phrases:")
            for phrase, count in stats['common_phrases']:
                print(f"  • '{phrase}': {count} occurrences")
        
        if stats.get('recent_activity'):
            print(f"\nRecent Activity:")
            for date, count in stats['recent_activity']:
                print(f"  • {date}: {count} reports")
    
    def query_database(self, email_file: Optional[str] = None, phrase: Optional[str] = None) -> List[Dict]:
        """
        Query the phishing_reports database to extract records, optionally filtered by email file or phrase.
        
        Args:
            email_file (str, optional): Filter by email file name.
            phrase (str, optional): Filter by suspicious phrase.
        
        Returns:
            List[Dict]: List of records from the database.
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Build the query
            query = "SELECT id, email_file, segment_start, segment_end, suspicious_phrase, line_number, detection_time FROM phishing_reports"
            params = []
            conditions = []
            
            if email_file:
                conditions.append("email_file = ?")
                params.append(email_file)
            if phrase:
                conditions.append("suspicious_phrase = ?")
                params.append(phrase)
            
            if conditions:
                query += " WHERE " + " AND ".join(conditions)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            # Convert rows to list of dictionaries
            records = [
                {
                    'id': row[0],
                    'email_file': row[1],
                    'segment_start': row[2],
                    'segment_end': row[3],
                    'suspicious_phrase': row[4],
                    'line_number': row[5],
                    'detection_time': row[6]
                }
                for row in rows
            ]
            
            conn.close()
            
            # Print the results
            if not records:
                print("No records found matching the criteria.")
            else:
                print(f"\n{'='*60}")
                print("DATABASE RECORDS")
                print(f"{'='*60}")
                for record in records:
                    print(f"ID: {record['id']}")
                    print(f"Email File: {record['email_file']}")
                    print(f"Segment: {record['segment_start']} ... {record['segment_end']}")
                    print(f"Suspicious Phrase: {record['suspicious_phrase']}")
                    print(f"Line Number: {record['line_number']}")
                    print(f"Detection Time: {record['detection_time']}")
                    print("-" * 60)
            
            return records
        
        except Exception as e:
            print(f"Error querying database: {e}")
            return []

def create_sample_setup_file():
    """Create a sample setup file for testing"""
    sample_data = [
        ['<body', '</body>', 'click here', 'multiple', 'true'],
        ['<body', '</body>', 'urgent action', 'multiple', 'true'], 
        ['<body', '</body>', 'verify account', 'multiple', 'true'],
        ['<body', '</body>', 'suspended', 'multiple', 'true'],
        ['<body', '</body>', 'winner', 'multiple', 'true'],
        ['from:', '\n', 'noreply@suspicious', 'single', 'false'],
        ['x-ms-exchange-crosstenant-id:', '\n', 'XFCjGeORft8x7Ol', 'single', 'false'],
        ['subject:', '\n', 'lottery', 'single', 'false']
    ]
    
    # Create CSV file
    with open('setup_rules.csv', 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['segment_start', 'segment_end', 'phrase', 'segment_type', 'is_html'])
        writer.writerows(sample_data)
    
    print("Created sample setup file: setup_rules.csv")

def create_sample_email():
    """Create a sample email file for testing"""
    sample_email = """From: noreply@suspicious-bank.com
To: victim@email.com
Subject: URGENT: Verify Your Account or Risk Suspension
Date: Mon, 15 Jan 2024 10:30:00 +0000
Content-Type: text/html; charset=utf-8

<html>
<head><title>Account Verification</title></head>
<body>
<h1>Urgent Action Required!</h1>
<p>Dear Valued Customer,</p>
<p>Your account has been flagged for suspicious activity and will be suspended within 24 hours unless you verify your identity immediately.</p>
<p><strong>Click here to verify your account now:</strong> <a href="http://fake-bank-verify.com">Verify Account</a></p>
<p>Congratulations! You are also a winner in our monthly lottery! Click here to claim your prize!</p>
<p>This is a time-sensitive matter. Please act now to avoid account suspension.</p>
<p>Best regards,<br>Security Team</p>
</body>
</html>"""

    with open('sample_email.eml', 'w', encoding='utf-8') as f:
        f.write(sample_email)
    
    print("Created sample email file: sample_email.eml")

def create_legitimate_email():
    """Create a legitimate email file for testing"""
    legitimate_email = """From: support@realbank.com
To: customer@email.com
Subject: Monthly Statement Available
Date: Mon, 15 Jan 2024 10:30:00 +0000
Content-Type: text/html; charset=utf-8

<html>
<head><title>Monthly Statement</title></head>
<body>
<h1>Your Monthly Statement is Ready</h1>
<p>Dear Customer,</p>
<p>Your monthly statement for January 2024 is now available in your online banking portal.</p>
<p>You can access it by logging into your account through our official website.</p>
<p>If you have any questions about your statement, please contact our customer service team.</p>
<p>Thank you for banking with us.</p>
<p>Best regards,<br>Customer Service Team</p>
</body>
</html>"""

    with open('legitimate_email.eml', 'w', encoding='utf-8') as f:
        f.write(legitimate_email)
    
    print("Created legitimate email file: legitimate_email.eml")

def create_test_phishing_email():
    """Create a test phishing email file for testing"""
    test_phishing_email = """From: noreply@secure-bank-alert.com
To: user@example.com
Subject: URGENT: Account Suspension Notice - Verify Now!
Date: Sat, 20 Sep 2025 19:42:00 +0545
Content-Type: text/html; charset=utf-8
X-MS-Exchange-CrossTenant-Id: XFCjGeORft8x7Ol

<html>
<head><title>Account Verification Required</title></head>
<body>
<h1>Urgent Action Required!</h1>
<p>Dear Valued Customer,</p>
<p>Your account has been flagged for suspicious activity and will be <strong>suspended</strong> within 24 hours unless you take immediate action.</p>
<p><strong>Click here to verify your account now:</strong> <a href="http://secure-bank-verify.online">Verify Account</a></p>
<p>Congratulations! You've also been selected as a <strong>winner</strong> in our exclusive lottery! <a href="http://claim-prize-now.online">Click here</a> to claim your prize!</p>
<p>This is a time-sensitive matter. Failure to verify your account will result in permanent suspension.</p>
<p>Best regards,<br>Account Security Team</p>
</body>
</html>"""

    with open('test_phishing_email.eml', 'w', encoding='utf-8') as f:
        f.write(test_phishing_email)
    
    print("Created test phishing email file: test_phishing_email.eml")

def main():
    """Main function to run the phishing detection system"""
    print("Phishing Email Detection System")
    print("=" * 50)
    
    # Create sample files if they don't exist
    if not os.path.exists('setup_rules.csv'):
        create_sample_setup_file()
    
    if not os.path.exists('sample_email.eml'):
        create_sample_email()
        
    if not os.path.exists('legitimate_email.eml'):
        create_legitimate_email()
        
    if not os.path.exists('test_phishing_email.eml'):
        create_test_phishing_email()
    
    # Initialize detector
    detector = PhishingDetector()
    
    # Load setup rules
    if detector.load_setup_file('setup_rules.csv'):
        print("\nSetup rules loaded successfully!")
    else:
        print("Failed to load setup rules!")
        return
    
    while True:
        print("\nChoose an option:")
        print("1. Analyze an email file")
        print("2. View database records")
        print("3. View database statistics")
        print("4. Exit")
        choice = input(">> ").strip()
        
        if choice == '1':
            print("\nEnter the path to an email file (.eml) to analyze (or type 'cancel' to return):")
            email_file = input(">> ").strip()
            
            if email_file.lower() == 'cancel':
                continue
                
            if os.path.exists(email_file):
                # Analyze email
                results = detector.analyze_email(email_file)
                
                # Print summary
                detector.print_analysis_summary(results)
            else:
                print(f"Email file not found: {email_file}")
        
        elif choice == '2':
            print("\nEnter email file name to filter (or press Enter for all):")
            email_file = input(">> ").strip() or None
            print("Enter suspicious phrase to filter (or press Enter for all):")
            phrase = input(">> ").strip() or None
            detector.query_database(email_file, phrase)
        
        elif choice == '3':
            detector.print_database_stats()
        
        elif choice == '4':
            break
        
        else:
            print("Invalid choice. Please select 1, 2, 3, or 4.")
    
    print(f"\n{'='*60}")
    print("Analysis complete!")
    print("Check 'phishing_reports.db' for detailed failure logs.")
    print(f"{'='*60}")

if __name__ == "__main__":
    main()
