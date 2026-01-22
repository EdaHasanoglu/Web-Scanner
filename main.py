#!/usr/bin/env python3
"""
Web Vulnerability Scanner - SQL Injection Detection Tool
=======================================================

A Python-based web vulnerability scanner designed to detect SQL injection
vulnerabilities in HTML forms. This tool is developed for educational purposes
and cybersecurity portfolio demonstration.

DISCLAIMER:
This tool is for educational and authorized testing purposes only.
Unauthorized scanning of websites may violate laws and terms of service.
Always obtain explicit permission before testing any website.

Author: Cybersecurity Portfolio Project
Date: January 2025
"""

import requests
from bs4 import BeautifulSoup
import sys
import time

# Attempt to import colorama for colored output
try:
    from colorama import Fore, Style, init
    init(autoreset=True)  # Initialize colorama
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    print("Warning: colorama not installed. Install with: pip install colorama")
    print("Continuing without colored output.\n")

# Common SQL error patterns to detect
SQL_ERROR_PATTERNS = [
    'syntax error',
    'mysql',
    'sql',
    'database error',
    'odbc',
    'oracle',
    'sqlite',
    'postgresql',
    'you have an error in your sql syntax',
    'warning: mysql',
    'unclosed quotation mark',
    'quoted string not properly terminated'
]

def print_banner():
    """Display the scanner banner and disclaimer."""
    banner = """
    ╔══════════════════════════════════════════════════════════════╗
    ║                 WEB VULNERABILITY SCANNER                   ║
    ║                     SQL INJECTION DETECTOR                  ║
    ║                                                              ║
    ║  ⚠️  EDUCATIONAL USE ONLY - GET PERMISSION FIRST ⚠️        ║
    ╚══════════════════════════════════════════════════════════════╝
    """
    print(banner)

def print_vulnerability_detected(form_action, vulnerability_type="SQL Injection"):
    """Print vulnerability detection message in red."""
    message = f"\n🚨 VULNERABILITY DETECTED: {vulnerability_type}"
    details = f"   Form Action: {form_action}"

    if COLORAMA_AVAILABLE:
        print(Fore.RED + Style.BRIGHT + message)
        print(Fore.RED + details)
    else:
        print(f"[VULNERABILITY DETECTED] {vulnerability_type}")
        print(f"   Form Action: {form_action}")

def get_webpage_content(url):
    """
    Fetch the content of a webpage using requests.

    Args:
        url (str): The target URL to scan

    Returns:
        tuple: (response_content, response_object) or (None, None) on failure
    """
    try:
        print(f"🔍 Fetching webpage content from: {url}")
        headers = {
            'User-Agent': 'Web-Vulnerability-Scanner/1.0 (Educational Tool)'
        }

        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()

        print(f"✅ Successfully retrieved webpage ({len(response.text)} characters)")
        return response.text, response

    except requests.exceptions.RequestException as e:
        print(f"❌ Error fetching webpage: {e}")
        return None, None

def parse_forms(html_content, base_url):
    """
    Parse HTML content to extract all forms and their details.

    Args:
        html_content (str): The HTML content to parse
        base_url (str): Base URL for resolving relative form actions

    Returns:
        list: List of dictionaries containing form details
    """
    soup = BeautifulSoup(html_content, 'html.parser')
    forms = []

    for form in soup.find_all('form'):
        form_data = {
            'action': form.get('action', ''),
            'method': form.get('method', 'get').lower(),
            'inputs': []
        }

        # Resolve relative URLs
        if form_data['action'] and not form_data['action'].startswith(('http://', 'https://')):
            if form_data['action'].startswith('/'):
                # Absolute path
                from urllib.parse import urlparse
                parsed_url = urlparse(base_url)
                form_data['action'] = f"{parsed_url.scheme}://{parsed_url.netloc}{form_data['action']}"
            else:
                # Relative path
                if base_url.endswith('/'):
                    form_data['action'] = base_url + form_data['action']
                else:
                    form_data['action'] = base_url + '/' + form_data['action']

        # If no action, use the base URL
        if not form_data['action']:
            form_data['action'] = base_url

        # Extract input fields
        for input_tag in form.find_all('input'):
            input_type = input_tag.get('type', 'text')
            input_name = input_tag.get('name', '')
            input_value = input_tag.get('value', '')

            if input_name and input_type not in ['submit', 'button', 'image']:
                form_data['inputs'].append({
                    'name': input_name,
                    'type': input_type,
                    'value': input_value
                })

        # Also check for textarea and select elements
        for textarea in form.find_all('textarea'):
            name = textarea.get('name', '')
            if name:
                form_data['inputs'].append({
                    'name': name,
                    'type': 'textarea',
                    'value': textarea.text.strip()
                })

        for select in form.find_all('select'):
            name = select.get('name', '')
            if name:
                # Get the first option value as default
                first_option = select.find('option')
                value = first_option.get('value', '') if first_option else ''
                form_data['inputs'].append({
                    'name': name,
                    'type': 'select',
                    'value': value
                })

        forms.append(form_data)

    return forms

def test_sql_injection(form_data, original_response):
    """
    Test a form for SQL injection vulnerability.

    Args:
        form_data (dict): Form details including action, method, and inputs
        original_response (requests.Response): Original response for comparison

    Returns:
        bool: True if vulnerability detected, False otherwise
    """
    sql_payload = "' OR '1'='1"

    # Prepare form data with SQL injection payload
    test_data = {}
    for input_field in form_data['inputs']:
        if input_field['type'] in ['text', 'textarea', 'password', 'email', 'search']:
            test_data[input_field['name']] = sql_payload
        else:
            test_data[input_field['name']] = input_field['value']

    try:
        print(f"🧪 Testing form: {form_data['action']}")

        # Submit the form with SQL injection payload
        if form_data['method'] == 'post':
            response = requests.post(
                form_data['action'],
                data=test_data,
                headers={'User-Agent': 'Web-Vulnerability-Scanner/1.0'},
                timeout=10
            )
        else:  # GET method
            response = requests.get(
                form_data['action'],
                params=test_data,
                headers={'User-Agent': 'Web-Vulnerability-Scanner/1.0'},
                timeout=10
            )

        # Check for SQL errors in response
        response_text = response.text.lower()
        for error_pattern in SQL_ERROR_PATTERNS:
            if error_pattern.lower() in response_text:
                print_vulnerability_detected(form_data['action'], "SQL Injection (Error Pattern)")
                return True

        # Check for significant content changes (potential bypass)
        original_length = len(original_response.text)
        new_length = len(response.text)
        length_difference = abs(original_length - new_length) / original_length

        # If content changed by more than 50%, it might indicate vulnerability
        if length_difference > 0.5:
            print("⚠️  Significant content change detected - potential vulnerability")
            print_vulnerability_detected(form_data['action'], "SQL Injection (Content Change)")
            return True

        print("✅ Form appears safe")
        return False

    except requests.exceptions.RequestException as e:
        print(f"❌ Error testing form: {e}")
        return False

def main():
    """Main function to run the vulnerability scanner."""
    print_banner()

    # Get target URL from user
    try:
        target_url = input("Enter target URL to scan (e.g., http://example.com): ").strip()

        if not target_url:
            print("❌ No URL provided. Exiting.")
            return

        # Ensure URL has protocol
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'http://' + target_url
            print(f"Assuming HTTP protocol: {target_url}")

        print(f"\n🎯 Starting scan of: {target_url}")
        print("=" * 60)

        # Step 1: Get webpage content
        html_content, original_response = get_webpage_content(target_url)

        if not html_content:
            print("❌ Unable to retrieve webpage content. Exiting.")
            return

        # Step 2: Parse forms
        forms = parse_forms(html_content, target_url)
        print(f"\n📋 Found {len(forms)} form(s) on the page\n")

        if not forms:
            print("ℹ️  No forms found on this page. SQL injection testing not applicable.")
            return

        # Step 3: Test each form for SQL injection
        vulnerabilities_found = 0

        for i, form in enumerate(forms, 1):
            print(f"\n--- Testing Form {i}/{len(forms)} ---")
            if test_sql_injection(form, original_response):
                vulnerabilities_found += 1
            time.sleep(1)  # Be respectful to the server

        # Summary
        print("\n" + "=" * 60)
        print("SCAN COMPLETE")
        print(f"Forms tested: {len(forms)}")
        print(f"Vulnerabilities found: {vulnerabilities_found}")

        if vulnerabilities_found > 0:
            print("\n🚨 SECURITY RECOMMENDATIONS:")
            print("   • Implement proper input validation")
            print("   • Use parameterized queries or prepared statements")
            print("   • Sanitize user input")
            print("   • Consider using an ORM with built-in protection")
        else:
            print("\n✅ No obvious SQL injection vulnerabilities detected.")
            print("   Note: This is not exhaustive testing.")

    except KeyboardInterrupt:
        print("\n\n⚠️  Scan interrupted by user.")
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")

if __name__ == "__main__":
    main()