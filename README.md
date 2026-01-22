# 💉 Web Vulnerability Scanner (SQL Injection)

> *"Input is the root of all evil in web security."*

## 🚀 Overview
**Web-Vuln-Scanner** is an automated security tool designed to detect **SQL Injection (SQLi)** vulnerabilities in web applications. It crawls a target URL, identifies input forms, and tests them against common SQL injection payloads to verify if the application is susceptible to database manipulation.

## 🧠 Core Concepts
* **SQL Injection (SQLi):** An attack technique that interferes with the queries an application makes to its database.
* **Web Crawling:** Using `BeautifulSoup` to parse HTML and locate `<form>` elements.
* **Payload Injection:** Automating the submission of malicious inputs to test security posture.

## 🛠️ Tech Stack
* **Language:** Python 3.x
* **HTTP Requests:** `requests` library
* **HTML Parsing:** `BeautifulSoup4`

## ⚙️ Usage
1.  **Clone & Install:**
    ```bash
    git clone [https://github.com/YOUR_USERNAME/Web-Vuln-Scanner.git](https://github.com/YOUR_USERNAME/Web-Vuln-Scanner.git)
    pip install requests beautifulsoup4 colorama
    ```
2.  **Run Scanner:**
    ```bash
    python main.py
    ```
3.  **Enter Target URL:**
    * *Example (Safe Test Site):* `http://testphp.vulnweb.com/login.php`

## ⚖️ Disclaimer
This tool is for **educational purposes and authorized testing only**. Scanning targets without permission is illegal.

---
*Developed by [Eda] - Cybersecurity Enthusiast*