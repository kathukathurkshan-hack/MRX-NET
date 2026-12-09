MRX-NET v4.0
============

Purpose
-------
Defensive, passive web security review and local source-code indicator audit.
Only assess websites you own or are explicitly authorized to test.

Requirements
------------
- Termux on Android
- Python 3
- Internet access for website review

Install in Termux
-----------------
pkg update
pkg install python -y
mkdir -p ~/MRX-NET
cd ~/MRX-NET

Copy mrx_net.py into this folder, then run:
python mrx_net.py

Reports
-------
Created under reports/html, reports/json and reports/txt.

Safety and limitations
----------------------
- Sends a normal HTTP GET request to inspect the returned response.
- Redirects to a different hostname are blocked.
- No exploit payloads are sent.
- No credentials or cookie values are saved.
- XSS/SQLi results are static indicators, not confirmed vulnerabilities.
- This is not a replacement for a professional penetration test.
