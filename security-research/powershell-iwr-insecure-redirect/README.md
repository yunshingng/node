# PowerShell HTTPS-to-HTTP redirect PoC

Loopback-only reproduction for MSRC VULN-268926. It uses fake marker credentials and binds both servers to 127.0.0.1; no external target is contacted.

Run:
    
    python3 poc.py /path/to/pwsh

Checks:
- Default request must not reach the cleartext HTTP listener.
- PreserveHttpMethodOnRedirect must leak the custom X-Api-Key and preserve POST.
- PreserveAuthorizationOnRedirect must forward Authorization and X-Api-Key.
- The test checks the known Authorization difference between 7.5.4 and 7.7.0.

GitHub Actions runs the PoC against released PowerShell 7.5.4 and 7.7.0. A passing test confirms reproduction behavior only; it does not determine MSRC severity or bounty eligibility.
