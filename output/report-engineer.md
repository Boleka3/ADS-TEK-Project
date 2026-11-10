# Penetration Test Report — Engineering Detail

- **Target:** `http://127.0.0.1:3000`
- **Model:** `qwen3:8b`
- **Scope:** localhost only
- **Started (UTC):** 2026-11-10T03:01:39+00:00
- **Updated (UTC):** 2026-11-10T03:08:49+00:00

> For security engineers. **Every** finding is listed individually below with
> its severity/risk, evidence, root cause and remediation. Scanner alerts are
> leads until a human reproduces them; only findings marked `human_reproduced`
> were confirmed. Note: CVSS is shown only when the scanner supplies a v3.1
> vector (ZAP/Nikto do not), so most entries carry the scanner's severity rating.

## Summary

- **Actions executed:** 10
- **Total findings:** 595
- **Distinct finding types:** 5
- **Human-verified findings:** 0
- **Reconnaissance observations:** 293
- **Execution errors:** 0

### Findings by severity (all findings)

- **Medium:** 249
- **Low:** 218
- **Info:** 128

### Finding types (index)

| Severity | Finding type | Tool | Count |
|----------|--------------|------|-------|
| Medium | Cross-Domain Misconfiguration | zap | 137 |
| Medium | Content Security Policy (CSP) Header Not Set | zap | 112 |
| Low | Timestamp Disclosure - Unix | zap | 218 |
| Info | Modern Web Application | zap | 104 |
| Info | User Agent Fuzzer | zap | 24 |

## Findings (every individual finding)

### 1. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 2. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 3. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 4. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 5. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 6. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 7. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 8. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 9. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 10. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e507e9f0dca02af5fd73d83cfdba4348`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 11. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b6b5322626e33c2a01790383e0ad5941`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 12. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `89050a82200e985c4b64dbc7876d4ea1`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 13. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f8790cc05e15b839b2d385ba1ad81e38`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 14. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `3f59a0eedb6db405fb810cfbee234379`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 15. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d12bae611a36873e490239b91b815aa8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/coupons_2013.md.bak`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 16. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b99fd182739e5a35197567b69d365469`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/eastere.gg`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 17. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a5559f49dced8fb116248ac8823be925`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/encrypt.pyc`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 18. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `6892067d6721c8e8d6f5cb5fea0048d0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/package-lock.json.bak`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 19. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c528abc2dd645864d2e0cb4c7f8f3f1d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/package.json.bak`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 20. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9c5c040d0ba805fa42e26d95e35aa3a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/quarantine`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 21. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7013a339b71ce50085156611f21a6605`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/suspicious_errors.yml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 22. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f63d87d69b56d6356e50af0070e78f81`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 23. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ff88b46784f1d86e339d31244d1b8491`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 24. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `90c0feb09ee1ab23cf5d49ffb2552d4a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 25. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `8f8e2af23ab08532e6b6115f89b3b4a2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 26. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `26d8a1e40f0cb983162903182e66385e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 27. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f69fd2b6f043966ed42011d5eb68860a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 28. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b8a889d9453eda73e9e055099baf5e03`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 29. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c597efc23c6bb562b0ccd86c1aeb77a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 30. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f2162829e04b662f2ca86810eb48ca21`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 31. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b872f71b25d9973e0ce2eeaf74ca3445`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 32. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d0ffa5dccea487468e9c73f71837ffa6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 33. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `66a8ea919e4d549e4bf90c91964ff5eb`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 34. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `5e9cb85d155ca9d53b12a29b5e9e9527`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 35. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7784826296715914c71ebc58abb49f07`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 36. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c13d67cc648a2b27b66d44cf1e17e8a8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 37. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a942238686458f5d70b2f594eb776bd5`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 38. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `4f137eecaabc171b0510225d1f342217`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 39. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a438f7e9a791cf08357ea23fd5b59974`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 40. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `644e8639d6883788f801731ad8ae8005`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 41. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e4e74269d8a93e18a68c83b34ce0b14e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 42. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `52ecd655969d8e6733bf5b87888eac74`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 43. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a5aca6af5740fdd88d4283ecd358ad9a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 44. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `42da9cc7b8a64a8c3a2b629b78e04eda`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 45. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `19bda1cc93bcd53aada5d9a188b05408`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 46. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `138668e584dcc9d0de69a1d79a0ceb34`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 47. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e0fd77c31be4f90767355ff3e600a6ba`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 48. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `5b23f21566cfa74c31aba2ca69f3019b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 49. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b105364c1e9957661adf35e46b4c1716`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 50. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `29ccedfe3d18826d8b7671ee3c922712`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 51. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a1a8879f1b41ee481173fd68a1d4c3a0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 52. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `81837d16da70e05376ef770935659261`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 53. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c16591bc8e30d5ae4ba6d428459dbfc0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 54. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c3685b6e0b94a4657a83db629996fddf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 55. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `41a722a8065614e66d38c4e6b60fc680`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 56. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a31f06c89bd8a85965e429c7ddbbc80b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 57. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `927eeeefa8a502e8c4d9711420911f7a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 58. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `996401f5b2d4b76dae356b548e462ac2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 59. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `808e691c1895022ed71bbe1980190a94`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 60. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `39b9afebc77040a3661a647ec9bcf840`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 61. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `67e02b74941d35425d1e52793087850b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 62. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e388f5b047f26045ccad372fcc06b28c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 63. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `4797a222c72963b02c35f5dd839633b0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 64. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e4427b34b63e865d3761f9f9b7657378`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 65. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ac8fdbb75b799be8877a0e1caccfd46e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 66. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `51cc1aadb4747b8dcbec548c4c40b928`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 67. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0a79bc8f069c79ecaa27a4a467f033c0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 68. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `83f9e7840197ff410a287f624203ebc3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 69. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e17bc4a17f3c3078fdc219792d931caf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 70. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `98e910795e811fbef8cb53b3cd64f387`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 71. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `836c17c72c36fac73b44d3ce92f8e257`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 72. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `769283621843e919836eb016818baab1`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 73. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `dab5a9d1099511b4a9b72e4016831f9f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 74. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `2a01ce67be27927e79ce03c0ea1150c7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 75. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e70c4681ccc565784934de788b45e961`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 76. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e7b6e4a762d62f6f004d733f50364fc3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 77. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1d5eeb11f2db322d3068237cae8a1a1a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 78. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e2c4e0c71478cac4183853c833d0b8f2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 79. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9f52959bebf78dd1dc0b5ac2d81b8d8f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 80. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `33710d5d2c741ac97423caa45d54439d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 81. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `77a16ef02b5d8a08eeb1a4ddacca0e34`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 82. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `da415d1799ec87e544040fcf66e8df96`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 83. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `5ef8b66cfe8f405cdb205b0b30367994`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 84. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `873c32380b9d670e3bc97136735c0cfe`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 85. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `426cf6fbed0c4de302701a2906f76915`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 86. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `8af7e06d14d086906bb655f2f2c6f85f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 87. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f8ed1821d1f17bf9b7ce1b3c475769a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 88. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c42e432a2eaafa57a0ef6f67374537b6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 89. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `24c46eb5886560f185591dab3591be9a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 90. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `09e6ea6793832ac61684a715d28abee2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 91. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `8c57bc28df258e4127e623e37d782b62`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 92. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0f97f9e73bfc70dae70188342f1da3a0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 93. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9d81a2a1761d0299557a413ba4968291`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 94. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `675086b1fc6d557072c3a34636e1e2bd`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 95. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `04c5cb2a8ab21716d104782cb9725357`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 96. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b7c126c12740f42ae1a97ce03a33de2c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 97. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `af5c15d7db6be30fd7368526f4537e7a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 98. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `13563661a4f875a332e8fd9c25996494`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 99. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d329b8affb32ca63a5bb795f19518cec`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 100. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9096a5a98101ab2bad03eed681add725`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 101. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `4320e673be1284b8f796956b9f128c7b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 102. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `09abb79b3c192adca8e4a26ff0f5a669`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 103. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `2dc3b46f6c85ee20c4e8ec23e4a2552a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 104. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `2c018742baa8da9cef5b7c2597b90ed1`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 105. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b5b3e344416e51b46cc58de899c05ad2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 106. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `052043b61b1443ec27a58c0aa98dcc0e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 107. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f0b6a52c082ef0856bb69e6059005684`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 108. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `68a8e410a7c285116edd0daa2d043921`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 109. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f808bed45ef0d543f94f81508dbbf239`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 110. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7e2b4e87dc4f0135bf4d5520a7a1f983`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 111. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `48dd99a0054ea1b2bb900442768bb2eb`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 112. Content Security Policy (CSP) Header Not Set
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `cd0081e184533dc79e4882bf707035c6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/sitemap.xml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** High
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.
- **Remediation:** Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.
- **Reference:** https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP
https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
https://www.w3.org/TR/CSP/
https://w3c.github.io/webappsec-csp/
https://web.dev/articles/csp
https://caniuse.com/#feat=contentsecuritypolicy
https://content-security-policy.com/

### 113. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 114. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 115. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 116. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 117. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 118. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 119. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 120. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 121. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 122. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1401efda5cda66279f0bfe2f5d6ac646`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 123. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b8cf00f0c8faf48047cfc2cd3370d8a2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 124. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f8f37edf28d58b48abe190272c795bbe`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 125. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d402f62a8db7133f0f42ae66c25c3343`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 126. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `be20ead0527705153f104ec141b315dc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 127. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a1f9fe7aa2a486ba2f8afc69561c1c2a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 128. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `354854e86696a7349fca4ef618965565`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 129. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ca160ab85d27294031b2c073de6da5c9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 130. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `014e41ee13f24830c6c74f3a44fb0aa9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 131. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e112d316b89ad59649650a8fab97a3ce`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 132. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `10e5eafce9efaed7c9256ea2d082d791`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 133. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `64bfa55578b9070810909c38712ee639`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 134. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1df58d49e71f684a6f1a063bd804466d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 135. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f4f4ca8be251f63aa653a3db1d8004c0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 136. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d5813a558c18dfd00ea5c5dea3292110`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 137. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `fb5e3ef730e496ca5ee0376886c5577e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 138. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0906b5e6b3c2113ed1b59a239b48c043`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/acquisitions.md`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 139. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1a243f9df75e848666f4690c5f1fe8ff`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/announcement_encrypted.md`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 140. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9e25ba3710e0a6db39d78b3bd22b95e7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/coupons_2013.md.bak`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 141. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0e43985d9f91c1a1cd426438cfc60cef`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/eastere.gg`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 142. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7130b5fcea718e24d30d387966012d5a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/encrypt.pyc`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 143. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0b57f9f75988131d01c6054853bcaa2a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/incident-support.kdbx`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 144. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9ee6010e59c4aa6cd3186aa527777427`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/legal.md`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 145. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d87306924caa2a98b15c472a51743569`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/package-lock.json.bak`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 146. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `626fea2e23a2a91d1204449036801207`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/package.json.bak`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 147. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `5549d7ac14e3dbc2d7130118fbc25fd5`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/quarantine`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 148. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c066c79702d47dd3ff09d93e63208064`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/quarantine/juicy_malware_linux_amd_64.url`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 149. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `20b69b1a31361fcebced7c459e304e03`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/quarantine/juicy_malware_linux_arm_64.url`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 150. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `becedcc3adf2f815096de677430a9993`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/quarantine/juicy_malware_macos_64.url`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 151. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `4910cd315c311579a7e984ef8be2563e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/quarantine/juicy_malware_windows_64.exe.url`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 152. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `49a91b92d5226bc292f26536ddbe5362`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/suspicious_errors.yml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 153. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `8819b6f98146f06009df8f50bb13ca19`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 154. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7f675d21ab0f0079d34835cdea942975`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 155. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9c259850ab5a9f220b1f60a2d10998af`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 156. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7c244f774358c8994c2df01282f520fd`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 157. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7fe7b6faf073b012151bc0803aae59d3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 158. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `8ee36d44b9746097e3d9cf755716b792`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 159. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `891abc21777e47518674bca2a1308036`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 160. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `eed0487daac52a20481c915224b26556`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 161. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `438bb1790f4317dc0883ba70ad3d8a54`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 162. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `33d7afa26afaf0dce50a3fa4619fe573`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 163. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f7b4c7d17aa8961ab58849ec8c5349b8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 164. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `be4c6617f04131b3f383fc658ce9bf39`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 165. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b381349e957a962d9a8b63e1bad0099f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 166. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ae28d63c923650d3eb68e93502fe58d4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 167. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `279c3094664f7e599af2a08973662969`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 168. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0bb40b348d8d1db0b3362b38af4ef127`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 169. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `43b7cc8a25ba22d883bf29a74c6e4b10`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 170. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `5595544001296544040316ccebd2bca7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 171. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `41f981bd4cd3e5ab99e53124df704aaf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 172. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `eff03edfebbd97dbb7072466381aae02`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 173. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ab3849182fda9eb2180665276e0623e0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 174. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f74531c3aa7ed014b6d1629656f1de64`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 175. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1be024352277df7e97e1994b6e72faca`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 176. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a07cd2aab5257f8c1468e7c525492422`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 177. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b16cec812995fa441763c2ee5cc64497`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 178. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b28eb4fd67addff06a9b16601318b86e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 179. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e58bbaba83ecd068c4123e4ce14390f9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 180. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `199d160dcce4a8203178121eacc7da80`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 181. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `b77b0ed0acff70a6926112723eb787cc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 182. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0216baae5b227ff015acd269637986f4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 183. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `5dfd1cc8fd38086f20d1049be03ed0c3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 184. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `491ab6736eb5b6eacfcd695ed361cdfc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 185. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `71a9e9888be99a110a35492ad29c7e7d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 186. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `fb196c9b92c0c307654d9077d7274074`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 187. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `bba9f8e6d0cae22a39e20dbb8364361d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 188. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1881443ab20feffacbfc6de177590210`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 189. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f07e35cf4d7474921c08257d4e3f582b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 190. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f59a842707b9b9392ded07019230f6c6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 191. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `120b00b7e6d08a9980e5fd7ab79222f8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 192. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ae3598d7fc20fe1633edbfa517d88dcc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 193. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a08772708f54af9c208da9e616e8d10e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 194. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e4e16d90bb1aa39606f1113e730b8360`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 195. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `93c4195185491d386ee988a0c06b8b91`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 196. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f0ca0555f26e56840368c8c3ca098ca0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 197. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9912d4231520ca6e4abd6a0d68a3f218`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 198. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f9530a54787fd17b79d113f2cc33cc35`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 199. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9d8d0258a48dc46ac580d77a796e9329`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 200. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f43a3819cb9fb9638b5e1db136e9fbad`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 201. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ad560617bac4416a5f92790a7ae22192`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 202. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d1c94e0379d5edb28208bb820d7d46db`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 203. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `2163c4e38f42634e32f2d8e23113a0dd`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 204. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `58475d5092b324af464fae904f7e02c3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 205. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `52c87bb8c8171cfc620b7b00946f1ed0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 206. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1f7af231cc24be9fee933f07379827d4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 207. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `72b48d77e993ae2f1a998bcd819fa3d1`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 208. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `057d7f4109f294bc555b783927d29740`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 209. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e83951886189a8d5f667266166c587bb`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 210. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `10a2bb05e560a80d0fbbbfb59766f791`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 211. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9f6e3000406112f5cebf34317750acf4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 212. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d234e2b8acf897015887318352e20ce3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 213. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `046a9dbe5d392d267ad518eb903a773b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 214. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9125dad2979a259a19399c9fe5dcd780`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 215. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e68e076eb655f2020d27737627a75bb0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 216. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `3129b18da159d16ae09cbab8141fcf09`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 217. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `63dd432c9a34bec3d9c3819c8f0d6516`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 218. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `bd4ba9ee8bae8fb4b1b0a26baf11b4df`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 219. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `091bc3e34e6540ac2609d70f8b5b5da0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 220. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `70f34b0897e39bb4ccbba1dea4a56ace`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 221. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1e1baa7f34b12804bed3af27a7374cc1`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 222. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `1a4e76beb121f87a9c7b27ed07beaa88`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 223. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `6642838981abbcb272d974fd87fe30cf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 224. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `6642838981abbcb272d974fd87fe30cf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 225. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `e4cfcf5d6abcd9868b493c45eab5609e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 226. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `f028f4e0e9974ad21c7f892fef83232f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 227. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `ece8bf1fc63cd50639171049487ba529`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 228. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `0393818f7c6799e0dc02aa35f77ac165`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 229. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `da44318df3ffaff908521f1e9c4cbe98`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 230. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a5671d7f6dfee41320572bf2efe11b2b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 231. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `6e2bcd07772564615794269344584566`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 232. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `874326c6a427bf87b1f8b780f855fc48`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 233. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `4dcc7e6f67ab0a6a2a5d33eabc8d8255`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 234. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `6d1dfe9d7100ccffe4839ab6a74d3510`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 235. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `00aab1c25f63da8337ac552666a8320b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 236. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a5a884ef7156e66084d7d99978829072`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 237. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `59883c34d72662093f446942ca0defde`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 238. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `94ae605d8c91e32c0b3e8999095cb4de`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 239. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `07d527a719ba843af03494c3d9213f1f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 240. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `751eee42243da9a15909849cace9908b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 241. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `9c8e9ea34aa50751a56a4116727ec581`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 242. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `d1612f34a5144cd8589e88a310d0b834`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 243. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `37da62015c327fcbb47598efae414f12`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 244. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `a8f997cbc57d4eb71e21ec9fbc8a1a3b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 245. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `087e1214ee41b7c49aa07ac8b0072da1`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 246. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7a3ae66bab74b9fd5461147d464ce60a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/robots.txt`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 247. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `c9256fb746d28e3b7de0a0813987b53a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 248. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `abe5e031b6f19f8dbc55de6be881446f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/sitemap.xml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 249. Cross-Domain Misconfiguration
- **Risk:** Medium risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Medium
- **Finding ID:** `7957c32a47da1857a69e01373cb374d6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Access-Control-Allow-Origin: *
- **Root cause:** Web browser data loading may be possible, due to a Cross Origin Resource Sharing (CORS) misconfiguration on the web server.
- **Remediation:** Ensure that sensitive data is not available in an unauthenticated manner (using IP address white-listing, for instance).
Configure the "Access-Control-Allow-Origin" HTTP header to a more restrictive set of domains, or remove all CORS headers entirely, to allow the web browser to enforce the Same Origin Policy (SOP) in a more restrictive manner.
- **Reference:** https://vulncat.fortify.com/en/detail?category=HTML5&subcategory=Overly%20Permissive%20CORS%20Policy

### 250. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 251. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 252. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 253. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 254. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 255. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 256. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 257. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 258. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 259. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 260. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 261. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 262. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 263. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 264. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 265. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 266. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 267. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 268. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 269. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4927f0fd2189b0baad7ac533aadfd480`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 270. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `05102dbb9c229469e617578e6ef216c8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 271. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `05102dbb9c229469e617578e6ef216c8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 272. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `b20a9e99bd6980a14c523af5c414b736`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 273. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `b20a9e99bd6980a14c523af5c414b736`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 274. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4849a871110a2b7d1371ceb6709d6e75`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 275. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4849a871110a2b7d1371ceb6709d6e75`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 276. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `79e127b56ea0a0d00632367dd3c3cb39`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 277. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `79e127b56ea0a0d00632367dd3c3cb39`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 278. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `3de02e55007aff0571685778504cf4e7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 279. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `3de02e55007aff0571685778504cf4e7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 280. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ba5f59c476aa86e45b8be98268a728ce`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 281. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ba5f59c476aa86e45b8be98268a728ce`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 282. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `8ad2e48a75d720180acf450259f1b698`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 283. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `8ad2e48a75d720180acf450259f1b698`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 284. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `58117ef37a2b5a06daec3269b8bed8a4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 285. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `58117ef37a2b5a06daec3269b8bed8a4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 286. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `43e5c59e1af11cb92572b584d0bbb3ad`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 287. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `43e5c59e1af11cb92572b584d0bbb3ad`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 288. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `fe7e1beb7af737d9f98f19a4bf785761`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 289. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `fe7e1beb7af737d9f98f19a4bf785761`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 290. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `fa3bda50356e2aadc6e68f348464f964`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 291. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `fa3bda50356e2aadc6e68f348464f964`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 292. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `b8ef27c9e6803ef0524fb6f89e5672ac`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 293. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `b8ef27c9e6803ef0524fb6f89e5672ac`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 294. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `1e3ea345a5882ebd3f5b95a61d04815f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 295. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `1e3ea345a5882ebd3f5b95a61d04815f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 296. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `500292d579280bd4ea4bd616bebd1a20`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 297. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `500292d579280bd4ea4bd616bebd1a20`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 298. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e78bb73c2cad812496c15f716aefde13`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 299. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e78bb73c2cad812496c15f716aefde13`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 300. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4ea5dfa814ffc7b1967e0e3265bc168f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 301. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4ea5dfa814ffc7b1967e0e3265bc168f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 302. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d765342f45db55a3d6b83740e19c30e2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 303. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d765342f45db55a3d6b83740e19c30e2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 304. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `3fa2c697c73fd465fd6f18cb51eca60e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 305. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `3fa2c697c73fd465fd6f18cb51eca60e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 306. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `301d95406906e369eae9acf204def938`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 307. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `301d95406906e369eae9acf204def938`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 308. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ee5fbee1130e45bab91d47698e6c6c38`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 309. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ee5fbee1130e45bab91d47698e6c6c38`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 310. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `68ebf73f6e889e6f642595c188449e62`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 311. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `68ebf73f6e889e6f642595c188449e62`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 312. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `99ee46a9f2921bfe28828a51a0c28c47`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 313. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `99ee46a9f2921bfe28828a51a0c28c47`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 314. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c133d11000f04a87c40db9069c3448d7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 315. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c133d11000f04a87c40db9069c3448d7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 316. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ecc3bac89ef50b51dac66359197af6ab`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 317. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ecc3bac89ef50b51dac66359197af6ab`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 318. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `3e1766fe31267467edeffa98d213c842`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 319. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `3e1766fe31267467edeffa98d213c842`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 320. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `20b244762c7a920422e58e9bbc28cda7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 321. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `20b244762c7a920422e58e9bbc28cda7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 322. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `43d619837a03e9427bec5b5ca4718c4a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 323. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `43d619837a03e9427bec5b5ca4718c4a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 324. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `23cf35b7e5ea0787ec3d22d594a9fb96`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 325. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `23cf35b7e5ea0787ec3d22d594a9fb96`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 326. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `9e01417af58567e900c8ad95d2ed60db`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 327. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `9e01417af58567e900c8ad95d2ed60db`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 328. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `f630d333eaad026acf6ab3402cde3f8e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 329. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `f630d333eaad026acf6ab3402cde3f8e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 330. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ca4c02baa9814bc7c81fb56c5c2c9465`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 331. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ca4c02baa9814bc7c81fb56c5c2c9465`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 332. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `7971ca8a325f4cffe0704286e059627c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 333. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `7971ca8a325f4cffe0704286e059627c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 334. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `538721ada3d5e05f454a79ab29e0149d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 335. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `538721ada3d5e05f454a79ab29e0149d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 336. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e0ac9427c34f962260af10333217a440`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 337. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e0ac9427c34f962260af10333217a440`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 338. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `133bf00a5796e2db06e7bbe8b6a74884`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 339. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `133bf00a5796e2db06e7bbe8b6a74884`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 340. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `bb327e38e185fce14850f36b702fef24`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 341. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `bb327e38e185fce14850f36b702fef24`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 342. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `59048e7a96ec0a292bc67cd788fef7c0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 343. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `59048e7a96ec0a292bc67cd788fef7c0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 344. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d6aa76d3afe5884ea5484dfa364ba0d6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 345. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d6aa76d3afe5884ea5484dfa364ba0d6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 346. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d440c9ffdb4406eb73efd1326013e5a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 347. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d440c9ffdb4406eb73efd1326013e5a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 348. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d704bd2d535499286850764e8a17690f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 349. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d704bd2d535499286850764e8a17690f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 350. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `a80c336ee5ca33dd419c4f7c79e4552d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 351. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `a80c336ee5ca33dd419c4f7c79e4552d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 352. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `072d440a3b8fb4a0b4808d19bec34f30`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 353. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `072d440a3b8fb4a0b4808d19bec34f30`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 354. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `6fe507aaaa58fe9803a2c603181df058`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 355. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `6fe507aaaa58fe9803a2c603181df058`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 356. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `83bf6f3b3ef0382f977346104cf23b80`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 357. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `83bf6f3b3ef0382f977346104cf23b80`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 358. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `403ac0bdc868f65ffabf73e66f4ad9e3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 359. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `403ac0bdc868f65ffabf73e66f4ad9e3`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 360. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `393cf7ad383b334dc397cdd52194e08b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 361. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `393cf7ad383b334dc397cdd52194e08b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 362. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4fe51484ee14d62d3a3b51ce6c0c44f6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 363. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4fe51484ee14d62d3a3b51ce6c0c44f6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 364. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `75c29c7a2a6ef308e7685d2171e7cc4b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 365. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `75c29c7a2a6ef308e7685d2171e7cc4b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 366. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `8b7062b856bb0810e03d2e19f8c9c289`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 367. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `8b7062b856bb0810e03d2e19f8c9c289`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 368. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `36404d725755c4dd78195489e6562a5c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 369. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `36404d725755c4dd78195489e6562a5c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 370. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e9e8e1d81bd7fb2777a16996fbc99ae8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 371. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e9e8e1d81bd7fb2777a16996fbc99ae8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 372. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `752587c987545ee4769851a9a2e5330d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 373. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `752587c987545ee4769851a9a2e5330d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 374. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d0d94ab61c4baeebef15f48d1f718b43`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 375. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d0d94ab61c4baeebef15f48d1f718b43`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 376. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `512923f34d4caabfcd687471f0a7cebf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 377. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `512923f34d4caabfcd687471f0a7cebf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 378. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `897fe7eb9b13fc33d4e1ec2177d7b916`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 379. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `897fe7eb9b13fc33d4e1ec2177d7b916`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 380. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c8e5464d2fcf22fe83c1b01c7db01999`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 381. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c8e5464d2fcf22fe83c1b01c7db01999`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 382. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e6bdb3f191132d3cf98a791fd8b7c12d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 383. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e6bdb3f191132d3cf98a791fd8b7c12d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 384. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c9dec200da218d39c7e9f25e232eb6e0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 385. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c9dec200da218d39c7e9f25e232eb6e0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 386. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ddfbd1f2ed1c50a4bd624ffe523945cc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 387. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ddfbd1f2ed1c50a4bd624ffe523945cc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 388. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `fbf1b8f309c19336d5053a73a4ac4ce0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 389. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `fbf1b8f309c19336d5053a73a4ac4ce0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 390. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `73f78526147b6839152546b770b3e987`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 391. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `73f78526147b6839152546b770b3e987`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 392. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `30eeb578f913f141ed619f5a4d0705bc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 393. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `30eeb578f913f141ed619f5a4d0705bc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 394. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ed2175110f18397d7e86d13f1d82ba55`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 395. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ed2175110f18397d7e86d13f1d82ba55`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 396. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `f24f74a51772524fb3ee2e2532353636`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 397. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `f24f74a51772524fb3ee2e2532353636`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 398. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4d6dd38cdbe8d2f207c048fd7f1f7a09`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 399. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `4d6dd38cdbe8d2f207c048fd7f1f7a09`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 400. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `5e1da38f255fa516d98807dcb3ec0da9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 401. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `5e1da38f255fa516d98807dcb3ec0da9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 402. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d0b4294927421cbb82e3b3e5b5221f62`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 403. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d0b4294927421cbb82e3b3e5b5221f62`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 404. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `da8480eac780a3176fc539752229a646`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 405. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `da8480eac780a3176fc539752229a646`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 406. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `db30188ada54fe6fe21a56d575d5685a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 407. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `db30188ada54fe6fe21a56d575d5685a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 408. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `1cac2d44162d7f00d5a8106589c7e0a7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 409. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `1cac2d44162d7f00d5a8106589c7e0a7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 410. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `edca91b4895c22727bf57de004c88775`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 411. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `edca91b4895c22727bf57de004c88775`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 412. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `f17290faea6d983eb7dc26ee6cb68a17`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 413. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `f17290faea6d983eb7dc26ee6cb68a17`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 414. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `948d3627c9a1d1cab082f6d1b8ca8b8e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 415. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `948d3627c9a1d1cab082f6d1b8ca8b8e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 416. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `26eefbbdf062f70d710e0a7ebf68eceb`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 417. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `26eefbbdf062f70d710e0a7ebf68eceb`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 418. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ab12660d917a40e3882525e88dfa4ad7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 419. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `ab12660d917a40e3882525e88dfa4ad7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 420. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `402458ec77bdcb4ca9f4e383e3862b44`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 421. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `402458ec77bdcb4ca9f4e383e3862b44`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 422. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e531f9bcb0982ccaded92eaaa918019a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 423. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e531f9bcb0982ccaded92eaaa918019a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 424. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `0b46baf057f1c319af9c0662aae644ca`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 425. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `0b46baf057f1c319af9c0662aae644ca`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 426. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `18ff101f32dd4027be796d647dcdcf7e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 427. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `18ff101f32dd4027be796d647dcdcf7e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 428. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `6f6342de0e4eaf13b7c87adfa25782a2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 429. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `6f6342de0e4eaf13b7c87adfa25782a2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 430. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e87bf034c02eaf3ba1a95ccdd2617c72`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 431. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e87bf034c02eaf3ba1a95ccdd2617c72`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 432. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `719ca99a18f8ed2b6ec76419cb9c4617`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 433. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `719ca99a18f8ed2b6ec76419cb9c4617`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 434. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e98acb006484edeb24be93543d4833cd`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 435. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e98acb006484edeb24be93543d4833cd`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 436. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e9e7b325146733ed6d954c98420bab47`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 437. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e9e7b325146733ed6d954c98420bab47`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 438. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `46c509f3ebae25bd27f2578ceb630b3c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 439. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `46c509f3ebae25bd27f2578ceb630b3c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 440. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `54482a8e6f3ab603c88a2539826969df`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 441. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `54482a8e6f3ab603c88a2539826969df`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 442. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e9065e316d28aff627401a91006e34e4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 443. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e9065e316d28aff627401a91006e34e4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 444. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `bc897a880f9d20e6658fea25e7549727`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 445. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `bc897a880f9d20e6658fea25e7549727`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 446. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `a675169ade32da6269062ddc203e3675`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 447. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `a675169ade32da6269062ddc203e3675`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 448. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c88b23b372b30eed6dab3fbc96820fc7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 449. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c88b23b372b30eed6dab3fbc96820fc7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 450. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `dceb149436cef798b6175e8e1490d143`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 451. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `dceb149436cef798b6175e8e1490d143`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 452. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d56095b6abbd6fe32fb36708c68f95cf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 453. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `d56095b6abbd6fe32fb36708c68f95cf`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 454. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e6fe42be9aef7fc1d6dbf06544558d8f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/sitemap.xml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 455. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `e6fe42be9aef7fc1d6dbf06544558d8f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/sitemap.xml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 456. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1528301887
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 457. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1578947368
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 458. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1602209945
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 459. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1636363636
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 460. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1818181818
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 461. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1483870968
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 462. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 2105263158
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 463. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1526821371
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 464. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1748837209
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 465. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1666666667
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 466. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 1839622642
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 467. Timestamp Disclosure - Unix
- **Risk:** Low risk | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Low
- **Finding ID:** `c2319774108148d4b186cfbf41445a26`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Low
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** 2058295964
- **Root cause:** A timestamp was disclosed by the application/web server. - Unix
- **Remediation:** Manually confirm that the timestamp data is not sensitive, and that the data cannot be aggregated to disclose exploitable patterns.
- **Reference:** https://cwe.mitre.org/data/definitions/200.html

### 468. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 469. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 470. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 471. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 472. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 473. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 474. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 475. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 476. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 477. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `051e3329e9ada1a66a5fb4a6cfe76ec1`
- **Tool:** zap
- **URL:** `Not supplied`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 478. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `e936537f8e77fe9197dd678bc81877c9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 479. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `9d721625d3d1f528d748bf81d4ff4e58`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 480. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `1be13b88f038da51f9610fb83a61fe7f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/ftp/`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <a href="">ftp</a>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 481. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `a56f5dd35560e7dc636671377af67aa7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 482. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `df42ba4d11ce76795339b142d0fa0fda`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 483. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `03a6ab7cd1d4f8859e09f1ecc0b32075`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 484. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `25732458e04045ac32e558d376584603`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 485. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `fb7045873415c10f466d0524b7b4d771`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 486. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `08f2d17cb8541f9e915486a67ab0b006`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 487. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `4ca0de337d744f69656de04ac45ab0b6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 488. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `1b2fdaccf98cafe1a9590113c62466f6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 489. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `681e965efad683d7903258f044d7918d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 490. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `423ba343712302806be2ac412886832c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 491. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ebedeeeeab185c4282170ffb84da155a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 492. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `635399a9e191828e49d7db47c8fd8b6a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 493. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `07ec555850f22f2ef59f07f902862c36`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 494. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `6868d0a2f255b5edac4aa2ac07d824a0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 495. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `2b3bbff43cb3b65358d9aada7f6aed32`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 496. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `0e30e5c315df96e393c160137ffc8eb2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 497. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ca1fc49a2dbad37f6af14257089629db`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 498. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `017e7317a9666cc814d136fd9a2879b9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 499. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `fa40a8fa28fb01883e0aace665b84ec4`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 500. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `329238fabb4025b93659976faab046ea`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 501. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `56885904738884b4b3677bfe9914745e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 502. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `e400ebe84e2d1fae0ec7800ef43dbad9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 503. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `bbda19b235722b78f273f853e6fcb5f2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 504. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `792ffc5e97b95f26cde0d3572f406448`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 505. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `99781acbbc8ba88f6ce91e69ea3e73b2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 506. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `c4ebfa83a9bd3a585a8da5cf29e81b30`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 507. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `1b4f464ef4d66dd6894e45e76162f21b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 508. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `c1a5543156257c22adc18fc9aa5916e2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 509. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `c54c06b88adf78eeae0ac8b20220e186`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 510. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `187d3e47bc98b61db90af148da0ca286`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/build/routes/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 511. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `6b7cb5ed5fb559add4a59872084628ca`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 512. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `0d3ac6b8c52cd1dd0d957352ba5259b6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 513. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `5f301e693c52d02985963b53b6ad7d44`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 514. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `9a94b8a1b2c335be2c04740a06ff7d38`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 515. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `3e0cfc7b70018aaa71b979a0ba7d8a13`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 516. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `19c8c7c6e2eeb0a749047c282b7dfa0f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 517. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ea6b43e0acba0a06f9efb2ebb1b3525d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 518. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `377fca22bdd0f647a6fbda011e0ac356`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 519. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `6c10fc2f288a70fe40d7293d133e5d3f`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 520. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `34ec1761e976bd2a9645e10acfda5883`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 521. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `cc4721484e3ea920b263c59b26bf6029`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 522. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `883501c07e15b5798e90b5bee6a07cb9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 523. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `1bf4110f9eefa316921ee434b39d897d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 524. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `10ed5dadfb55134eedd2fd3e61b413a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 525. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `53461e82de4208364fb57e213f106dd5`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 526. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `325ad91b1e7b1f4bc1902692eb6bc783`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 527. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `34c31ad6065a8b3955850ecd33cf828c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 528. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `481b9c6c1025a09c9e9ac62f2ecd4fc7`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 529. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `4b9bd834457e69b0d00db62a5471e408`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 530. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ef2dc7efc70b0a35c12699a36736eddd`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 531. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `fc4fb766d1862afa19a8dc3e9cc716db`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 532. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `1380e27e50a5851e2b2f6d2da5321d88`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 533. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ed4c9b154f62f8da9dbc4012a84e9418`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 534. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `b07a6ebd4728dddf54f29c3399e8983a`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 535. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `871ba732f03a6be7ef3d63a277a531f2`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 536. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `fd4a16d0741f73e54f7c88f1f0c4ebc0`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 537. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `c3101c7c066031cc89015c9b2107a0cc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 538. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `607ab805f6abd08321f9fdaab0ba2256`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 539. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `cc79d18490dd362332a781ef7ea689d8`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 540. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `b4ba0a5dff59956dcbfad52a7f9f692c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/express/lib/router/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 541. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `858564ebf35164a157d7353b75a29463`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 542. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `0f2a9824ea29aeba511568e55f035fb5`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 543. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `413e2073c5f566e752bf7d2d3a4b4b91`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 544. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `628553a10f05642f8ad05476e0f11acc`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 545. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `8582b975629d7eb8e717f5b094dbe04d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 546. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `2f78add52a8311b88ef584189faf2317`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 547. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `f1ad4d656faaa21758d55cdfce94137b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 548. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `92ea3cb9a901572ed4876868da9621fa`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 549. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `f334a6642933fcc3817d90c130aec8a9`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 550. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `a250808065cf3e1a1449ec4d148b6f72`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 551. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `6948dbe0f327df05fb32cd73acd6da95`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 552. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `137e3115b2609275d6130f8434589f78`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/favicon_js.ico`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 553. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ede6bab10ff46bcfbda1fcaec6db2c19`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 554. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `4c2ca4a2bae1cde9c9c47493ca51ef40`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 555. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `2e233529d90c3f2e1cd4ea26bc5c8b27`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 556. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `6ab2d77376b1ab796232062bbb7a34d5`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/assets/public/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 557. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `a2ab9fd63c4c19f9447fe16c9ad5bf74`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-5K74DZ2F.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 558. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `c86a8df3589483127f8ee9be3a66546d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-DYXK4NW4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 559. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `903c96041872737bdee303ec73ea85c5`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-NWDAIMF4.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 560. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `2c05c63d7f670a3237c5c2965679f7eb`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-OKA37M7B.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 561. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `a19d97e56971cc40969e11f5cfd90c3d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-PX7UKXVL.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 562. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `4a0fa0621a889527e2a63d221628e2b6`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-QBYXNN7Z.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 563. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `bd0e54bb5085e90d430dc26a8f2f256e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-UNFVUBM2.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 564. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `4d1bfab1d400fc5492bfb4dbe5437c0b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VJL3IV3O.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 565. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `0f458d7c06fdb653740a861758bc2901`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-VS3A3LTT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 566. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `7aed2d572613cdc0e8fafc4af463ac76`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/chunk-YVDT5JXT.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 567. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `b4018dc274603e274fbf2087b930468c`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/main.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 568. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `4889e907083a542f6d0292546de2b7ed`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/polyfills.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 569. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `ced7898db9006c002f16cd30ec672965`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/scripts.js`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 570. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `134fdef31da6ff53ce3df2a405641017`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/juice-shop/node_modules/serve-index/styles.css`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 571. Modern Web Application
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `da5370f6d5ccb21a09f1e3b41d3d656b`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/sitemap.xml`
- **Method / parameter:** GET / Not supplied
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** <script>
    window.addEventListener("load", function(){
      window.cookieconsent.initialise({
        "palette": {
          "popup": { "background": "var(--theme-primary)", "text": "var(--theme-text)" },
          "button": { "background": "var(--theme-accent)", "text": "var(--theme-text)" }
        },
        "theme": "classic",
        "position": "bottom-right",
        "content": { "message": "This website uses fruit cookies to ensure you get the juiciest tracking experience.", "dismiss": "Me want it!", "link": "But me wait!", "href": "https://www.youtube.com/watch?v=9PnbKL3wuH4" }
      })});
  </script>
- **Root cause:** The application appears to be a modern web application. If you need to explore it automatically then the Client Spider may well be more effective than the standard one.
- **Remediation:** This is an informational alert and so no changes are required.
- **Reference:** Not supplied

### 572. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 573. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 574. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 575. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 576. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 577. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 578. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 579. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 580. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 581. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 582. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 583. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `982c8b12e361f4a64cf4549377e1a62d`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 584. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 585. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 586. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 587. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 588. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 589. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 590. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 591. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 592. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 593. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 594. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

### 595. User Agent Fuzzer
- **Risk:** Informational | CVSS v3.1: Not supplied | DREAD: Not assessed
- **Severity (scanner):** Informational
- **Finding ID:** `838ed8c4051a385341c778c276530a9e`
- **Tool:** zap
- **URL:** `http://127.0.0.1:3000/assets/public`
- **Method / parameter:** GET / Header User-Agent
- **Confidence:** Medium
- **CVSS vector:** Not supplied by scanner
- **DREAD ratings:** Not assessed
- **Verification:** scanner_detected
- **Evidence:** Not supplied
- **Root cause:** Check for differences in response based on fuzzed User Agent (eg. mobile sites, access as a Search Engine Crawler). Compares the response statuscode and the hashcode of the response body with the original response.
- **Remediation:** Review vendor guidance and validate manually.
- **Reference:** https://owasp.org/www-project-web-security-testing-guide/

## Execution history

- **Step 1: crawl / hakrawler** — completed
- **Step 2: param_discovery / arjun** — completed
- **Step 3: port_scan / naabu** — completed
- **Step 4: port_scan / nmap** — completed
- **Step 5: deep_scan / zap** — completed
- **Step 6: crawl / katana** — completed
- **Step 7: crawl / katana** — completed
- **Step 8: crawl / hakrawler** — completed
- **Step 9: crawl / katana** — completed
- **Step 10: crawl / katana** — completed

## Notes

- CVSS is calculated only from a supplied valid CVSS v3.1 vector; DREAD only from five analyst ratings.
- To promote a reviewed finding after manual reproduction: `python agent.py --promote-finding <FINDING_ID>`.
- Full structured output is retained in `agent-results.json`.
