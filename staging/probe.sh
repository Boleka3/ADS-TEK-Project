#!/bin/bash
# §26 verification traffic: one request per shape the SOC pipeline must survive.
#
# Scope: 127.0.0.1:8088 ONLY (the staging WAF). Nothing here may point anywhere else.
# Every secret below is a FAKE value invented for this script. None is a real credential.
#
# Run it after the lab is up to regenerate the real-entry fixtures:
#   ./probe.sh && cp logs/coraza/audit.log  ../security_agent/capabilities/soc/tests/fixtures/coraza_audit_real.jsonl
#              && cp logs/nginx/access.log  ../security_agent/capabilities/soc/tests/fixtures/nginx_access_real.jsonl
set -u

WAF="${WAF:-http://127.0.0.1:8088}"

# A fake JWT: three base64url segments, a structurally valid token with a nonsense signature.
JWT='eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzb2MtdGVzdCJ9.c29jLXRlc3Qtc2lnbmF0dXJl'
# 4242424242424242 is Stripe's published test number: Luhn-valid, not a real card.
CARD='4242424242424242'
# A session id whose cookie NAME is not itself a sensitive word.
SESSION='abc123xyz-not-a-real-session'

probe() {  # probe <label> <curl args...>
    local label="$1"; shift
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null)
    printf '  %-34s http=%s\n' "$label" "$code"
}

echo "probing $WAF"

# --- benign baseline -------------------------------------------------------------------------
probe "benign root"            "$WAF/"
probe "benign asset"           "$WAF/main.js"

# --- attacks CRS must match (§11 L1) ---------------------------------------------------------
probe "xss in query"           "$WAF/search?q=<script>alert(1)</script>"
probe "sqli in query"          "$WAF/?id=1%20UNION%20SELECT%20NULL,NULL--"
probe "lfi in query"           "$WAF/?x=../../../../etc/passwd"
probe "rce in query"           "$WAF/?cmd=;cat%20/etc/passwd"
probe "scanner user-agent"     -A 'sqlmap/1.8#stable (https://sqlmap.org)' "$WAF/"

# --- secrets the masker must remove (B9) -----------------------------------------------------
# Part C: a JSON login body. This is the §25 scenario-1 route.
probe "password in JSON body"  -X POST "$WAF/rest/user/login" \
    -H 'Content-Type: application/json' \
    -d '{"email":"admin@juice-sh.op","password":"hunter2"}'

# Part C: a form-encoded body.
probe "password in form body"  -X POST "$WAF/rest/user/login" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode 'email=admin@juice-sh.op' --data-urlencode 'password=hunter2'

# The query string, plain and with a percent-encoded key name.
probe "password in query"      "$WAF/login?user=admin&password=hunter2"
probe "percent-encoded key"    "$WAF/login?user=admin&p%61ssword=hunter2"

# Headers. Coraza reports header values as LISTS, which is why these matter.
probe "authorization basic"    -H 'Authorization: Basic YWRtaW46aHVudGVyMg==' "$WAF/rest/user/whoami"
probe "authorization bearer"   -H "Authorization: Bearer $JWT" "$WAF/rest/user/whoami"
probe "cookie with token"      -H "Cookie: token=$JWT; sessionid=sid-hunter2-abc" "$WAF/rest/user/whoami"

# A Luhn-valid card number in a body.
probe "card number in body"    -X POST "$WAF/api/Cards" \
    -H 'Content-Type: application/json' \
    -d "{\"fullName\":\"Test User\",\"cardNum\":\"$CARD\",\"expMonth\":1,\"expYear\":2030}"

# A request that makes the app set a cookie, so Set-Cookie appears in the response headers.
probe "elicit set-cookie"      -X POST "$WAF/rest/user/login" \
    -H 'Content-Type: application/json' \
    -d '{"email":"admin@juice-sh.op","password":"admin123"}'

# Cookies whose NAMES are NOT in the sensitive-field list. The first version of this script used
# `token` and `sessionid`, which the query-parameter rule happens to catch, so a real leak stayed
# hidden: a cookie's VALUE is a secret whatever the cookie is called.
probe "ordinary cookie names"  -H "Cookie: PHPSESSID=$SESSION; lang=en" "$WAF/rest/user/whoami"

# A payload INSIDE a secret-named field. CRS echoes both what it matched and the whole field value
# it matched inside -- `Matched Data: ... found within ARGS:json.password: <the password>` -- which
# is a shape no field, header or query rule looks at. Note the WAF reports it as `json.password`,
# whose normalised form is `jsonpassword`, so the dotted path has to be handled too.
probe "payload in password"    -X POST "$WAF/rest/user/login" \
    -H 'Content-Type: application/json' \
    -d '{"email":"admin@juice-sh.op","password":"hunter2'"'"' OR 1=1--"}'

echo "done. access=$(wc -l < logs/nginx/access.log) audit=$(wc -l < logs/coraza/audit.log)"
