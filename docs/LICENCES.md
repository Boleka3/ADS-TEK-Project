# Licence notes for a client deployment (BUILD-SPEC §24 P4, I12)

**Not legal advice.** Everything below is what I read off the files and pages named, with the
reasoning shown so a lawyer can check it. The GPL question in §2 and the PDPL question in §5 both
need a real review before the first client deployment, and §5 needs one regardless of what I think.

---

## 1. What was read, not recalled

| Component | Licence | How I know |
|---|---|---|
| **XSStrike** | **GPL-3.0** | `XSStrike/LICENSE` begins "GNU GENERAL PUBLIC LICENSE / Version 3, 29 June 2007" |
| **Commix** | **GPL** | `Commix/license.txt`: "This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License" |
| **sqlmap** | GPL (not verified here) | Not vendored; `install_tools.sh` and the `Dockerfile` install it with `pip install sqlmap`. I did not read its licence file because it is not in the repo |
| **SigmaHQ rules** | **DRL 1.1** | the repository's `LICENSE` states "The rules contained in the SigmaHQ repository … are released under the Detection Rule License (DRL) 1.1" |
| **OWASP Juice Shop** | MIT | `staging/compose.yaml`, pinned by digest |
| **Coraza / OWASP CRS** | Apache-2.0 | the pinned `coraza-crs` image |
| **Our own rules** in `rules/sigma/` | ours | written for this schema; see `rules/README.md` |

**The DRL 1.1 text has still not been read.** No rule has been copied from SigmaHQ — the seven in
`rules/sigma/` are ours, and only the *field names* were taken from reading three of theirs, which
is not copying a rule. Before any SigmaHQ rule is copied, read
<https://github.com/SigmaHQ/Detection-Rule-License> and record what it requires. `rules/README.md`
says the same thing where a rule author will see it.

## 2. The GPL question, and the thing that actually matters

**Today the repository does not distribute the GPL tools.** `XSStrike/` and `Commix/` are
untracked and listed in `.gitignore` (lines 12 and 25), and sqlmap is pip-installed at setup. The
code *invokes* them as separate programs, which is aggregation: the GPL's copyleft does not reach
our source because of it.

**The Docker image is a different matter, and this is the finding.** `Dockerfile` lines 78–80:

```dockerfile
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike.git /app/XSStrike \
 && pip install -r /app/XSStrike/requirements.txt \
 && git clone --depth 1 https://github.com/commixproject/commix.git /app/Commix
```

So **an image built from this Dockerfile contains GPL-3.0 and GPL software**. Handing that image to
a client — or running it on their infrastructure in a way that counts as conveying it — is
**distribution of GPL software**, and the obligations attach to the distributor:

- ship or offer the **corresponding source** for the GPL components;
- keep their **licence texts and copyright notices** in the image;
- do not add restrictions that conflict with the GPL (a client NDA covering the *image as a whole*
  may do exactly that, which is the part worth asking a lawyer about).

It does **not** make ADS-TEK's own code GPL: our code and those tools are separate programs
communicating through a command line, which is the classic aggregation case. But that argument is
ours to make, and it is worth having it reviewed before it is relied on commercially.

**Recommendation, to be decided rather than assumed:** for a client deployment, either

1. **do not ship the tools in the image** — install them on the client's host, or in a sidecar the
   client provisions, so ADS-TEK conveys nothing; or
2. **ship them and comply** — include each tool's `LICENSE`, a written offer of source, and a
   NOTICES file, and check the engagement contract does not impose terms the GPL forbids.

Option 1 is less to get wrong. Option 2 is more convenient for the client.

> Note: `.dockerignore` lists `XSStrike/` and `Commix/` (lines 21–22), which stops the local copies
> being *copied in*; the `git clone` then fetches them fresh inside the image. The exclusion is
> about build context size, not about licensing, and it is easy to misread as the latter.

## 3. The ADS-TEK Security Agent's own dependencies

From `security_agent/requirements.txt`, all permissive and all compatible with a commercial
product: `pySigma` and `pySigma-backend-sqlite` (LGPL-2.1 — used as a library, unmodified, which
LGPL permits in a proprietary product), `pydantic`, `PyYAML`, `fastapi`, `uvicorn`, `requests`,
`chromadb`, `ollama`, `pytest`.

**pySigma is LGPL and deserves a second look**: using it unmodified as a library is fine, but if we
ever *patch* it the changes have to be published. We do not patch it; the processing pipeline is our
own code using its public API.

**The model.** `qwen3:8b` reports `general.license: apache-2.0` in Ollama's `/api/show`. Apache-2.0
permits commercial use. Worth confirming against Qwen's own model card before a deployment, since
some model licences add use restrictions on top of a familiar name.

## 4. Datasets

- **CSIC 2010** — **not downloaded, and this is why.** `isi.csic.es/dataset` refuses connections
  (ECONNREFUSED). The IMPACT catalogue entry records *Restriction Type: Unrestricted* but
  **Commercial Allowed: Unknown**, with the "Data Use Terms" field empty. A Kaggle mirror states
  only "Data files © Original Authors". For a company deployment, "commercial use unknown" is not
  a licence. Needs Boleka's decision and, if it matters, a message to CSIC's Information Security
  Institute.
- **BOTS v1** — not obtained. Same class of question.

## 5. Egypt's PDPL (Law 151 of 2020) — a question for a lawyer, not for me

§24 P4 asks for "a legal check on whether Egypt's Personal Data Protection Law (PDPL, Law 151 of
2020) applies to client logs". I am not able to answer that and will not pretend to. What I can set
out is the factual ground a lawyer would need:

**What the system stores, exactly:**

- **IP addresses** — stored in full, in `events.source_ip`, and used as half of §12's correlation
  key. In several jurisdictions an IP address is personal data; whether it is under the PDPL is
  precisely the question.
- **Usernames and email addresses** — stored when they appear in a request body, because that is
  where Juice Shop's login payload puts them. Masking (B9) redacts *password* fields, not
  identifiers.
- **User agents, URLs and query strings** — stored, masked for secrets only.
- **Request bodies** — stored, masked for secrets only.
- **Retention** — §9's window, purged **by ingest time**, with cited events kept.

**What it does not store:** passwords, tokens, session cookies, card numbers — hashed then masked
before storage, verified by `scripts/check_b9.py` across every table and the raw database bytes.

**Facts that are probably relevant to the question:**

- **Staging holds no real personal data.** The lab is our own Juice Shop with generated traffic, so
  the PDPL question does not affect anything built so far. §24 P4 says the same.
- A **client** deployment would read *their* logs, which may contain their customers' personal
  data. The processor/controller distinction, any cross-border transfer, and the retention period
  would all matter there.
- **Nothing leaves the Mac** except counts-only ntfy messages, and `core/notify.py` refuses to send
  anything containing an IP, URL, path, email address, identifier, user agent, query string or
  payload shape — enforced on the final text and tested with nine leak attempts. That is a
  deliberate design choice with this question in mind, though it was made for §17's reasons.

**What a lawyer should be asked:**

1. Is an IP address in a web log "personal data" under the PDPL?
2. For a client engagement, is ADS-TEK a processor or a controller of those logs?
3. Does the retention window need to be configurable per client, and does anything oblige deletion
   on request?
4. Does ntfy.sh — a public third-party server outside Egypt — count as a transfer, even carrying
   only counts?
5. Does the GPL question in §2 interact with a standard ADS-TEK engagement contract?

## 6. What is still open

- Read the **DRL 1.1** text before copying any SigmaHQ rule.
- Confirm **sqlmap's** licence from its own repository.
- Confirm **qwen3:8b's** model card, not just Ollama's metadata field.
- **Decide** between options 1 and 2 in §2 for the Docker image.
- Get the **PDPL questions** in §5 answered by someone qualified.
- Settle the **CSIC** terms, or drop the dataset and say so in the P1 report.
