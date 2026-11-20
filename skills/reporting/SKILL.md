---
name: reporting
description: >-
  Write and evidence a bug-bounty / authorized-testing report after a finding has
  passed the methodology gates. Covers the impact-first title and body templates
  (HackerOne, Bugcrowd, Intigriti, YesWeHack), human tone, the "prove it or don't
  claim it" rule, CVSS 3.1 and 4.0 quick scoring, severity decision guide,
  downgrade counters, evidence capture and redaction (cookie / PII black-bar / HAR
  sanitization / clean DevTools & Burp screenshots), filename conventions, and
  post-submission rotation hygiene. Use once a finding is validated and you are
  ready to write it up or capture a PoC. The decision of WHETHER a finding is
  reportable belongs to `methodology` (the 7-Question gate); this skill owns the
  written artifact and its evidence. Not for choosing what to test.
---

# Reporting — Write-up & Evidence Discipline

Impact-first. Human tone. No theoretical language. Triagers are people reading a
queue. This skill assumes the finding already passed `methodology`'s 7-Question
gate and pre-severity gate — it covers the *artifact*, not the decision to report.

---

## The one rule that matters most

> **Never write "could potentially", "could be used to", or "may allow".**
> Either it does the thing and you proved it, or you don't claim it.

```
BAD:  "This could potentially allow an attacker to access user data."
GOOD: "An attacker reads any user's orders by changing user_id. Confirmed with two
       accounts: attacker (ID 123) retrieved victim (ID 456) orders including
       shipping address and payment last-4."
```
Two valid paths when impact is uncertain: (1) demonstrate the chain end-to-end on
a test account, or (2) downgrade the claim to exactly what you showed. Never split
the difference with "could potentially" — that phrase is the triager's signal the
report is theoretical, and theoretical reports get N/A.

---

## Title formula

```
[Bug class] in [exact endpoint/feature] allows [attacker role] to [impact] [victim scope]
```
Good: `IDOR in /api/v2/invoices/{id} allows any authenticated user to read any customer's invoice data`
Good: `SSRF via image-import url param reaches AWS EC2 metadata service`
Bad: `IDOR vulnerability found` · `Broken access control` · `Security issue in API`

Triagers read titles in ~3 seconds to order the queue. Specific, impact-first
titles get opened first.

---

## Report body template (HackerOne / general)

```markdown
## Summary
[One paragraph: what the bug is, where, what an attacker can do. Endpoint, method,
parameter, data exposed, required access level. Specific.]

## Vulnerability Details
Type: [class / CWE]
CVSS 3.1: [score] ([severity]) — [vector string]
Affected: [METHOD /endpoint]

## Steps to Reproduce
Setup:
- Attacker account: attacker@test.com (standard account, no special role)
- Victim account:   victim@test.com
- Target: https://target.com

1. Log in as attacker, obtain token.
2. Send this request (note victim's id in path):
   ```http
   GET /api/users/456/orders HTTP/1.1
   Host: target.com
   Authorization: Bearer <ATTACKER_TOKEN>
   ```
3. Response returns victim's data:
   ```json
   {"orders":[{"email":"<REDACTED>","address":"<REDACTED>"}]}
   ```
Expected: 403 Forbidden.  Actual: 200 OK with victim data.

## Impact
[Specific, quantified: what data, how many users, what the attacker does. Tie to
business consequence, not just "data exposed."]

## Remediation
[1–2 sentences, concrete. Code if helpful: `if order.user_id != current_user.id: raise 403`]

## Supporting Materials
[Redacted screenshots / sanitized HAR — see Evidence section.]
```

Keep the whole report under ~600 words. Triagers skim. What they actually read, in
order: **title → first impact sentence → the HTTP request block → steps (only if
convinced) → everything else (only on follow-up).** Optimize the top ruthlessly.

---

## Platform notes (where they differ)

| Platform | Tone | Structure | Severity mechanism |
|---|---|---|---|
| **HackerOne** | narrative | Summary → Steps → Impact → Fix | triager-set, contestable |
| **Bugcrowd** | structured | severity-request ¶ → VRT category → title → body → remediation | VRT-default + manual override ¶ |
| **Intigriti** | between | Summary → PoC → Impact → Recommendation | you propose, triager confirms; PoC *video* valued |
| **YesWeHack** | reproduce-in-60s | Title → Summary → Steps (copy-paste curl) → Impact → Remediation | CVSS-driven; be concrete, never theoretical |

- **Bugcrowd:** map to a VRT category; if the VRT default underrates impact, put a
  severity-request paragraph first, anchored in the CVSS vector string + business
  impact, and cite the platform's own VRT entry. Ask — escalation isn't automatic.
- **YesWeHack / Intigriti:** enforce safe harbor and reproduce-from-scratch. Don't
  invent impact; propose-don't-impose on remediation.
- **CVSS 3.1 vs platform default disagree ~30% of the time** (a CVSS-7.x High can
  map to a P4 default). Route *within* the platform's system, don't argue against it.

---

## CVSS quick reference

**3.1 typical scores:**

| Finding | CVSS 3.1 | Vector |
|---|---|---|
| IDOR read PII (auth) | 6.5 Med | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| IDOR write/delete | 7.5 High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Auth bypass → admin | 9.8 Crit | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| SQLi full dump | 9.1 Crit | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N |
| SSRF → cloud metadata | 9.1 Crit | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N |
| Stored XSS → session | 8.x High | AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N |
| Race → double spend | 7.5 High | AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N |

> Stored-XSS UI is a judgment call — NVD/FIRST often score it UI:R (~7.6). Defend
> UI:N ("no action beyond normal page use") or re-score before copying the number.

**CVSS 4.0** (some newer programs): Scope is removed; adds Attack Requirements
(AT), UI gains Passive/Active, and split Vulnerable (VC/VI/VA) vs Subsequent
(SC/SI/SA) impact. Use `first.org/cvss/calculator/4.0` and paste the full
`CVSS:4.0/...` string — a valid vector can't be disputed.

**Severity self-check** (each YES raises severity): exposes other users' PII/
financial/health data (+1); enables ATO or privilege escalation (+2); zero victim
interaction (+1); affects all users not a narrow condition (+1); remotely
exploitable with no internal access (baseline for High+).

**Downgrade counters:**

| Program says | Counter with |
|---|---|
| "Requires authentication" | "Only a free account — no special role" |
| "Limited impact" | "Affects N users / exposes [PII] / $X at risk" |
| "Already known" | "Report number? I searched hacktivity and found none" |
| "By design" | "Point me to the docs stating this is intended" |
| "Not exploitable" | "Here is the exact response returning the victim's data to my session" |

---

## Evidence capture & redaction

Evidence exists to convince a triager. Anything beyond that — live cookies,
other-users' PII, useless internal IDs — should not be in it.

**Always redact (your secrets):** session cookies, `Authorization`/Bearer/JWT,
`Set-Cookie`, session-bound CSRF tokens.
**Redact (other-user PII):** names, emails (mask local part), phones, addresses,
DOB, gov IDs, faces. Leave the JSON *key* visible to prove the field was returned.
**Leave visible (triager-useful):** your own test UID/email (proves cross-account),
endpoint + method, trace/request IDs, response shape.

**Cleanest capture = never capture the secret:**
- DevTools PoC with `credentials:'include'` so cookies aren't in your code:
  ```js
  fetch('/api/endpoint',{method:'POST',headers:{'content-type':'application/json'},
    credentials:'include',body:JSON.stringify({})})
    .then(r=>r.json()).then(j=>console.log("POC:",JSON.stringify(j)))
  ```
  Screenshot the Console (labeled line), not the Network→Headers panel. Type
  `allow pasting` once before capturing so the warning isn't in frame.
- Burp Repeater: drag the divider to hide the request/Cookie header; screenshot
  only the response. For rate-limit demos, screenshot only the Intruder Results
  table (Request# / Payload / Status / Length), not the sub-panels.

**HAR sanitization before attaching:**
```bash
jq '.log.entries |= map(
  (.request.headers |= map(if (.name|ascii_downcase)|IN("cookie","authorization","x-csrf-token") then .value="<REDACTED>" else . end)) |
  (.response.headers |= map(if (.name|ascii_downcase)=="set-cookie" then .value="<REDACTED>" else . end)) |
  (.request.cookies|=map(.value="<REDACTED>")) | (.response.cookies|=map(.value="<REDACTED>"))
)' in.har > out.sanitized.har
grep -i '"cookie"\|authorization\|set-cookie' out.sanitized.har | head   # verify
```

**State-change PoCs** (e.g. password change without step-up) use the 5-shot
pattern: pre-state → the bug → post-state negative → post-state positive → OOB
side-effect (notification email). Filenames: `04-step2-update-no-stepup.png`.

**Reference redaction in the body** so the triager knows it's deliberate and how to
get the unredacted version:
> Real PII is masked to limit exposure of victim data; unredacted response
> available privately on this thread on request.

---

## Pre-submit checklist (60 seconds)

```
[ ] Title follows the formula; first sentence states exact impact
[ ] Steps have a copy-paste HTTP request + the response showing the bug
[ ] Two accounts used for any access-control claim (not one account testing itself)
[ ] CVSS score + vector included; severity matches what you demonstrated
[ ] Remediation is 1–2 sentences, concrete
[ ] No "could potentially" / "may allow"; no passive voice
[ ] Every attached artifact redacted (cookies + other-user PII)
[ ] Reproducible by the triager from a fresh session
```

## Post-submission hygiene

Log out / back in to rotate the session cookie shown in screenshots; change any
test-account password that appeared; keep unredacted artifacts locally (share only
via the platform's private thread if asked); don't discuss the finding publicly
until the program allows it.

---

## Handoffs

- Is this even reportable? Severity gate? → **`methodology`** (7-Question +
  pre-severity gates).
- Per-class impact wording and chains → the relevant `web-*`, `api-*`, `android-*`
  skill.
