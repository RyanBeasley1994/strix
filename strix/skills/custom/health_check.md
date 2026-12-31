---
name: health-check
description: Security health check playbook — SPF/DKIM/DMARC email-spoofing posture, DNS hygiene, exposed logins/admin panels, MFA posture and exposed backups, reported as a plain-English fix list (not a deep exploitation pentest)
---

# Security Health Check

Use this skill when the task is a **security health check**: a fast, mostly
read-only survey of a small business's security posture, delivered as a
plain-English fix list. It is **not** a deep exploitation pentest — do not spend
the budget chasing a single deep exploit. Breadth over depth: cover email
spoofing, DNS, exposed logins, MFA posture and exposed backups, and report each
issue with a short, concrete fix the client can action.

Everything here is observational or uses the client's own public records. Do not
attempt intrusive exploitation, brute force, or anything destructive.

## 1. Email spoofing — SPF, DKIM, DMARC

The single most common gap for a small business is that anyone can spoof their
domain in email. Check all three records and judge them.

Prefer `checkdmarc` (it validates and explains all three at once). If it is not
installed, install it into an isolated environment and fall back to `dig`:

```bash
DOMAIN=example.com

# Best: one tool that parses and judges SPF + DKIM + DMARC together.
pipx run checkdmarc "$DOMAIN" 2>/dev/null || pip install --quiet checkdmarc && checkdmarc "$DOMAIN"

# Fallback with dig (dnsutils) if checkdmarc is unavailable:
dig +short TXT "$DOMAIN"                 # SPF lives here (v=spf1 ...)
dig +short TXT "_dmarc.$DOMAIN"          # DMARC policy
# DKIM lives at <selector>._domainkey.$DOMAIN — common selectors: default, google, selector1, selector2, k1
for s in default google selector1 selector2 k1 s1 mail; do
  echo "$s:"; dig +short TXT "$s._domainkey.$DOMAIN"
done
```

How to judge what you find:

- **SPF**: must exist and end in `-all` (hard fail) or at least `~all` (soft
  fail). Missing SPF, or `+all`, means anyone can send as the domain → report it.
  More than 10 DNS lookups in the SPF chain is a real misconfiguration (SPF
  permerror).
- **DKIM**: at least one valid selector with a public key present. No DKIM is a
  gap but lower severity than missing SPF/DMARC.
- **DMARC**: must exist. `p=none` only monitors and does **not** stop spoofing —
  report it as "DMARC is monitoring only, not enforcing". `p=quarantine` or
  `p=reject` is the goal. Note the `rua`/`ruf` reporting addresses if present.

Report a single consolidated "email spoofing" finding if several of these are
weak, with the exact records found and the exact records they should become.

## 2. DNS hygiene

```bash
dig +short ANY "$DOMAIN"
dig +short NS "$DOMAIN"
dig +short MX "$DOMAIN"
whois "$DOMAIN" | grep -iE "expir|registrar|dnssec"
```

Flag: dangling CNAMEs pointing at decommissioned services (subdomain takeover
risk — see the `infrastructure_lifecycle` recon skill if you want to go deeper),
a domain near expiry, and DNSSEC not enabled (lower severity).

## 3. Exposed logins and admin panels

Light recon only — enumerate the obvious, do not brute-force credentials. The
`asset_discovery` recon skill covers thorough enumeration; for a health check,
check the common paths and any login surfaces you can see:

```bash
for p in /admin /administrator /wp-admin /wp-login.php /login /user/login \
         /phpmyadmin /.git/ /.env /backup /server-status /actuator /actuator/health; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://$DOMAIN$p")
  echo "$code  $p"
done
```

Report any admin/login panel reachable from the public internet that should be
IP-restricted or behind a VPN. Do **not** attempt logins with guessed
credentials — note the exposure, not an exploit.

## 4. MFA posture (honest about confidence)

MFA cannot be verified with certainty from the outside — be explicit about this
in the finding. What you *can* observe: whether a login page prompts for a second
factor, whether the product is a known SaaS that supports MFA, and whether SSO is
in use. Report MFA as an **observation with stated confidence**, e.g. "the admin
login showed no second-factor prompt; confirm with the client whether MFA is
enforced." Never assert MFA is absent when you only failed to observe it.

## 5. Exposed backups and sensitive files

Much of this overlaps with recon; check before duplicating. Look for exposed
version control, environment files and backup archives:

```bash
for p in /.git/config /.git/HEAD /.env /.env.bak /config.php.bak \
         /backup.zip /backup.tar.gz /db.sql /dump.sql /.DS_Store /sitemap.xml; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://$DOMAIN$p")
  [ "$code" = "200" ] && echo "EXPOSED ($code): $p"
done
```

An exposed `.git` directory or `.env` is a high-severity finding (source code /
secrets leak) — report it with the exact URL.

## Reporting

Each finding is plain-English and action-oriented: what is wrong, why it matters
to a small business in one sentence, and the exact fix (the record to add, the
path to restrict, the file to remove). Keep severities honest — a missing DMARC
enforcement policy is medium/high for spoofing risk; a missing DNSSEC is low.
Group the email-spoofing records into one finding rather than three tiny ones.
