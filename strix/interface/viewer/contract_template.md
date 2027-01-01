<!--
EDITABLE CONTRACT TEMPLATE — legal wording only.

This file holds the wording of the authorisation and terms. The scope, schedule,
test accounts, AI providers and commercial sections are filled in automatically
from the contract form and appended by the generator; do not duplicate them here.

DRAFT: this wording has NOT been reviewed by a solicitor. Have it reviewed before
you rely on it. You may edit this file freely; placeholders in double braces are
substituted at generation time:
  {{business_name}} {{business_address}} {{business_contact}}
  {{client_legal_name}} {{client_company_number}} {{client_address}}
  {{data_deletion_days}}

To change the wording without rebuilding the app, copy this file to your data
directory (the STRIX_DATA volume) as "contract_template.md"; that copy is used in
preference to this one.
-->

## 1. Parties

This penetration testing agreement is made between **{{business_name}}** of
{{business_address}} (the "Tester") and **{{client_legal_name}}**
(company number {{client_company_number}}) of {{client_address}} (the "Client").

## 2. Authorisation to test

The Client instructs and authorises the Tester to perform the security testing
described in the Scope section of this agreement. This authorisation is given for
the purposes of section 1 and section 3 of the Computer Misuse Act 1990: the
access and any modification of data carried out by the Tester within the agreed
Scope, dates and testing hours is authorised by the Client and is not unauthorised
access. This authorisation extends only to the systems listed as in scope, only
for the agreed period, and does not cover any system listed as out of scope.

## 3. Ownership and permission

The Client confirms that it owns the systems listed in scope, or that it has the
written permission of their owner to authorise testing of them, and that it is
entitled to give the authorisation in section 2. Where any in-scope system is
hosted or operated by a third party, the Client confirms that any permission that
party requires has been obtained before testing begins.

## 4. Rules of engagement

The Tester will work only within the agreed Scope, dates and testing hours. The
Tester will not knowingly perform any action listed as out of scope. Destructive
actions require the Client's prior approval. The Tester will stop on the Client's
request and will report any critical finding promptly through the agreed emergency
contact.

## 5. Confidentiality

Each party will keep the other's confidential information in confidence and use it
only for this engagement. Findings, and any data the Tester obtains while testing,
are the Client's confidential information. This clause survives termination.

## 6. Data protection (UK GDPR)

The parties will comply with the UK GDPR and the Data Protection Act 2018. The
Tester will process personal data it encounters only as necessary to perform and
report the testing, will apply appropriate technical and organisational measures
to protect it, and will not transfer it outside the engagement except to the AI
providers disclosed in this agreement. The Tester will delete the Client's data
and testing artefacts within **{{data_deletion_days}} days** of the report being
delivered, unless the law requires otherwise.

## 7. AI provider disclosure

The Tester uses the AI providers disclosed in the AI Providers section of this
agreement to process engagement data. The Tester configures these providers, where
the provider supports it, to deny data collection and to apply zero data retention,
so that engagement data is not retained or used for training.

## 8. Limitation of liability

The testing gives a point-in-time assessment and cannot find every vulnerability.
The Tester does not warrant that the systems are secure. Neither party is liable
for indirect or consequential loss. Each party's total liability under this
agreement is limited to the fees paid for the engagement, except for liability
that cannot be limited in law.

## 9. Termination

Either party may end this agreement in writing at any time. The Tester will stop
testing on termination. Clauses that by their nature should survive termination,
including confidentiality and data protection, continue to apply.
