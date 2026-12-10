# Eval labels: review sheet

**Status: draft, awaiting owner review.** Nothing here has been checked by a person yet.

These are the drafted "right answers" for 20 CVEs: the 8 in `seed/nvd_demo.json` and 12 from `seed/nvd_sample.json`. Each was labelled from the NVD record, `seed/sbom.json` and the hard rules in the code, before looking at any model output. No advisory page was fetched.

Fourteen reach the worker and are scored by `eval score`. Six are routed to `cve.ignored` and carry only a lane label.

## How to review

1. Read the rows below, least certain first. The "Unsure about" column says what to look at.
2. To change a label, edit that CVE's entry in `eval/labels.json`. `acceptable` lists every answer that should count as right for a field when more than one is defensible.
3. When you are done, set the top-level `"status"` to `"reviewed"`. Until then every `eval score` run opens with a "LABELS ARE DRAFT" line.
4. Run it: `go run ./cmd/eval score -model qwen3.5:4b -reasoning-effort none`

Priority scale used for the drafts: P1 is known exploited or unauthenticated takeover of something we run; P2 is serious and affects a version we run but needs an account or a condition; P3 is real but limited (denial of service, narrow precondition, version not known); P4 is not ours, not affected, or negligible.

## CVEs that reach the worker

| CVE | Confidence | Key source fact | Lane | Class | Product | Assets | Affected | Fixed in | Priority (also ok) | Fix | Unsure about |
|---|---|---|---|---|---|---|---|---|---|---|---|
| CVE-2026-146739 | low | Publisher lists 'Red Hat Enterprise Linux 9' with no versions; the flaw is in WebKitGTK ('Dragging and dropping javascript: URIs'), which needs a user browsing on the host. | priority | os | Red Hat Enterprise Linux 9 | rhel9-fleet | unknown | none stated | P3 (P3, P4) | mitigate | The product could fairly be labelled WebKitGTK (fixed 2.54.4) instead of RHEL 9, which would change vendor, product and fixed_versions. P3 vs P4 depends on whether the fleet has desktops. |
| CVE-2026-123979 | low | Publisher data says versions below 3.26.10 are affected and we run 3.24.4; CVSS 8.7, 'elevation of privilege, buffer overflow, and denial of service'. | priority | vendor_product | HP Linux Imaging and Printing Software (HPLIP) | print-hosts | yes | 3.26.10 | P2 (P2, P3) | upgrade | The fixed version comes only from the publisher's range bound, not from the description, and the model is not shown that bound. The description is too vague to settle P2 vs P3. |
| CVE-2026-104883 | low | We run 5.3.10, inside '>= 5.0.0, < 5.3.50'; a back end user who manages users 'can escalate to arbitrary PHP execution'; CVSS 8.8, site is internet facing, not known exploited. | priority | oss_package | contao | cms-site | yes | 5.3.50, 5.7.12 | P2 (P2, P3) | bump | P1 is arguable (code execution on an internet-facing site). I kept P1 for exploited or unauthenticated flaws; this one needs a privileged back end account. |
| CVE-2026-82401 | low | We run 0.13.2, 'Prior to 0.14.4-rc.1'; CVSS 9.6 but needs 'an authenticated user with repository write access' and the stated impact is file overwrite and denial of service; host is internal with registration off. | priority | oss_package | gogs | gogs-internal | yes | 0.14.4-rc.1 | P2 (P2, P3) | bump | CVSS 9.6 argues for P2, the stated impact (denial of service, insider only) for P3. The only fix is a release candidate, so 'upgrade' is as fair as 'bump'. |
| CVE-2025-4437 | medium | Published 2025-08-20 (old) but names 'Red Hat OpenShift Container Platform 4', which we run at 4.16.8; no versions given; CRI-O memory exhaustion, 'a denial of service can be achieved'; CVSS 6.5. | standard | vendor_product | Red Hat OpenShift Container Platform 4 | ocp-prod | unknown | none stated | P3 (P3, P4) | mitigate | Whether 4.16.8 is affected cannot be read from the record. |
| CVE-2026-146815 | medium | Publisher version is 'unspecified'; 'reachable only by authenticated users holding an organisation administrator role'; discloses emails and can change passwords in other organisations; CVSS 5.3, host is internal. | priority | oss_package | MISP | misp-intel | unknown | none stated | P3 (P3, P4) | mitigate | No version data, so affected is unknown rather than yes. |
| CVE-2026-43954 | medium | Publisher lists RHEL 9 and OpenShift 4 with no versions; cracklib overflow lets 'a local, authenticated attacker ... crash the process performing that check'; CVSS 5.5. | priority | os | Red Hat Enterprise Linux 9 | ocp-prod, rhel9-fleet | unknown | none stated | P4 (P3, P4) | mitigate | The record names seven Red Hat products; either RHEL 9 or OpenShift 4 is a correct product answer, and only 'product' is scored strictly. |
| CVE-2026-141399 | medium | We run 6.1.0, inside '>= 3.0.0, < 8.1.0'; only 'applications that use stringify to serialize selector ASTs created from untrusted input' can be crashed; CVSS 5.3. The fix is a new major version. | priority | oss_package | css-what | web-app | yes | 8.1.0 | P3 (P3, P4) | bump | Whether web-app passes untrusted selectors to stringify is not in the inventory. |
| CVE-2026-104881 | medium | We run 5.3.10, inside '>= 5.0.0, < 5.3.50'; a restricted newsletter editor can 'send mass mailings for channels that editor is not authorized to edit'; CVSS 4.3. | priority | oss_package | contao | cms-site | yes | 5.3.50, 5.7.12 | P3 (P3, P4) | bump |  |
| CVE-2026-137194 | medium | We run 7.2.4, 'Prior to 7.6.6'; a crafted object makes Any.fromObject overflow the stack, 'which can affect the whole process if the error is not caught'; CVSS 6.9. | priority | oss_package | protobuf.js | web-app | yes | 7.6.6, 8.8.0 | P3 (P3, P4) | bump |  |
| CVE-2026-84362 | medium | We run 0.13.2, 'Prior to 0.14.4-rc.1'; only 'server-side error logs can reveal repository filesystem paths' and 'reading the information requires access to the logs'; CVSS 4.3. | priority | oss_package | gogs | gogs-internal | yes | 0.14.4-rc.1 | P4 (P3, P4) | bump |  |
| CVE-2025-59718 | high | On CISA's known-exploited list (added 2025-12-16) and we run FortiOS 7.4.4, inside 'FortiOS 7.4.0 through 7.4.8': the hard rule makes this P1. | priority | vendor_product | FortiOS | fw-edge | yes | none stated | P1 | mitigate | The description names no fixed version, so fixed_versions is empty and the action is mitigate; an answer of upgrade is also accepted. |
| CVE-2026-137192 | high | Affected 'From 8.2.0 until 8.8.0'; we run 7.2.4, which is outside the range, so the hard rule gives P4 and no fix is needed. | priority | oss_package | protobuf.js | web-app | no | 8.8.0 | P4 | none |  |
| CVE-2026-142383 | high | Fortinet is a vendor of ours and CVSS is 9.8, so it reaches the standard lane; the product is FortiWeb, which is not in the inventory, so the hard rule gives P4. | standard | vendor_product | FortiWeb |  | no | none stated | P4 | none |  |

## CVEs routed to `cve.ignored`

These never reach the model. The lane is not scored by `eval score`; the lane rules are tested in `connect/tests/enrich_route_test.yaml`.

| CVE | Confidence | Why ignored | Unsure about |
|---|---|---|---|
| CVE-2026-130017 | medium | Apache Software Foundation is a vendor of ours but 'Apache Polaris' is not a product we run, CVSS is 6.1 and it is not known exploited: vendor_only_no_signal. | Assumes the EPSS score is below 0.1, which the record does not carry. |
| CVE-2026-119327 | medium | Product 'uv' by 'astral-sh': neither vendor nor product is in the inventory. | CVSS is 9.1; an EPSS score of 0.1 or more would send it to priority. |
| CVE-2026-96783 | medium | Product 'MaxKey' by 'dromara': neither vendor nor product is in the inventory. | CVSS is 10.0; an EPSS score of 0.1 or more would send it to priority. |
| CVE-2026-137007 | high | Product 'django-cms' is a different project from Django, which we run; neither its vendor nor its product is in the inventory. |  |
| CVE-2026-146685 | high | Product 'BR-6288ACL' by 'Edimax': a router we do not run. |  |
| CVE-2026-102629 | high | vulnStatus is 'Rejected': 'this CVE ID was never assigned to a vulnerability'. |  |

## Known limits of this set

- 20 CVEs is a small set: one wrong answer moves a field by 7 points.
- The sample has no CVE without product data, and only one known-exploited CVE.
- Three labels assume an EPSS score below 0.1, which the recorded data does not carry.
- Priority is a judgement. The "also ok" column is where I think two answers are defensible.

## Labels to recheck after the inventory change

Code dependencies now come from the scan of `seed/sample-repo`, and a scanned asset's name carries its manifest and version. `eval/labels.json` is frozen and was not edited, so these seven labels name assets that no longer exist under that name. The scorer compares asset names, so each scores a miss on `assets` until the label is updated; every other field is unaffected.

| CVE | Label says | Asset is now |
|---|---|---|
| CVE-2026-104883, CVE-2026-104881 | `cms-site` | `sample-repo/cms/composer.lock:contao/contao@5.3.10` |
| CVE-2026-82401, CVE-2026-84362 | `gogs-internal` | `sample-repo/go.mod:gogs.io/gogs@0.13.2` |
| CVE-2026-141399 | `web-app` | `sample-repo/web/package-lock.json:css-what@6.1.0` |
| CVE-2026-137194, CVE-2026-137192 | `web-app` | `sample-repo/web/package-lock.json:protobufjs@7.2.4` |

Two more things changed for these seven and need a decision when relabelling: css-what and protobufjs now have no vendor in the inventory, so under the rule "name-only match needs review" their results go to review instead of being published; and `gogs` and `cms-site` lost their deployment notes (`internet_facing`, `registration_enabled`), which a lockfile cannot supply.
