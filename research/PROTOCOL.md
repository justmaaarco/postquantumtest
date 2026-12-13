# When can a team close a post-quantum TLS migration ticket?

**Proposed analysis plan 0.1 · 13 December 2026 · Unregistered, pending investigator review**

The decision concerns sustained hybrid key exchange at one HTTPS service for a specified client profile. It excludes organization-wide readiness, browser behavior outside that profile, certificate migration, legal compliance and responsibility for a change. This is an AI-assisted proposal. The investigator must select and justify the design before registering it. No external observations or confirmed pilot outcomes have been collected for this experiment.

## Question and prior work

How often would an operator close a migration ticket prematurely using a single apparent upgrade? Does waiting for comparable observations at two follow-up windows reduce premature closure enough to justify the delay and abstentions?

[Mind the Gap](https://cgi.cse.unsw.edu.au/~pqtls/) measures adoption and provider effects at scale. [Delgado](https://arxiv.org/abs/2605.02978) distinguishes evidence from different sources, including missing observations. [Operationalising Post Quantum TLS](https://arxiv.org/abs/2605.17955) examines deployment in financial infrastructure. The proposed contribution is to evaluate release decisions against independently held deployment and outcome records. Verify this distinction against updated prior work before any originality claim.

## Decisions to freeze before evaluation

1. Define one episode as one preselected HTTPS service, versioned client profile and scheduled migration ticket. Include all consecutive eligible tickets in the agreed enrolment period, including cancellations, failed attempts and rollbacks. Define eligibility from the planned change list before seeing results. Do not select episodes based on a positive result.
2. Use a baseline within the seven days preceding the planned change, and the first scheduled observation within 24 hours after the planned change as time zero. If missing, retain the episode with an unavailable result. Follow-ups cover days 7–10 and 30–35 from time zero in elapsed UTC time. Include all scheduled observations through day 35, even failed or conflicting ones. Record omissions explicitly. Never select the best retry. Use a fixed profile and predeclared schedule. A scheduled observation that is absent cannot be silently skipped. The study coordinator logs the omission, retains the episode and marks the follow-up rule as deferred. If time zero is unavailable, use the scheduled time for tracking and defer the two rules that require that measurement.
3. Keep previously inspected December data and all supplied fixtures in development only. Use separate panels for controlled deployments and external operators. Group related services by operator and deployment platform before splitting. Keep every variant of a service in one partition. A third party retains the test labels. No model or rule tuning after opening them.
4. For the controlled pilot plan 12 new families with five episodes each, balanced across stable changes, no change, rollback, provider change and interrupted measurement. The independent custodian prepares these cases without reusing the demonstration files. Keep the first six families for method development and the remaining six for validation. For field work seek two unrelated operators and invite all eligible episodes within an eight-week window. The limited pilot estimates feasibility. It cannot support prevalence or a population effectiveness claim.
5. Freeze source revision, test fixture hashes, sampling schedule, exclusions, intended analyses and access policy. Record investigator decisions and any earlier exposure. Register the forward-looking design before requesting labels. Log deviations with dates and analyze them separately. [Registration guidance](https://www.cos.io/initiatives/prereg).

## Predictions and independent reference

| Method | Simulated close recommendation |
|---|---|
| Frozen two-report comparison | Use the v0.2.0 tag at commit 26233e0a385a87383c0684fb13529452e7d934d0. Close when its per-endpoint pqc_upgraded flag is true at time zero. This is a study-defined use of the flag. |
| Simple paired rule | Require a verified classical mixed offer at baseline and verified hybrid at time zero, with matching client, service and vantage. Otherwise defer. |
| Follow-up rule | Apply the same paired rule. Require at least one authenticated hybrid observation in each follow-up window, no reversal and no evidence gap through the cutoff. Count only review_for_closure as the simulated positive decision. Never close a real ticket automatically. |

Evaluate all three against the **same target**, sustained success by day 35. Log each initial indication and its latency from time zero. Score the two early recommendations as issued, without replacing them with a later result. The follow-up decision is final only at the end of day 35, immediately before 36 elapsed days. Supply the verifier every scheduled report up to that cutoff. Report how often an early review indication would have changed before cutoff. Repeat the baseline comparison with a common day-35 decision deadline to show the cost of waiting. As an additional comparator, use the last valid mixed offer in days 30–35 paired with the baseline. This tests whether observing twice adds value beyond waiting alone.

An independent operator or lab custodian assigns success, unsuccessful or indeterminate from versioned deployment history, rollback records and separately collected service-side evidence of the same profile. Success requires planned coverage of the specified service, independent hybrid evidence at both windows, and no documented reversal through day 35. A documented incomplete rollout, verified classical negotiation in either window or rollback is unsuccessful. Conflicting or insufficient independent evidence stays indeterminate. Resolve reviewer disagreements before exposing predictions, keeping a record of disagreements. Do not substitute a ticket status or the tool's own observation for independent evidence.

Keep operator and provider attribution separate. Withhold all reference records, including actor, when running predictions. After scoring, link a redacted record only where timing and service match. A named actor is a supplied account, never an inference. An indeterminate cause can coexist with a sustained change.

## Measures and falsification

The primary directional hypothesis is that the follow-up rule yields a smaller proportion of incorrect closures than the simple paired rule. Report the frozen comparison as a separate historical reference. The null includes equal or worse performance. Report each numerator and denominator.

- False closure fraction = unsuccessful recommended closures / all recommended closures with determinate reference. If the denominator is zero, report undefined.
- Successes deferred = deferred successful episodes / all successful episodes. Positive decision coverage = recommended closures / all eligible episodes. Also report the share with missing or conflicting measurements and the reference-indeterminate share by method.
- Report decision delay and manual review burden. Tabulate paired disagreements and how many apparent improvements would be undone by day 35. A lower error fraction achieved solely by avoiding decisions is insufficient. Show the full trade-off and compare rules on common eligible episodes.
- Show best and worst case bounds by treating indeterminate recommended closures as either all successes or all failures. Analyze changed destinations, changed profile and timing gaps separately. Report held-out controlled and operator results separately, never pooled with demonstration examples.
- For this pilot publish episode counts and grouped results. With enough independent deployment families for a subsequent powered study, pre-specify its sample size from pilot variation, resample whole families using paired methods and report 95% intervals. Do not treat several hosts behind a common deployment as independent replications.
- A null finding, excessive deferrals, dependence on one provider or equal performance from the last-only rule is a valid result. A new hypothesis prompted by those results needs fresh data.

## Handling and release

Use only owned systems or explicitly authorized environments. Start with operator-held redacted records. Confirm organizational review, permission to reuse data and any institutional ethics determination before work involving participants, interviews or operational data. Keep raw tickets and mapping keys at the operator. Obtain separate approval for aggregate reporting, quotations and names. Deny publication of sensitive findings by default. Record permitted retention and deletion dates.

Release the protocol, code version, synthetic controls, aggregate counts, data dictionary, limitations, investigator contributions and AI assistance record. State which evidence other researchers can access. Keep corrections and negative results visible. Report independent reproduction, operator use and peer review as separate events.
