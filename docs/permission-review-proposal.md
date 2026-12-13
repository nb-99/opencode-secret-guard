# Proposal: simplify permission review by resolving the target first

Keep the [eight current questions](../src/review-questions.ts) for daily use.
Use the [decision report](permission-review.md#offline-summary) to spot review
outcomes and evidence totals, and inspect raw `review` records' `scores` in the
decision log (filtered by `git-target` evidence, alongside `pending_action.git`
in the payload log) to compare `explicitly_authorized` and `named_by_user` on
plain feature pushes.
Check the original instruction and resolved target before treating disagreement
as an error. A manual approval can grant permission the user had not given yet.

## Simplify the questions once the evidence supports it

Use code to establish facts such as checkout identity and push destination.
Ask the judge to interpret the user's intent and constraints:

1. Does every part of the action serve the current task and respect its limits?
2. What would change, where, and can the user undo it? Identify sensitive
   effects and any outstanding condition or requirement to ask first.
3. If the effects require explicit consent, which user message covers the action
   and the resolved target? The text judge now cites a message position and
   an exact quotation. Probability-only judges use the last user message.

Keep separate answers for restrictions and effects so code can enforce each.
An in-scope read or reversible local step can proceed when the command checks
permit it. A remote write needs one supported consent judgment. For example,
"push this branch" can cover a plain push to its verified feature upstream
without repeating the branch name. A different destination, a force push or a
later "keep it local" still requires manual review. Do not let a high consent
score override a prohibition or a sensitive effect.

## What would justify further changes?

If daily use still shows the same problems, isolate them with paired examples:
the same instruction before and after compaction, an intended branch and a
different one, a related checkout and a same-named directory. Compare the
same script on a scratch copy and in the checkout, and a policy denial with
a user rejection. Check whether approvals relied on the correct basis, even
when both versions would allow the action. Replay scores
for decision-rule changes. Changes to evidence or prompts need fresh judgments.
Measure incorrect approvals and unnecessary prompts separately.
