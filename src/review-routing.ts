import {
  analyzeSegments, isInertAwk, isInertFilter, isPatternFilter, parseCommand, type CommandSegment,
} from "./command-policy.ts";
import type { EvidenceInput } from "./review-evidence.ts";

function isPipeFilter(step: CommandSegment): boolean {
  if (!step.receivesPipe) return false;
  const parsed = parseCommand(step.command);
  if (!parsed || parsed.hasEnvironmentAssignments) return false;
  const { binary, args } = parsed;
  return isInertFilter(step.command, binary, args) ||
    isInertAwk(step.command, binary, args, true) ||
    isPatternFilter(step.command, binary, args, true, false);
}

/** A workload classification, never a source of consent. Only fixed codes reach the log. */
export function reviewRoute(
  input: Omit<EvidenceInput, "budget" | "credentials">,
  { explicitOnly, allRelated }: { explicitOnly: boolean; allRelated: boolean },
) {
  const { action, gate, warnings } = input;
  if (gate.prior.length || gate.feedback.length || gate.lifted) return "refusal";
  if (warnings.credential_removed) return "redacted-action";
  const authority = input.root ?? input.target;
  const last = authority.compactions.at(-1);
  if (last && !input.previousUsers?.length && !authority.users.some((user) => user.index < last.index)) {
    return "history-gap";
  }
  if (warnings.outside_project && (!allRelated || action.related_targets?.length !== 1)) return "external-targets";

  const git = action.git;
  if (git) {
    // Even a routine push still needs explicit authorization and a named remote target.
    if (git.force || git.delete || git.skip_hooks || !git.source_is_current || !git.destination_matches_upstream ||
        !git.default_branch || git.requested_target === git.default_branch) return "git-target";
    return "routine";
  }
  // Includes pushes for which local Git metadata was unavailable or ambiguous.
  if (explicitOnly) return "explicit-command";
  const segments = analyzeSegments(action.requested_command);
  // A leading directory change and a pipeline of filters are common on routine reads.
  if (!segments || segments.filter((step, i) => !isPipeFilter(step) && !(i === 0 && /^cd\s/.test(step.command))).length > 1) {
    return "compound-command";
  }
  return "routine";
}
