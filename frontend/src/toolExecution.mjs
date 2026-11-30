// Tool access is controlled by saved backend user and role permissions.
export function userToolRestriction(_toolId) {
  return "";
}

export function credentialInputRequirement(toolId) {
  if (toolId === "hydra") {
    return "Hydra requires an explicitly approved target, service, account and owner-scoped password input file. This URL-only form cannot start a credential test.";
  }

  if (toolId === "john") {
    return "John the Ripper requires an approved owner-scoped hash file and optional wordlist. A website URL is not a password-hash input.";
  }

  return "";
}

export function combinedOutcomeStatus(outcomes) {
  if (!outcomes.length) return "unknown";
  if (outcomes.every((outcome) => outcome.status === "input_required")) {
    return "input_required";
  }
  if (outcomes.every((outcome) => outcome.status === "completed")) {
    return "completed";
  }
  if (
    outcomes.every((outcome) =>
      ["failed", "timeout", "not_available", "cancelled"].includes(
        outcome.status
      )
    )
  ) {
    return "failed";
  }
  if (
    outcomes.some(
      (outcome) => !outcome.terminal && outcome.status !== "input_required"
    )
  ) {
    return "running";
  }

  return "completed_with_errors";
}
