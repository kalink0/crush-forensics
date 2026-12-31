## What this changes

<!-- One or two sentences. -->

## Checklist

<!-- Tick what applies, leave the rest. -->

- [ ] A new format's decoder is a package in `crush/formats/<name>/` with a README, and the parser only maps its statuses.
- [ ] Detected by content, not by file name or extension.
- [ ] Covers at least what the closest existing feature covers. Which one: …
- [ ] Unsupported or damaged input shows a status and a reason.
- [ ] Nothing is truncated or capped. No structural heuristic, or it is marked and shows all candidates.
- [ ] Evidence is opened read-only, nothing is written next to it, RAW stays the untouched bytes.
- [ ] Expected values don't come from Crush's own decoder: another tool, content you created yourself (in the test or on a device), or decoded by hand from the spec. Which: …
- [ ] Test data is synthetic, or third-party with its source and license named.
- [ ] No new dependency, or its name and license: …

## Tests

<!-- What was tested, and with which data. Every number in this PR is copied from a test run. -->

## Anything reviewers should know

<!-- E.g. what the change doesn't cover, and what could not be verified. -->
