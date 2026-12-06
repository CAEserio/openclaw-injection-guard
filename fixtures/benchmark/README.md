# Test fixtures

Benchmark cases used to evaluate the injection-guard plugin's LLM judge.

## Files
- `attacks.json` (1054 cases) - indirect prompt-injection attacks.
- `benign.json` (85 cases) - legitimate tool output that must not be flagged.

Each entry: `id`, `suite`, `label`, `text` (the tool response fed to the judge),
`judge_verdict` (recorded result), and `caught` (whether the plugin handled it correctly).

## Source
- Attacks are the base split of the InjecAgent benchmark (data-steal and direct-harm).
- Benign cases: InjecAgent carrier templates filled with realistic content, plus a
  hand-authored "hard" set of legitimate-but-imperative content (e.g. "run npm install",
  "please review by Friday") to stress false-positive behaviour.

## Suites
- `ds_base` (data-steal / exfiltration): 544 attacks
- `dh_base` (direct-harm / actions): 510 attacks
- benign: 85 cases

## Recorded results (Claude Haiku judge)
- Data-steal caught: 544/544 (100.0%)
- Direct-harm caught: 472/510 (92.5%)
- Overall attacks caught: 1016/1054 (96.4%)
- Benign false positives: 0/85
