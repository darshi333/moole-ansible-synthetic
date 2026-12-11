# Moole Ansible synthetic validation repository

This repository contains static Ansible source fixtures, independent expectations,
and real Checkov scan reports. Nothing here is an executable deployment recipe.
Never run these files with `ansible-playbook`: insecure cases are deliberate.
Only the Python generator and validator are intended to run.

## Safety and scope

- No Ansible playbook, provisioning command, package install, lookup, shell task,
  or example endpoint is executed. URLs use the reserved `example.invalid` domain.
- Resource identifiers are dummy values and paths are explicitly synthetic.
- Generated files stay in this repository. Source hashes cover the supplied rules
  and local engine before/after the task. Neither source tree is modified.
- The scanner uses the existing local Checkov checkout via `PYTHONPATH`; it does
  not install or download a replacement engine or ruleset.
- Inventory, extra vars, role invocation parameters, runtime facts, dynamic Jinja,
  deployment state and actual network reachability are outside the role-local
  resolver's evidence. A pass is not a runtime security guarantee.
- Block recovery findings are reliability recommendations, not proof of a
  vulnerability. EC2 checks establish requested public-IP assignment only.

## Discovered rules

`reports/rule-analysis.json` contains the dynamically discovered IDs, full source,
module selectors, defaults, exceptions, source references, and SHA-256 hashes.
The current discovered set is:

- MOOLE_CR_ANSIBLE_1: uri certificate validation.
- MOOLE_CR_ANSIBLE_2: get_url certificate validation, including checksum URL fetches.
- MOOLE_CR_ANSIBLE_3: yum direct HTTPS RPM certificate validation.
- MOOLE_CR_ANSIBLE_4: yum repository SSL verification declaration.
- MOOLE_CR_ANSIBLE_5: apt package authentication, including recognized command forms.
- MOOLE_CR_ANSIBLE_6: apt force/authentication bypass, including recognized commands.
- MOOLE2_CR_ANSIBLE_1: uri HTTPS transport and proven local-only exceptions.
- MOOLE2_CR_ANSIBLE_2: get_url HTTPS transport, including role-local URL resolution.
- MOOLE2_CR_ANSIBLE_3: recovery for state-changing outer blocks.
- MOOLE2_CR_ANSIBLE_4: dnf/dnf5/yum GPG verification.
- MOOLE2_CR_ANSIBLE_5: dnf/dnf5 repository SSL verification.
- MOOLE2_CR_ANSIBLE_6: dnf/dnf5 direct HTTPS RPM certificate validation.
- MOOLE_CR_AWS_88: EC2 public-IP assignment.

The scripts discover actual IDs instead of assuming this count. If a newly added
implementation lacks independently designed fixtures, generation stops explicitly.

## Expectations and classification

`expected-results.json` is authored before execution. Intent comes from rule
descriptions/docstrings and linked Ansible module documentation, not observed
scanner outputs. Every case has a rationale, applicability, task identity, source
location and references. Parameter-invalid values are semantic UNKNOWN probes;
they are distinct from syntactically broken task YAML.

Each rule has five cases in each core group:

| Group | Expected | Purpose |
|---|---|---|
| tp-target | FAILED | Clearly insecure configurations |
| tn-target | PASSED | Clearly secure applicable configurations |
| fp-challenge | PASSED | Secure encodings, precedence and selector edge cases |
| fn-challenge | FAILED | Insecure encodings, contexts and argument edge cases |

The five cases exercise different argument forms, module spellings, options or
supported task contexts. Where a control is a single boolean, these supported
contexts provide meaningful variation without claiming five different threat types.
Block/EC2 cases instead vary recovery and interface shapes. Removal-only,
read-only, local-only and unsupported-module probes do not replace the core cases.

Expected FAILED + observed FAILED = TP; PASSED + PASSED = TN; PASSED + FAILED = FP;
FAILED + PASSED = FN. UNKNOWN for an expected binary outcome is an unresolved
detection gap, not an invented FP/FN. N/A and suppressions are counted separately.
Cases intentionally outside module/depth selection expect NOT_SELECTED; absent
records for in-scope cases are MISSING_EXECUTION, never inferred UNKNOWN.

## Reproduce on this machine (PowerShell)

```powershell
$repo = 'C:\Users\Pranay\Documents\iac-rules\Ansible-targetRepo\moole-ansible-synthetic'
$env:PYTHONDONTWRITEBYTECODE = '1'
python "$repo\validate.py"
```

The existing expectations/fixtures are preserved. To reproduce generation from
the same source version, `python "$repo\build_fixtures.py"` accepts identical
existing content and refuses to overwrite differing files.

Direct standard CLI scan:

```powershell
$env:PYTHONPATH = 'C:\Users\Pranay\Documents\iac-rules\moole-iac-rules\checkov'
$ids = (Get-Content -Raw "$repo\expected-results.json" | ConvertFrom-Json).rule_id | Sort-Object -Unique
python "$env:PYTHONPATH\bin\checkov" --directory "$repo\fixtures" --framework ansible --external-checks-dir 'C:\Users\Pranay\Documents\iac-rules\moole-iac-rules\ansible' --check ($ids -join ',') --skip-download --output json > "$repo\reports\moole-results.json"
```

Checkov exit 0 means no failed checks; exit 1 with a valid findings report is a
completed scan. Other exit codes/invalid JSON are execution failures.
The validator exits 0 for complete expectation agreement, 1 for fully accounted
discrepancies, and 2 for an execution or integrity failure. Discrepancies do not
cause the manifest to be rewritten.

## Raw verdict capture and auditability

The CLI runs with only discovered Moole IDs. Separate Python processes use
`Runner.run`, native registration and `registry.scan` with Checkov's own selector
and suppression handling. The registry output includes actual UNKNOWN returns
that the standard report discards. No monkey-patching, mock scanner, overridden
rule method, or engine edit is used. Two isolated captures must agree exactly.

Matching uses rule ID + relative source file + task name + source start line.
Incidental records from other cases/rules remain in raw/standard reports but do
not contaminate case classifications. Evaluation exceptions are identified using
Checkov error diagnostics; a caught exception is not treated as a genuine UNKNOWN.

The deliberately broken task YAML is under `parser-fixtures/`, excluded from the
semantic scan and separately checked for rejection. The malformed/encrypted role
variable files required by resolver regressions are dependency inputs, not task
documents; their expected unresolved behavior is documented per case.

## Reports and limitations

- `reports/moole-results.json`: unchanged standard CLI format, all Moole records.
- `reports/raw-verdicts.json`: actual selected task verdicts, including UNKNOWN.
- `reports/raw-verdicts-repeat.json`: isolated repeat for determinism/isolation.
- `reports/comparison.json`: every expectation, observed verdict and classification.
- `reports/summary.csv`: per-rule and overall reconciliation.
- `reports/source-hashes-before.json` / `source-hashes-after.json`: source integrity.
- `reports/rule-analysis.json`: full source contract and module references.

See `reports/findings.md` for measured discrepancies and minimal reproducing
fixtures. Those findings are reported without repairing rules or weakening
expectations. Six-level task selectors and bounded role reference resolution are
source-analysis limits. A beyond-depth case is documented as an intentional
selection exclusion, not silently removed from validation.
