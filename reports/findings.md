# Measured implementation-versus-intent discrepancy

## MOOLE_CR_AWS_88: task-level args are not merged

Minimal reproducer:
`fixtures/MOOLE_CR_AWS_88/fn-challenge/args-public/tasks.yml`.

```yaml
- name: Synthetic public-IP assignment through task args
  amazon.aws.ec2_instance:
  args:
    image_id: ami-00000000000000000
    instance_type: t3.micro
    state: present
    network:
      assign_public_ip: true
```

Expected **FAILED**: Ansible passes the explicit network argument to the EC2 module;
the documented rule objective is to flag explicit public-IP assignment for review.
This does not claim the instance is internet-reachable.

Observed **UNKNOWN**, captured from the existing Checkov registry API. It is not
inferred from absence in standard JSON. The selector selects the task and the rule
loads and runs, but `scan_conf` reads the module mapping directly. It receives
`None` for the empty module mapping and returns UNKNOWN before reading task `args`.

Classification: **unresolved detection gap**, not FN. FN requires an observed PASS.
The expected result remains FAILED. No production rule was modified.

Suggested correction for a later task: merge task `args` and module arguments
before checking creation source and public-IP settings, with explicit module
arguments taking precedence. Add secure/insecure task-args regression cases.

## Reading the measured counts

The current 478-case suite measured 200 TP, 160 TN, zero FP, zero FN and this one
binary-outcome UNKNOWN gap. Correctly handled FP-challenge cases count as TN;
correctly detected FN-challenge cases count as TP. Other cases are reconciled as
expected UNKNOWN, not applicable, intentional selection exclusions or SKIPPED.

The standard JSON includes incidental findings/passes from other rules and wrapper
tasks. Its aggregate record count must not be mistaken for the number of intended
cases. `comparison.json` matches each intended case by rule/file/task/source line.

These counts describe these synthetic cases only, not scanner accuracy on arbitrary
repositories. HTTPS and authentication checks do not establish host/repository
trust, deployed settings, live reachability or absence of other vulnerabilities.

The deliberately malformed task parser fixture was rejected in a separate probe;
there were no semantic-case parsing errors. Malformed/encrypted role-variable
dependency inputs intentionally exercise UNKNOWN without running Jinja or Ansible.
