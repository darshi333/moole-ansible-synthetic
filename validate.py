"""Scan source only with real Checkov APIs and compare frozen expectations."""
from pathlib import Path
import argparse, ast, csv, hashlib, inspect, io, json, logging, os, subprocess, sys, traceback
from collections import Counter, defaultdict

ROOT = Path(__file__).resolve().parent
DEFAULT_RULES = Path(r'C:\Users\Pranay\Documents\iac-rules\moole-iac-rules\ansible')
DEFAULT_ENGINE = DEFAULT_RULES.parent / 'checkov'
GROUPS = ('tp-target', 'tn-target', 'fp-challenge', 'fn-challenge')

def read(path): return json.loads(path.read_text(encoding='utf-8-sig'))
def save(name, value):
    path = ROOT / 'reports' / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, default=str) + '\n', encoding='utf-8')

def snapshot(base):
    result = {}
    for directory, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in ('.git', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache')]
        for name in files:
            path = Path(directory) / name
            if path.suffix != '.pyc': result[str(path.relative_to(base))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result

def revision(path):
    proc = subprocess.run(['git', '-C', str(path), 'rev-parse', 'HEAD'], capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else None

def discover(rules):
    result = {}
    for path in sorted(rules.rglob('*.py')):
        if path.name == '__init__.py': continue
        tree = ast.parse(path.read_text(encoding='utf-8'))
        ids = {kw.value.value for node in ast.walk(tree) if isinstance(node, ast.Call)
               for kw in node.keywords if kw.arg == 'id' and isinstance(kw.value, ast.Constant)
               and isinstance(kw.value.value, str) and kw.value.value.startswith('MOOLE')}
        assert len(ids) == 1, (path, ids)
        identifier = ids.pop(); assert identifier not in result
        result[identifier] = {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    return result

def strip_marks(value):
    if isinstance(value, dict): return {k: strip_marks(v) for k, v in value.items() if k not in ('__startline__', '__endline__')}
    if isinstance(value, list): return [strip_marks(v) for v in value]
    return value

def worker(args):
    sys.path.insert(0, str(args.engine))
    import checkov
    from checkov.ansible.runner import Runner
    from checkov.runner_filter import RunnerFilter
    from checkov.common.util.suppression import collect_suppressions_for_context
    from checkov.version import version
    assert Path(checkov.__file__).resolve().is_relative_to(args.engine.resolve()), checkov.__file__
    errors = []
    class Errors(logging.Handler):
        def emit(self, record):
            if record.levelno >= logging.ERROR: errors.append(record.getMessage())
    logging.getLogger().addHandler(Errors())
    logging.getLogger().setLevel(logging.ERROR)
    rules = discover(args.rules)
    filter_ = RunnerFilter(checks=sorted(rules), framework=['ansible'], show_progress_bar=False)
    runner = Runner()
    report = runner.run(root_folder=str(ROOT / 'fixtures'), external_checks_dir=[str(args.rules)], runner_filter=filter_)
    registry = runner.import_registry()
    loaded = {}
    for identifier in rules:
        instance = registry.get_check_by_id(identifier)
        loaded[identifier] = {'loaded': instance is not None,
                              'source': inspect.getfile(instance.__class__) if instance else None,
                              'source_matches': bool(instance and Path(inspect.getfile(instance.__class__)).resolve() == Path(rules[identifier]['path']).resolve())}
    raw = []
    # Public registry.scan API retains UNKNOWN before Report.add_record discards it.
    # No methods are replaced, no rule behavior is patched, and native suppression
    # collection, selectors, registration and run_check remain in use.
    for filename, definition in runner.definitions.items():
        skipped = collect_suppressions_for_context(runner.definitions_raw[filename])
        results = registry.scan(filename, definition, skipped, filter_)
        for result in results.values():
            check = result['check']
            if check.id not in rules: raise AssertionError('Unexpected non-Moole rule ' + check.id)
            conf = result['results_configuration']
            raw.append({'rule_id': check.id, 'file': Path(filename).resolve().relative_to(ROOT).as_posix(),
                        'task_name': conf.get('name') if isinstance(conf, dict) else None,
                        'start_line': conf.get('__startline__') if isinstance(conf, dict) else None,
                        'end_line': conf.get('__endline__') if isinstance(conf, dict) else None,
                        'observed_result': result['result'].name,
                        'suppression_reason': result.get('suppress_comment'),
                        'evidence': strip_marks(conf)})
    raw.sort(key=lambda r: (r['file'], r['rule_id'], str(r['start_line']), str(r['task_name'])))
    parser_probe = runner._parse_file(str(ROOT / 'parser-fixtures/broken.yml'))
    output = {'engine_import': str(Path(checkov.__file__).resolve()), 'engine_version': version,
              'engine_revision': revision(args.engine), 'rule_revision': revision(args.rules.parent),
              'loaded_rules': loaded, 'parsed_files': sorted(Path(f).resolve().relative_to(ROOT).as_posix() for f in runner.definitions),
              'standard_api_summary': report.get_summary(), 'standard_api_report': report.get_dict(),
              'parsing_errors': report.parsing_errors, 'errors': errors,
              'parser_fixture': {'file': 'parser-fixtures/broken.yml', 'expected': 'REJECTED', 'observed': 'REJECTED' if parser_probe is None else 'ACCEPTED'},
              'verdicts': raw}
    save(args.worker_output, output)

def classify(expected, observed, applicability):
    if observed in ('LOADING_ERROR', 'PARSING_ERROR', 'EVALUATION_ERROR', 'MISSING_EXECUTION', 'AMBIGUOUS_EXECUTION'): return observed
    if expected == 'NOT_SELECTED': return 'EXPECTED_NOT_SELECTED' if observed == 'NOT_SELECTED' else 'UNEXPECTED_SELECTION'
    if applicability == 'NOT_APPLICABLE': return 'EXPECTED_NOT_APPLICABLE' if observed == 'UNKNOWN' else 'UNEXPECTED_NOT_APPLICABLE_VERDICT'
    if expected == 'SKIPPED': return 'EXPECTED_SKIPPED' if observed == 'SKIPPED' else 'SUPPRESSION_FAILURE'
    if observed == 'SKIPPED': return 'UNEXPECTED_SKIPPED'
    if expected == 'UNKNOWN': return 'EXPECTED_UNKNOWN' if observed == 'UNKNOWN' else 'UNEXPECTED_VERDICT_FOR_UNKNOWN'
    if observed == 'UNKNOWN': return 'UNRESOLVED_DETECTION_GAP'
    return {('FAILED', 'FAILED'): 'TP', ('PASSED', 'PASSED'): 'TN', ('PASSED', 'FAILED'): 'FP', ('FAILED', 'PASSED'): 'FN'}.get((expected, observed), 'UNEXPECTED_RESULT')

def main(args):
    import yaml
    reports = ROOT / 'reports'; reports.mkdir(exist_ok=True)
    # The task-start snapshot already precedes fixture generation and all scans.
    # Reuse it rather than opening every engine file twice before any evaluation.
    before = read(reports / 'source-hashes-before.json')
    assert before['rules'] == snapshot(args.rules), 'Rules changed since task-start baseline'
    save('source-hashes-scan-before.json', before)
    expectations = read(ROOT / 'expected-results.json')
    catalog = discover(args.rules)
    ids = sorted(catalog)
    assert len({c['case_id'] for c in expectations}) == len(expectations)
    assert {c['rule_id'] for c in expectations} == set(ids)
    groups = Counter((c['rule_id'], c['test_group']) for c in expectations)
    for identifier in ids:
        for group in GROUPS: assert groups[(identifier, group)] >= 5, (identifier, group)
    for case in expectations:
        if case['test_group'] in ('tp-target', 'fn-challenge'): assert case['expected_result'] == 'FAILED'
        if case['test_group'] in ('tn-target', 'fp-challenge'): assert case['expected_result'] == 'PASSED'
    expectation_hash = hashlib.sha256((ROOT / 'expected-results.json').read_bytes()).hexdigest()
    fixture_before = snapshot(ROOT / 'fixtures')
    for case in expectations:
        path = ROOT / case['file']; assert path.is_file()
        text = path.read_text(encoding='utf-8'); yaml.safe_load(text)
        from build_fixtures import locate
        assert locate(text, case['task_name'])[0] == case['source_location']['start_line'], case['case_id']
    env = dict(os.environ, PYTHONPATH=str(args.engine), PYTHONDONTWRITEBYTECODE='1', LOG_LEVEL='ERROR',
               CHECKOV_SKIP_DOWNLOAD='true', TMP=str(ROOT / '.tmp'), TEMP=str(ROOT / '.tmp'))
    (ROOT / '.tmp').mkdir(exist_ok=True)
    command = [sys.executable, str(args.engine / 'bin/checkov'), '--directory', str(ROOT / 'fixtures'),
               '--framework', 'ansible', '--external-checks-dir', str(args.rules), '--check', ','.join(ids), '--skip-download', '--output', 'json']
    print('Running real Checkov CLI for', len(expectations), 'cases', flush=True)
    with (reports / 'moole-results.json').open('w', encoding='utf-8') as output, (reports / 'cli-stderr.log').open('w', encoding='utf-8') as error:
        completed = subprocess.run(command, cwd=ROOT, env=env, stdout=output, stderr=error, timeout=900)
    normal = read(reports / 'moole-results.json')
    assert completed.returncode in (0, 1), completed.returncode
    assert normal['check_type'] == 'ansible'
    for bucket in ('passed_checks', 'failed_checks', 'skipped_checks'):
        assert all(r['check_id'] in ids for r in normal['results'][bucket])
    for run, output in [(1, 'raw-verdicts.json'), (2, 'raw-verdicts-repeat.json')]:
        print('Capturing actual registry verdicts, isolated process', run, flush=True)
        cmd = [sys.executable, str(Path(__file__)), '--engine', str(args.engine), '--rules', str(args.rules), '--worker-output', output]
        result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
        (reports / ('raw-worker-' + str(run) + '.log')).write_text(result.stdout + result.stderr, encoding='utf-8')
        if result.returncode: raise RuntimeError(result.stdout + result.stderr)
    raw = read(reports / 'raw-verdicts.json'); repeated = read(reports / 'raw-verdicts-repeat.json')
    assert raw['verdicts'] == repeated['verdicts'], 'Non-deterministic repeated scan or role isolation failure'
    assert raw['parser_fixture']['observed'] == 'REJECTED'
    indexed = defaultdict(list)
    for verdict in raw['verdicts']:
        indexed[(verdict['rule_id'], verdict['file'], verdict['task_name'], verdict['start_line'])].append(verdict)
    comparisons = []
    for case in expectations:
        key = (case['rule_id'], case['file'], case['task_name'], case['source_location']['start_line'])
        hits = indexed.get(key, [])
        loading = raw['loaded_rules'][case['rule_id']]
        file_errors = [msg for msg in raw['errors'] if Path(case['file']).name in msg and (case['rule_id'] in msg or case['task_name'] in msg)]
        if not loading['loaded'] or not loading['source_matches']: observed = 'LOADING_ERROR'
        elif file_errors: observed = 'EVALUATION_ERROR'
        elif len(hits) > 1: observed = 'AMBIGUOUS_EXECUTION'
        elif hits: observed = hits[0]['observed_result']
        elif case['expected_result'] == 'NOT_SELECTED': observed = 'NOT_SELECTED'
        elif case['file'] not in raw['parsed_files']: observed = 'PARSING_ERROR'
        else: observed = 'MISSING_EXECUTION'
        actual = classify(case['expected_result'], observed, case['applicability'])
        originals = []
        visited = set()
        def original_task(value):
            if isinstance(value, (dict, list)):
                if id(value) in visited: return
                visited.add(id(value))
            if isinstance(value, dict):
                if value.get('name') == case['task_name']: originals.append(value)
                for child in value.values(): original_task(child)
            elif isinstance(value, list):
                for child in value: original_task(child)
        original_task(yaml.safe_load((ROOT / case['file']).read_text(encoding='utf-8')))
        assert len(originals) == 1, case['case_id']
        if hits: assert hits[0]['evidence'] == originals[0], ('Task evidence changed', case['case_id'])
        agreed = actual in ('TP', 'TN', 'EXPECTED_UNKNOWN', 'EXPECTED_NOT_APPLICABLE', 'EXPECTED_NOT_SELECTED', 'EXPECTED_SKIPPED')
        explanation = 'Observed behavior agrees with independently documented expectation.' if agreed else 'Expected ' + case['expected_result'] + ' from intent/module semantics, observed ' + observed + '. Expectation retained; review the minimal fixture and rule source.'
        correction = None
        if case['rule_id'] == 'MOOLE_CR_AWS_88' and case['case_id'].endswith('__args-public') and observed == 'UNKNOWN':
            explanation = ('The task explicitly requests public IPv4 through standard Ansible task args. '
                           'EC2 scan_conf receives the empty module mapping and returns UNKNOWN before merging task args. '
                           'Expected FAILED is retained from assignment intent and Ansible argument semantics.')
            correction = 'Merge task args with module arguments before interpreting the EC2 creation source and network settings, preserving module argument precedence.'
        comparisons.append({**case, 'observed_result': observed, 'actual_classification': actual,
                            'actual_source_location': {'start_line': hits[0]['start_line'], 'end_line': hits[0]['end_line']} if hits else None,
                            'evidence': hits[0]['evidence'] if hits else None,
                            'raw_match_count': len(hits), 'evaluation_errors': file_errors,
                            'explanation': explanation, 'suggested_correction': correction})
    # Reconcile native visible verdicts per case, not merely aggregate totals.
    for case in comparisons:
        if case['observed_result'] not in ('PASSED', 'FAILED', 'SKIPPED'): continue
        bucket = {'PASSED': 'passed_checks', 'FAILED': 'failed_checks', 'SKIPPED': 'skipped_checks'}[case['observed_result']]
        hits = [r for r in normal['results'][bucket]
                if r['check_id'] == case['rule_id']
                and Path(r['file_abs_path']).resolve() == (ROOT / case['file']).resolve()
                and r['file_line_range'][0] == case['source_location']['start_line']]
        assert len(hits) == 1, ('CLI/API mismatch', case['case_id'], len(hits))
    rows = []
    for identifier in ids + ['OVERALL']:
        selected = [c for c in comparisons if identifier == 'OVERALL' or c['rule_id'] == identifier]
        counts = Counter(c['actual_classification'] for c in selected)
        row = {'rule_id': identifier, 'total_cases': len(selected)}
        row.update({g: sum(c['test_group'] == g for c in selected) for g in sorted({c['test_group'] for c in comparisons})})
        row.update({k: counts[k] for k in ('TP', 'TN', 'FP', 'FN')})
        row.update(expected_UNKNOWN=counts['EXPECTED_UNKNOWN'], unexpected_UNKNOWN=sum(c['observed_result'] == 'UNKNOWN' and c['expected_result'] not in ('UNKNOWN', 'NOT_SELECTED') for c in selected),
                   not_applicable=sum(c['applicability'] in ('NOT_APPLICABLE', 'OUT_OF_SCOPE', 'INHERITS_RECOVERY') for c in selected),
                   expected_SKIPPED=counts['EXPECTED_SKIPPED'], unexpected_SKIPPED=counts['UNEXPECTED_SKIPPED'],
                   missing_execution=counts['MISSING_EXECUTION'], parsing_errors=counts['PARSING_ERROR'], loading_errors=counts['LOADING_ERROR'],
                   evaluation_errors=counts['EVALUATION_ERROR'], expected_not_selected=counts['EXPECTED_NOT_SELECTED'],
                   unresolved_detection_gaps=counts['UNRESOLVED_DETECTION_GAP'],
                   discrepancies=sum(c['actual_classification'] not in ('TP','TN','EXPECTED_UNKNOWN','EXPECTED_NOT_APPLICABLE','EXPECTED_NOT_SELECTED','EXPECTED_SKIPPED') for c in selected))
        assert sum(counts.values()) == row['total_cases']
        rows.append(row)
    for key in rows[-1]:
        if key != 'rule_id': assert rows[-1][key] == sum(r[key] for r in rows[:-1]), key
    after = {'rules': snapshot(args.rules), 'engine': snapshot(args.engine)}
    assert before == after, 'Rules/engine files changed during validation'
    baseline = read(reports / 'source-hashes-before.json')
    assert baseline == after, 'Rules/engine differ from initial task snapshot'
    assert fixture_before == snapshot(ROOT / 'fixtures'), 'Fixture/source evidence mutated'
    assert expectation_hash == hashlib.sha256((ROOT / 'expected-results.json').read_bytes()).hexdigest()
    save('source-hashes-after.json', after)
    save('comparison.json', {'metadata': {'engine_import': raw['engine_import'], 'engine_version': raw['engine_version'],
          'engine_revision': raw['engine_revision'], 'rule_revision': raw['rule_revision'], 'rules': catalog,
          'expectations_sha256': expectation_hash, 'cli_exit_code': completed.returncode, 'cli_command': command,
          'all_rules_loaded': all(r['loaded'] and r['source_matches'] for r in raw['loaded_rules'].values()),
          'repeated_scan_identical': True, 'source_hashes_unchanged': True, 'fixture_hashes_unchanged': True,
          'original_task_evidence_unchanged': True,
          'playbooks_executed': False, 'endpoints_contacted_by_fixtures': False,
          'parser_fixture': raw['parser_fixture'], 'scanner_errors': raw['errors'], 'standard_summary': normal['summary']},
          'summary': rows, 'cases': comparisons})
    with (reports / 'summary.csv').open('w', newline='', encoding='utf-8') as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    assert all(read(path) is not None for path in reports.glob('*.json'))
    print(json.dumps(rows[-1]), flush=True)
    print('All manifest cases accounted for; expectations unchanged; sources unchanged.', flush=True)
    return 1 if rows[-1]['discrepancies'] else 0

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--engine', type=Path, default=DEFAULT_ENGINE)
    parser.add_argument('--rules', type=Path, default=DEFAULT_RULES)
    parser.add_argument('--worker-output')
    args = parser.parse_args()
    if args.worker_output:
        worker(args)
    else:
        try:
            sys.exit(main(args))
        except Exception:
            save('validation-error.json', {'error': traceback.format_exc()})
            traceback.print_exc()
            sys.exit(2)
