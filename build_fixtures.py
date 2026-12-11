"""Generate static synthetic fixtures; never execute Ansible."""
from pathlib import Path
import ast, copy, hashlib, json, re
from collections import Counter
import yaml

ROOT = Path(__file__).resolve().parent
RULES = Path(r'C:\Users\Pranay\Documents\iac-rules\moole-iac-rules\ansible')
CASES, CATALOG = [], []

def dump(value):
    return yaml.safe_dump(value, sort_keys=False, width=120)

def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding='utf-8') != text:
        raise RuntimeError('Preserving existing differing file: ' + str(path))
    path.write_text(text, encoding='utf-8')

def metadata(path):
    text = path.read_text(encoding='utf-8'); tree = ast.parse(text)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef))
    info = {'file': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'documented_intent': ast.get_docstring(tree), 'functions': {}, 'source': text}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            for kw in n.keywords:
                if kw.arg in ('id', 'name') and isinstance(kw.value, ast.Constant):
                    info['rule_id' if kw.arg == 'id' else 'title'] = kw.value.value
    for n in cls.body:
        if isinstance(n, ast.Assign):
            for target in n.targets:
                if isinstance(target, ast.Name) and target.id in ('_MODULES', '_DEPTH', '_DEFAULTS_OPTION', '_DEFAULTS_MODULES', '_INSECURE_VALUE'):
                    info[target.id] = ast.literal_eval(n.value)
        if isinstance(n, ast.FunctionDef):
            info['functions'][n.name] = {'line': n.lineno, 'end_line': n.end_lineno, 'source': ast.get_source_segment(text, n)}
    assert info.get('rule_id'), path
    return info

def doc_for(rule):
    if rule['rule_id'] == 'MOOLE2_CR_ANSIBLE_3':
        return 'https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_blocks.html'
    module = rule['_MODULES'][0]
    location = 'amazon/aws/ec2_instance' if module.startswith('amazon.aws.') else 'ansible/builtin/' + module.split('.')[-1]
    return 'https://docs.ansible.com/projects/ansible/latest/collections/' + location + '_module.html'

def locate(text, name):
    found, seen = [], set()
    def walk(node):
        if node is None or id(node) in seen: return
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            if any(k.value == 'name' and isinstance(v, yaml.ScalarNode) and v.value == name for k, v in node.value):
                found.append((node.start_mark.line + 1, node.end_mark.line + 1))
            for _, child in node.value: walk(child)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value: walk(child)
    walk(yaml.compose(text))
    assert len(found) == 1, (name, found)
    return found[0]

def emit(rule, group, label, task, expected, rationale, context='standalone', extras=None, role_files=None, applicability=None, raw_text=None):
    cid = rule['rule_id'] + '__' + group + '__' + label
    task = copy.deepcopy(task); task.pop('name', None); task = {'name': cid, **task}
    document = [task]
    if context in ('tasks', 'pre_tasks', 'post_tasks', 'handlers'):
        document = [{'name': 'Synthetic play wrapper', 'hosts': 'synthetic_hosts', 'gather_facts': False, context: [task]}]
    elif context in ('rescue', 'always'):
        document = [{'name': 'Synthetic recovery wrapper', 'block': [{'name': 'Read-only probe', 'ansible.builtin.debug': {'msg': 'synthetic'}}], context: [task]}]
    elif context.startswith('depth'):
        nested = task
        for depth in range(int(context[5:])):
            nested = {'name': 'Synthetic nesting wrapper ' + str(depth), 'block': [nested]}
        document = [nested]
    elif context == 'block':
        document = [{'name': 'Synthetic block wrapper', 'block': [task]}]
    if extras: document = extras(task)
    folder = ROOT / 'fixtures' / rule['rule_id'] / group / label
    file = folder / ('roles/synthetic_role/tasks/main.yml' if role_files is not None else 'tasks.yml')
    text = raw_text(cid) if raw_text else dump(document)
    if group == 'suppressed':
        text = text.replace('name: ' + cid, 'name: ' + cid + ' # checkov:skip=' + rule['rule_id'] + ':Synthetic documented exception', 1)
    yaml.safe_load(text)
    write(file, text)
    for rel, contents in (role_files or {}).items(): write(folder / rel, contents)
    start, end = locate(text, cid)
    CASES.append({'case_id': cid, 'rule_id': rule['rule_id'], 'test_group': group,
                  'file': file.relative_to(ROOT).as_posix(), 'task_name': cid,
                  'applicability': applicability or ('NOT_APPLICABLE' if group == 'not-applicable' else 'UNRESOLVED' if expected == 'UNKNOWN' else 'APPLICABLE'),
                  'expected_result': expected, 'rationale': rationale,
                  'source_location': {'start_line': start, 'end_line': end},
                  'rule_source_references': [{'file': rule['file'], 'line': 1}, {'file': rule['file'], 'line': rule['functions']['scan_conf']['line']}],
                  'module_documentation_references': [doc_for(rule)]})

def task(module, args): return {module: copy.deepcopy(args)}

def generic(rule):
    filename = Path(rule['file']).name
    primary = next(m for m in rule['_MODULES'] if m.startswith('ansible.builtin.'))
    short = primary.split('.')[-1]; legacy = 'ansible.legacy.' + short
    url_security = filename in ('uri_https_only.py', 'get_url_https_only.py')
    field = 'url' if url_security else rule['_DEFAULTS_OPTION'][0]
    base = {'url': 'https://service.example.invalid/resource'} if short in ('uri', 'get_url') else {'name': 'synthetic-package', 'state': 'present'}
    if short == 'get_url': base['dest'] = '/tmp/moole-synthetic-artifact'
    if short in ('yum', 'dnf') and field == 'validate_certs': base['name'] = 'https://packages.example.invalid/synthetic.rpm'
    bad = 'http://service.example.invalid/resource' if url_security else rule['_INSECURE_VALUE']
    good = 'https://service.example.invalid/resource' if url_security else not bad
    def args(v, omit=False):
        value = copy.deepcopy(base)
        if omit: value.pop(field, None)
        else: value[field] = v
        return value
    def free(v):
        return ' '.join(k + '=' + ('true' if x is True else 'false' if x is False else str(x)) for k, x in args(v).items())
    def case(g, label, mod, conf, exp, why, context='standalone'):
        emit(rule, g, label, task(mod, conf), exp, why, context)
    case('tp-target', 'short-mapping', short, args(bad), 'FAILED', 'Explicit insecure controlling value in an applicable operation.')
    case('tp-target', 'fq-play-tasks', primary, args(bad), 'FAILED', 'Fully qualified insecure playbook task.', 'tasks')
    case('tp-target', 'legacy-pre-tasks', legacy, args(bad if url_security else 'yes' if bad else 'no'), 'FAILED', 'Legacy spelling and supported string boolean.', 'pre_tasks')
    emit(rule, 'tp-target', 'action-mapping', {'action': {'module': primary, **args(bad)}}, 'FAILED', 'Action mapping invokes the same insecure module.', 'post_tasks')
    emit(rule, 'tp-target', 'local-action-mapping', {'local_action': {'module': short, **args(bad)}}, 'FAILED', 'Delegation does not secure an external operation.', 'handlers')
    case('tn-target', 'explicit-secure', short, args(good), 'PASSED', 'Explicit secure setting in applicable operation.')
    case('tn-target', 'real-default-or-fixed-scheme', primary, args(good, omit=True) if not url_security else args('https://{{ synthetic_host }}/resource'), 'PASSED', 'Documented secure default, or a fixed HTTPS scheme with unresolved hostname.', 'tasks')
    case('tn-target', 'legacy-secure-string', legacy, args(good if url_security else 'off' if not good else 'on'), 'PASSED', 'Secure string boolean or HTTPS in post_tasks.', 'post_tasks')
    emit(rule, 'tn-target', 'task-module-defaults', {primary: {k: v for k, v in base.items() if k != field}, 'module_defaults': {primary: {field: good}}}, 'PASSED', 'Task module_defaults supplies secure effective value.')
    emit(rule, 'tn-target', 'args-secure', {primary: None, 'args': args(good)}, 'PASSED', 'Mapping args supplies secure applicable configuration.', 'block')
    emit(rule, 'fp-challenge', 'action-string-secure', {'action': primary + ' ' + free(good)}, 'PASSED', 'Free-form action arguments express the secure value.')
    emit(rule, 'fp-challenge', 'local-action-string-secure', {'local_action': short + ' ' + free(good)}, 'PASSED', 'Secure local_action must not be flagged.')
    emit(rule, 'fp-challenge', 'module-arguments-win', {primary: args(good), 'args': {field: bad}}, 'PASSED', 'Explicit module arguments override conflicting task args.')
    unrelated = 'force' if field not in ('force', 'allow_unauthenticated') else 'install_recommends'
    if short in ('uri', 'get_url'): unrelated = 'return_content' if short == 'uri' else 'force'
    if short in ('yum', 'dnf'): unrelated = 'allow_downgrade'
    secure = args(good); secure[unrelated] = True
    case('fp-challenge', 'unrelated-option', primary, secure, 'PASSED', 'Unrelated true option does not disable this control.', 'handlers')
    case('fp-challenge', 'supported-depth-six', short, args(good), 'PASSED', 'Secure configuration at documented selector nesting boundary.', 'depth6')
    emit(rule, 'fn-challenge', 'args-insecure', {primary: None, 'args': args(bad)}, 'FAILED', 'Insecure task args must still be detected.')
    emit(rule, 'fn-challenge', 'action-string-insecure', {'action': primary + ' ' + free(bad)}, 'FAILED', 'Insecure key=value action arguments must be detected.')
    case('fn-challenge', 'rescue-context', legacy, args(bad), 'FAILED', 'Security property remains applicable in rescue.', 'rescue')
    case('fn-challenge', 'always-context', short, args(bad), 'FAILED', 'Security property remains applicable in always.', 'always')
    emit(rule, 'fn-challenge', 'task-default-insecure', {primary: {k: v for k, v in base.items() if k != field}, 'module_defaults': {primary: {field: bad}}}, 'FAILED', 'Effective insecure task module_defaults must be detected.')
    case('unknown', 'unresolved-option', primary, args('{{ unresolved_setting }}'), 'UNKNOWN', 'Controlling value cannot be resolved.')
    case('unknown', 'invalid-option', primary, args('not-a-url' if url_security else 'not-a-boolean'), 'UNKNOWN', 'Invalid parameter is not evidence of safe/insecure runtime behavior.')
    if url_security:
        case('unknown', 'missing-url', primary, args(None, omit=True), 'UNKNOWN', 'Required URL is missing.')
        case('not-applicable', 'file-scheme', short, args('file:///tmp/moole-synthetic-source'), 'UNKNOWN', 'No network transport; scope probe does not assert module support for file scheme.')
        case('not-applicable', 'unsupported-scheme', primary, args('sftp://service.example.invalid/resource'), 'UNKNOWN', 'Unsupported scheme outside intended transport taxonomy.')
        for label, url, exp in [('mixed-https', 'HtTpS://service.example.invalid/x', 'PASSED'), ('mixed-http', 'HtTp://service.example.invalid/x', 'FAILED'), ('ftp', 'ftp://service.example.invalid/x', 'FAILED'), ('templated-http', 'http://{{ synthetic_host }}/x', 'FAILED')]:
            case('semantic-extra', label, primary, args(url), exp, 'Fixed scheme semantics independent of hostname resolution and letter case.')
        if short == 'uri':
            for label, url in [('ipv4', 'http://127.0.0.1/x'), ('ipv6', 'http://[::1]/x'), ('localhost', 'http://localhost/x')]:
                c = args(url); c.update(use_proxy=False, follow_redirects='none')
                case('not-applicable', 'verified-loopback-' + label, primary, c, 'UNKNOWN', 'No proxy and no redirects establish local-only traffic.')
            c = args('http://127.0.0.1/x'); c['follow_redirects'] = 'all'
            case('semantic-extra', 'loopback-can-redirect', primary, c, 'FAILED', 'Redirects can leave the host; loopback is not enough.')
            c = args('http://localhost/x'); c['unix_socket'] = '/tmp/moole-synthetic.sock'
            case('not-applicable', 'unix-socket', primary, c, 'UNKNOWN', 'Explicit local Unix socket.')
        else:
            c = args('http://127.0.0.1/x'); c['use_proxy'] = False
            case('semantic-extra', 'loopback-get-url', primary, c, 'FAILED', 'get_url cannot disable redirects; local-only exception cannot be proven.')
    else:
        for label, value in [('integer-one', 1), ('integer-zero', 0), ('upper-true', 'TRUE'), ('upper-false', 'FALSE')]:
            enabled = value in (1, 'TRUE'); exp = 'FAILED' if enabled == bad else 'PASSED'
            case('semantic-extra', label, primary, args(value), exp, 'Documented boolean normalization, not arbitrary truthiness.')
        if field == 'validate_certs':
            c = args(False)
            if short in ('yum', 'dnf'):
                c['name'] = 'synthetic-package'
                case('not-applicable', 'repository-package', primary, c, 'UNKNOWN', 'Repository TLS has a different control; no direct HTTPS RPM.')
                c = args(False); c['state'] = 'absent'
                case('not-applicable', 'remove-rpm', primary, c, 'UNKNOWN', 'Removal performs no RPM download.')
                c = args(False); c['name'] = '{{ unresolved_rpm_source }}'
                case('unknown', 'unresolved-package-source', primary, c, 'UNKNOWN', 'Source transport cannot be established.')
            else:
                c['url'] = 'ftp://service.example.invalid/x'
                case('not-applicable', 'non-tls-transfer', primary, c, 'UNKNOWN', 'Certificate verification is not applicable to non-TLS transport.')
                c = args(False); c['url'] = 'http://service.example.invalid/x'
                case('unknown', 'http-may-upgrade', primary, c, 'UNKNOWN', 'A redirect may introduce HTTPS.')
                if short == 'get_url':
                    c = args(False); c.update(url='ftp://service.example.invalid/x', checksum='sha256:https://checksums.example.invalid/x.sha256')
                    case('semantic-extra', 'https-checksum', primary, c, 'FAILED', 'Checksum fetch is itself HTTPS with validation disabled.')
        elif short == 'apt' or field == 'disable_gpg_check':
            c = args(bad); c['state'] = 'absent'
            case('not-applicable', 'removal-only', primary, c, 'UNKNOWN', 'Bypass has no effect on removal-only operation.')
            case('not-applicable', 'cache-only', primary, {field: bad, 'update_cache': True}, 'UNKNOWN', 'No package installation configured.')
            c = args(bad); c['state'] = '{{ package_state }}'
            case('unknown', 'unresolved-operation', primary, c, 'UNKNOWN', 'Operation applicability is unknown.')
        elif filename == 'dnf_sslverify.py':
            c = args(False); c['cacheonly'] = True
            case('not-applicable', 'offline-cache', primary, c, 'UNKNOWN', 'cacheonly prevents repository traffic.')
            c = args(False); c['disablerepo'] = '*'
            case('not-applicable', 'repositories-disabled', primary, c, 'UNKNOWN', 'All repositories disabled with none enabled.')
            c = args(False); c['disablerepo'] = '{{ unresolved_repositories }}'
            case('unknown', 'unresolved-repositories', primary, c, 'UNKNOWN', 'Cannot establish repository communication.')
        else:
            case('unknown', 'invalid-collection-value', primary, args([]), 'UNKNOWN', 'A collection is not a supported boolean.')
        if short == 'apt':
            flag = '--force-yes' if field == 'force' else '--allow-unauthenticated'
            for label, cmd, exp in [('command-install', 'apt-get install synthetic-package ' + flag, 'FAILED'), ('shell-upgrade', 'sudo -E apt-get ' + flag + ' upgrade', 'FAILED'), ('command-argv', ['apt-get', 'install', 'synthetic-package', flag], 'FAILED'), ('safe-install', 'apt-get install synthetic-package', 'PASSED')]:
                c = {'argv': cmd} if isinstance(cmd, list) else cmd
                emit(rule, 'semantic-extra', label, task('ansible.builtin.shell' if label == 'shell-upgrade' else 'ansible.builtin.command', c), exp, 'Recognized apt command semantics; never executed.')
        if short == 'dnf':
            for mod in ['dnf5', 'ansible.builtin.dnf5', 'ansible.legacy.dnf5']:
                case('semantic-extra', mod.replace('.', '-'), mod, args(bad), 'FAILED', 'Supported dnf5 module variant.')
            if field == 'disable_gpg_check': case('semantic-extra', 'yum-signature', 'ansible.builtin.yum', args(True), 'FAILED', 'Documented yum compatibility scope.')
        if rule.get('_DEFAULTS_OPTION'):
            for ctx in ['play', 'block']:
                def owner(t, ctx=ctx):
                    name = t['name']; child = {'name': 'Synthetic child', primary: copy.deepcopy(base)}
                    return [{'name': name, 'hosts': 'synthetic_hosts', 'gather_facts': False, 'module_defaults': {primary: {field: bad}}, 'tasks': [child]}] if ctx == 'play' else [{'name': name, 'module_defaults': {primary: {field: bad}}, 'block': [child]}]
                emit(rule, 'semantic-extra', ctx + '-module-defaults', task(primary, args(bad)), 'FAILED', 'Documented insecure declaration on owning play/block.', extras=owner)
    emit(rule, 'not-applicable', 'unrelated-module', {'ansible.builtin.debug': {'msg': 'synthetic unrelated module'}}, 'NOT_SELECTED', 'Unrelated module must not execute this rule.', applicability='OUT_OF_SCOPE')
    emit(rule, 'selector-boundary', 'beyond-depth-seven', task(primary, args(bad)), 'NOT_SELECTED', 'Outside documented selector nesting boundary, not in-scope FN.', 'depth7', applicability='OUTSIDE_SELECTOR_BOUNDARY')
    case('suppressed', 'inline-exception', primary, args(bad), 'SKIPPED', 'Supported inline suppression explicitly accepts the synthetic exception.')

def ec2(rule):
    fq, short = 'amazon.aws.ec2_instance', 'ec2_instance'
    base = {'image_id': 'ami-00000000000000000', 'instance_type': 't3.micro', 'state': 'present'}
    def conf(value, shape='network'):
        data = copy.deepcopy(base)
        if shape == 'network': data['network'] = {'assign_public_ip': value}
        elif shape == 'interfaces': data['network_interfaces'] = [{'device_index': 0, 'assign_public_ip': value}]
        else: data.update(network={'assign_public_ip': False}, network_interfaces=[{'device_index': 0, 'assign_public_ip': value}])
        return data
    for group, value, expected in [('tp-target', True, 'FAILED'), ('tn-target', False, 'PASSED')]:
        variants = [('short-network', short, conf(value), 'standalone'), ('fq-interfaces', fq, conf(value, 'interfaces'), 'tasks'), ('dual-shape', fq, conf(value, 'both'), 'pre_tasks'), ('string-boolean', short, conf('yes' if value else 'no'), 'post_tasks'), ('numeric-boolean', fq, conf(1 if value else 0), 'handlers')]
        for label, mod, c, ctx in variants:
            emit(rule, group, label, task(mod, c), expected, 'Explicit assignment; public-IP allocation does not establish internet reachability.', ctx)
    for label, content, ctx in [
        ('action-map', {'action': {'module': fq, **conf(False)}}, 'standalone'),
        ('local-action-map', {'local_action': {'module': short, **conf(False)}}, 'tasks'),
        ('all-interfaces-private', task(fq, {**base, 'network_interfaces': [{'device_index': 0, 'assign_public_ip': False}, {'device_index': 1, 'assign_public_ip': 'off'}]}), 'rescue'),
        ('launch-template-private', task(fq, {'launch_template': {'id': 'lt-00000000000000000'}, 'network': {'assign_public_ip': False}}), 'always'),
        ('depth-six', task(short, conf(False)), 'depth6')]:
        emit(rule, 'fp-challenge', label, content, 'PASSED', 'Explicit private assignment in supported shape/context must not fail.', ctx)
    for label, content, ctx in [
        ('action-public', {'action': {'module': fq, **conf(True)}}, 'standalone'),
        ('local-action-public', {'local_action': {'module': short, **conf(True)}}, 'tasks'),
        ('second-interface-public', task(fq, {**base, 'network_interfaces': [{'device_index': 0, 'assign_public_ip': False}, {'device_index': 1, 'assign_public_ip': True}]}), 'always'),
        ('args-public', {fq: None, 'args': conf(True)}, 'standalone'),
        ('public-and-unresolved', task(short, {**base, 'network_interfaces': [{'device_index': 0, 'assign_public_ip': '{{ unresolved_ip }}'}, {'device_index': 1, 'assign_public_ip': True}]}), 'rescue')]:
        emit(rule, 'fn-challenge', label, content, 'FAILED', 'An explicit public assignment must not disappear through argument/interface context.', ctx)
    for label, c in [('omitted', base), ('unresolved', conf('{{ public_ip }}')), ('malformed-network', {**base, 'network': 'invalid-network-shape'}), ('inherited-interface', {**base, 'network_interfaces': [{'id': 'eni-00000000000000000'}]})]:
        emit(rule, 'unknown', label, task(fq, c), 'UNKNOWN', 'Subnet, inherited, malformed or unresolved evidence cannot establish assignment.')
    emit(rule, 'not-applicable', 'existing-instance', task(fq, {'instance_ids': ['i-00000000000000000'], 'network': {'assign_public_ip': True}}), 'UNKNOWN', 'No creation source: targets existing instances.')
    emit(rule, 'not-applicable', 'terminate', task(fq, {**conf(True), 'state': 'terminated'}), 'UNKNOWN', 'Termination does not allocate a public IP.')
    emit(rule, 'not-applicable', 'different-collection', task('synthetic.aws.ec2_instance', conf(True)), 'NOT_SELECTED', 'Similar name in unsupported collection is not equivalent.', applicability='OUT_OF_SCOPE')
    emit(rule, 'selector-boundary', 'beyond-depth-seven', task(fq, conf(True)), 'NOT_SELECTED', 'Documented selector boundary.', 'depth7', applicability='OUTSIDE_SELECTOR_BOUNDARY')
    emit(rule, 'suppressed', 'approved-public-instance', task(fq, conf(True)), 'SKIPPED', 'Explicit workload exception; no assertion of reachability.')

def blocks(rule):
    def change(mod='ansible.builtin.file'):
        if mod.endswith('file'): return {'name': 'Synthetic change', mod: {'path': '/tmp/moole-synthetic-state', 'state': 'touch'}}
        if mod.endswith('copy'): return {'name': 'Synthetic change', mod: {'dest': '/tmp/moole-synthetic-state', 'content': 'synthetic'}}
        return {'name': 'Synthetic change', mod: {'name': 'synthetic-service', 'state': 'started'}}
    cleanup = {'name': 'Synthetic cleanup', 'ansible.builtin.file': {'path': '/tmp/moole-synthetic-state', 'state': 'absent'}}
    debug = {'name': 'Synthetic debug only', 'ansible.builtin.debug': {'msg': 'synthetic'}}
    for label, mod, ctx in [('file', 'ansible.builtin.file', 'standalone'), ('copy', 'ansible.builtin.copy', 'tasks'), ('service', 'ansible.builtin.service', 'pre_tasks'), ('legacy-file', 'ansible.legacy.file', 'post_tasks'), ('short-file', 'file', 'handlers')]:
        emit(rule, 'tp-target', label, {'block': [change(mod)]}, 'FAILED', 'State-changing outer block without recovery is an advisory, not proven vulnerability.', ctx)
    for label, section, mod, ctx in [('rescue-file', 'rescue', 'ansible.builtin.file', 'standalone'), ('always-copy', 'always', 'ansible.builtin.copy', 'tasks'), ('rescue-service', 'rescue', 'ansible.builtin.service', 'pre_tasks'), ('always-legacy', 'always', 'ansible.legacy.file', 'post_tasks'), ('always-handler', 'always', 'file', 'handlers')]:
        emit(rule, 'tn-target', label, {'block': [change(mod)], section: [cleanup]}, 'PASSED', 'Meaningful cleanup/recovery exists for a state-changing block.', ctx)
    for label, content, ctx in [
        ('nested-rescue', {'block': [change()], 'rescue': [{'name': 'Nested recovery', 'block': [cleanup]}]}, 'standalone'),
        ('nested-always', {'block': [change()], 'always': [{'name': 'Nested cleanup', 'block': [cleanup]}]}, 'tasks'),
        ('debug-and-cleanup', {'block': [change()], 'rescue': [debug, cleanup]}, 'rescue'),
        ('action-cleanup', {'block': [change()], 'always': [{'name': 'Action cleanup', 'action': {'module': 'ansible.builtin.file', 'path': '/tmp/moole-synthetic-state', 'state': 'absent'}}]}, 'always'),
        ('inner-and-outer-recovery', {'block': [{'name': 'Inner change', 'block': [change()], 'rescue': [cleanup]}], 'always': [cleanup]}, 'standalone')]:
        emit(rule, 'fp-challenge', label, content, 'PASSED', 'Meaningful recovery remains through nesting or action forms.', ctx)
    for label, content, ctx in [
        ('debug-rescue', {'block': [change()], 'rescue': [debug]}, 'standalone'),
        ('debug-always', {'block': [change()], 'always': [debug]}, 'tasks'),
        ('nested-unrecovered', {'block': [{'name': 'Inner block', 'block': [change()]}]}, 'pre_tasks'),
        ('action-change', {'block': [{'name': 'Action change', 'action': {'module': 'ansible.builtin.copy', 'dest': '/tmp/moole-synthetic-state', 'content': 'synthetic'}}]}, 'rescue'),
        ('always-change', {'block': [change('ansible.builtin.service')]}, 'always')]:
        emit(rule, 'fn-challenge', label, content, 'FAILED', 'State change remains; debug output alone is not recovery.', ctx)
    for label, content in [('include-tasks', {'block': [{'name': 'Unknown tasks', 'ansible.builtin.include_tasks': 'not-loaded.yml'}]}), ('include-role', {'block': [{'name': 'Unknown role', 'ansible.builtin.include_role': {'name': 'synthetic_unknown'}}]}), ('unresolved-ignore', {'block': [change()], 'ignore_errors': '{{ ignore_failure }}'}), ('unresolved-action', {'block': [{'name': 'Unknown module', 'action': '{{ synthetic_module }}'}]})]:
        emit(rule, 'unknown', label, content, 'UNKNOWN', 'Effects or error handling cannot be established statically.')
    emit(rule, 'not-applicable', 'read-only', {'block': [{'name': 'Inspect state', 'ansible.builtin.stat': {'path': '/tmp/moole-synthetic-state'}}]}, 'UNKNOWN', 'Read-only failure leaves no state to recover.')
    emit(rule, 'not-applicable', 'ignored-failure', {'block': [change()], 'ignore_errors': True}, 'UNKNOWN', 'Documented deliberate error-handling exception.')
    emit(rule, 'not-applicable', 'plain-task', change(), 'NOT_SELECTED', 'Standalone task is not a block.', applicability='OUT_OF_SCOPE')
    emit(rule, 'suppressed', 'stop-and-rerun', {'block': [change()]}, 'SKIPPED', 'Explicitly accepts stopping and rerunning.')
    emit(rule, 'not-applicable', 'inherited-recovery', {'block': [change()]}, 'NOT_SELECTED', 'Inner block inherits parent recovery and is not independently selected.', extras=lambda t: [{'name': 'Recovered outer block', 'block': [t], 'rescue': [cleanup]}], applicability='INHERITS_RECOVERY')
    def beyond(t):
        for level in range(8): t = {'name': 'Recovery wrapper ' + str(level), 'block': [debug], 'rescue': [t]}
        return [t]
    emit(rule, 'selector-boundary', 'beyond-recovery-depth', {'block': [change()]}, 'NOT_SELECTED', 'Outside documented recovery nesting boundary.', extras=beyond, applicability='OUTSIDE_SELECTOR_BOUNDARY')

def role_regressions(rule):
    prefix = 'roles/synthetic_role/'
    def reg(label, expected, defaults=None, role_vars=None, url='{{ download_url }}', ext='yml', extras=None, raw_defaults=None, raw_vars=None, raw_text=None):
        files = {prefix + 'defaults/main.' + ext: raw_defaults if raw_defaults is not None else json.dumps(defaults or {}) if ext == 'json' else dump(defaults or {})}
        if role_vars is not None or raw_vars is not None: files[prefix + 'vars/main.yml'] = raw_vars if raw_vars is not None else dump(role_vars)
        emit(rule, 'role-variable', label, task('ansible.builtin.get_url', {'url': url, 'dest': '/tmp/moole-synthetic-artifact'}), expected,
             'Role-local static variable semantics; excludes inventory, extra vars, role invocation parameters and runtime facts.', extras=extras, role_files=files, raw_text=raw_text)
    for ext in ('yml', 'yaml', 'json'):
        for scheme, exp in [('https', 'PASSED'), ('http', 'FAILED'), ('ftp', 'FAILED')]:
            reg(ext + '-' + scheme, exp, {'download_url': scheme + '://service.example.invalid/x'}, ext=ext)
    reg('role-vars-insecure', 'FAILED', {'download_url': 'https://service.example.invalid/x'}, {'download_url': 'http://service.example.invalid/x'})
    reg('role-vars-secure', 'PASSED', {'download_url': 'http://service.example.invalid/x'}, {'download_url': 'https://service.example.invalid/x'})
    reg('block-overrides-role', 'PASSED', {'download_url': 'http://service.example.invalid/x'}, {'download_url': 'ftp://service.example.invalid/x'}, extras=lambda t: [{'name': 'Block scope', 'vars': {'download_url': 'https://service.example.invalid/x'}, 'block': [t]}])
    reg('task-overrides-block', 'FAILED', {'download_url': 'https://service.example.invalid/x'}, extras=lambda t: [{'name': 'Block scope', 'vars': {'download_url': 'https://service.example.invalid/x'}, 'block': [{**t, 'vars': {'download_url': 'http://service.example.invalid/x'}}]}])
    reg('sibling-isolation', 'PASSED', {'download_url': 'https://service.example.invalid/x'}, extras=lambda t: [{'name': 'Separate block', 'vars': {'download_url': 'http://service.example.invalid/x'}, 'block': [{'name': 'Read-only', 'ansible.builtin.debug': {'msg': 'synthetic'}}]}, t])
    reg('chained', 'PASSED', {'download_url': '{{ intermediate }}', 'intermediate': '{{ origin }}', 'origin': 'https://service.example.invalid/x'})
    reg('dotted', 'FAILED', {'download_url': '{{ endpoints.download }}', 'endpoints': {'download': 'http://service.example.invalid/x'}})
    reg('interpolation', 'PASSED', {'download_url': '{{ origin }}/{{ artifact }}', 'origin': 'https://service.example.invalid', 'artifact': 'synthetic.iso'})
    reg('missing', 'UNKNOWN')
    reg('cycle', 'UNKNOWN', {'download_url': '{{ cycle }}', 'cycle': '{{ download_url }}'})
    reg('malformed-defaults', 'UNKNOWN', raw_defaults='download_url: [unterminated\n')
    reg('encrypted-defaults', 'UNKNOWN', raw_defaults='download_url: !vault |\n  SYNTHETIC_NOT_A_REAL_SECRET\n')
    reg('malformed-role-vars', 'UNKNOWN', {'download_url': 'https://service.example.invalid/x'}, raw_vars='download_url: [unterminated\n')
    reg('encrypted-role-vars', 'UNKNOWN', {'download_url': 'https://service.example.invalid/x'}, raw_vars='download_url: !vault |\n  SYNTHETIC_NOT_A_REAL_SECRET\n')
    reg('unsupported-lookup', 'UNKNOWN', {'download_url': "{{ lookup('env', 'SYNTHETIC_NEVER_EXECUTE') }}"})
    reg('unsupported-filter', 'UNKNOWN', {'download_url': "{{ origin | default('http://service.example.invalid') }}"})
    def aliases(cid):
        return '- name: First scope\n  vars:\n    download_url: http://service.example.invalid/x\n  block:\n    - &shared_task\n      name: ' + cid + '\n      ansible.builtin.get_url:\n        url: "{{ download_url }}"\n        dest: /tmp/moole-synthetic-artifact\n- name: Second scope\n  vars:\n    download_url: https://service.example.invalid/x\n  block:\n    - *shared_task\n'
    reg('alias-conflicting-scopes', 'UNKNOWN', {'download_url': 'https://service.example.invalid/x'}, raw_text=aliases)
    reg('isolated-role-one', 'FAILED', {'download_url': 'http://service.example.invalid/x'})
    reg('isolated-role-two', 'UNKNOWN')

def main():
    allowed = {'uri_https_only.py', 'get_url_https_only.py', 'uri_validate_certs.py', 'get_url_validate_certs.py', 'yum_validate_certs.py', 'yum_sslverify.py', 'apt_force.py', 'apt_allow_unauthenticated.py', 'dnf_disable_gpg_check.py', 'dnf_sslverify.py', 'dnf_validate_certs.py', 'block_error_handling.py', 'ec2_instance_public_ip.py'}
    for path in sorted(RULES.rglob('*.py')):
        if path.name == '__init__.py': continue
        if path.name not in allowed: raise RuntimeError('New implementation requires independent scenario design: ' + str(path))
        rule = metadata(path); CATALOG.append(rule)
        if path.name == 'block_error_handling.py': blocks(rule)
        elif path.name == 'ec2_instance_public_ip.py': ec2(rule)
        else: generic(rule)
        if path.name == 'get_url_https_only.py': role_regressions(rule)
    assert len({r['rule_id'] for r in CATALOG}) == len(CATALOG)
    assert len({c['case_id'] for c in CASES}) == len(CASES)
    groups = Counter((c['rule_id'], c['test_group']) for c in CASES)
    for rule in CATALOG:
        for group in ('tp-target', 'tn-target', 'fp-challenge', 'fn-challenge'): assert groups[(rule['rule_id'], group)] >= 5
    write(ROOT / 'expected-results.json', json.dumps(CASES, indent=2) + '\n')
    write(ROOT / 'reports/rule-analysis.json', json.dumps(CATALOG, indent=2) + '\n')
    write(ROOT / 'parser-fixtures/broken.yml', '- name: Deliberately malformed parser fixture\n  ansible.builtin.debug: [unterminated\n')
    print(json.dumps({'rules': len(CATALOG), 'cases': len(CASES), 'groups': dict(Counter(c['test_group'] for c in CASES))}))

if __name__ == '__main__': main()
