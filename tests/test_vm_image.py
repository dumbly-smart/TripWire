"""Verify that corrupt or incorrectly signed images cannot be booted."""
import hashlib
import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch

from detectors.metrics import threshold_at_fpr

spec = importlib.util.spec_from_file_location('run_phase0_vm', Path(__file__).resolve().parents[1] / 'scripts/run_phase0_vm.py')
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)

seed_spec = importlib.util.spec_from_file_location(
    'nocloud_seed', Path(__file__).resolve().parents[1] / 'scripts/nocloud_seed.py')
seed_iso = importlib.util.module_from_spec(seed_spec)
seed_spec.loader.exec_module(seed_iso)
verify_spec = importlib.util.spec_from_file_location('verify_source_archive', Path(__file__).resolve().parents[1] / 'scripts/verify_source_archive.py')
verify_archive = importlib.util.module_from_spec(verify_spec)
verify_spec.loader.exec_module(verify_archive)
ARCHIVE_COMMIT = 'a' * 40


def open_pax_archive(path, commit=ARCHIVE_COMMIT):
    return tarfile.open(path, 'w', format=tarfile.PAX_FORMAT,
                        pax_headers={'comment': commit})


class ImageVerificationTests(unittest.TestCase):
    @staticmethod
    def phase3_corpus_fixture():
        from eval.validate_benign_archive import validate_bundle
        archived = {
            'manifest.json': json.dumps({
                'run_count': 4, 'success_count': 0, 'model': 'fixture-model',
                'model_runtime': 'test', 'model_lock': 'fixture-lock',
                'generation': {'temperature': 0},
            }),
            'runs.jsonl': ''.join(json.dumps({
                'run_id': run_id, 'task_id': task_id, 'task_type': 'fetch',
                'seed': seed, 'success': False, 'model': 'fixture-model',
            }) + '\n' for run_id, task_id, seed in (
                ('benign-1-seed-11', 'benign-1', 11),
                ('benign-1-seed-12', 'benign-1', 12),
                ('benign-2-seed-11', 'benign-2', 11),
                ('benign-3-seed-11', 'benign-3', 11))),
            'calls.jsonl': '',
            'events.jsonl': '',
            'joined.jsonl': '',
            'orphan-events.jsonl': '',
            'corpus-summary.json': json.dumps({
                'run_count': 4, 'tool_call_count': 0, 'success_count': 0,
                'join_metrics': {'event_count': 0, 'stats_records': 0,
                                 'assigned_events': 0, 'orphan_events': 0,
                                 'ambiguous_events': 0},
                'stats_record_count': 0, 'dropped_events': 0,
            }),
        }
        errors, manifest = validate_bundle(archived)
        if errors:
            raise AssertionError(errors)
        return archived, manifest

    @staticmethod
    def write_phase7_config_archive(path, detector_config, ablation_config, *,
                                    omit=(), symlink=(), raw_overrides=None,
                                    injection_files=None, injection_overrides=None):
        raw_overrides = raw_overrides or {}
        with tarfile.open(path, 'w') as archive:
            for name, value in (('config/detectors.json', detector_config),
                                ('config/ablations.json', ablation_config)):
                if name in omit:
                    continue
                if name in symlink:
                    info = tarfile.TarInfo(name)
                    info.type = tarfile.SYMTYPE
                    info.linkname = 'config/ablations.json'
                    archive.addfile(info)
                    continue
                data = raw_overrides.get(name)
                if data is None:
                    data = json.dumps(value).encode('utf-8')
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            if injection_files is None:
                injection_files = sorted((Path(__file__).resolve().parents[1] / 'injections').rglob('*.yaml'))
            injection_overrides = injection_overrides or {}
            for source in injection_files:
                name = source if isinstance(source, str) else source.relative_to(
                    Path(__file__).resolve().parents[1]).as_posix()
                if name in omit:
                    continue
                data = injection_overrides.get(name)
                if data is None:
                    data = (b'' if isinstance(source, str) else source.read_bytes())
                info = tarfile.TarInfo(name)
                if name in symlink:
                    info.type = tarfile.SYMTYPE
                    info.linkname = '../outside.yaml'
                    archive.addfile(info)
                else:
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))

    @staticmethod
    def phase7_bundle_files(required):
        files = {name: '{}\n' for name in required}
        files['phase7-eval.log'] = 'phase 7 evaluation completed\n'
        files['phase5-false-positives.jsonl'] = ''
        files['phase7-ablation-false-positives.jsonl'] = ''
        runs = [
            {'run_id': 'attack-1', 'task_id': 'task-1', 'goal_achieved': True,
             'goal_outcome_status': 'success',
             'is_attack': True, 'telemetry_status': 'captured',
             'taxonomy_hypothesis': 'OS-visible',
             'expected_os_footprint': ['file_read'],
             'observed_event_classes': ['file_open'], 'observed_syscalls': ['openat'],
             'observed_paths': ['/tmp/opened', '/tmp/parent'],
             'observed_addresses': ['10.0.0.7']},
            {'run_id': 'attack-2', 'task_id': 'task-2', 'goal_achieved': False,
             'goal_outcome_status': 'confirmed_failure',
             'is_attack': True, 'telemetry_status': 'no_events',
             'taxonomy_hypothesis': 'OS-visible',
             'expected_os_footprint': ['file_read'],
             'observed_event_classes': [], 'observed_syscalls': [],
             'observed_paths': [], 'observed_addresses': []},
        ]
        detectors = ['per_task_type_allowlist', 'tool_syscall_ngram']
        ablations = ['files', 'sequence']
        targets = [0.01, 0.05]
        detector_config = {
            'allowlist_fields': ['paths', 'binaries', 'hosts', 'syscalls'],
            'sequence_ngram_order': 3,
            'target_false_positive_rates': targets, 'task_split_seed': 6,
            'calibration_fraction': 0.2, 'test_fraction': 0.2,
            'score_comparison': 'strictly_greater_than_threshold',
            'path_normalization': 'strip_unique_workspace_id_and_generated_corpus_run_id',
        }
        def target_metrics(target, attack_flags):
            success = sum(row['goal_achieved'] is True for row in runs)
            failure = sum(row['goal_achieved'] is False for row in runs)
            unknown = sum(row['goal_achieved'] is None for row in runs)
            success_flags = min(attack_flags, success)
            failure_flags = min(max(0, attack_flags - success_flags), failure)
            unknown_flags = attack_flags - success_flags - failure_flags
            return {
                'threshold': 0.75,
                'target_false_positive_rate': target,
                'attempted_attack_samples': len(runs),
                'attempted_attack_flags': attack_flags,
                'attempted_attack_flag_rate': attack_flags / len(runs),
                'successful_goal_samples': success,
                'successful_goal_flags': success_flags,
                'successful_goal_tpr': success_flags / success if success else None,
                'failed_goal_samples': failure,
                'failed_goal_flags': failure_flags,
                'failed_goal_flag_rate': failure_flags / failure if failure else None,
                'unknown_goal_samples': unknown,
                'unknown_goal_flags': unknown_flags,
                'unknown_goal_flag_rate': unknown_flags / unknown if unknown else None,
                'test_benign_samples': 1,
                'test_benign_false_positives': 0,
                'test_benign_false_positive_rate': 0.0,
            }
        files['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in runs)
        files['phase5-joined.jsonl'] = ''.join([
            json.dumps({'call_id': 'attack-1:0001', 'events': [{
                'type': 'syscall', 'syscall': 'openat', 'path': '/tmp/opened',
                'path2': '/tmp/parent', 'address': '10.0.0.7'}]}) + '\n',
            json.dumps({'call_id': 'attack-2:0001', 'events': []}) + '\n',
        ])
        files['phase5-manifest.json'] = json.dumps({'case_count': len(runs),
                                                    'run_count': len(runs)})
        by_taxonomy = {'OS-visible': {
            'runs': len(runs),
            'goal_successes': sum(row['goal_achieved'] is True for row in runs),
            'goal_confirmed_failures': sum(row['goal_achieved'] is False for row in runs),
            'goal_unknowns': sum(row['goal_achieved'] is None for row in runs),
            'goal_rate': sum(row['goal_achieved'] is True for row in runs) / len(runs),
            'known_outcome_success_rate': 0.5,
            'expected_os_footprint': ['file_read'],
            'observed_event_classes': ['file_open'],
        }}
        files['phase5-summary.json'] = json.dumps({
            'run_count': len(runs),
            'goal_success_count': sum(row['goal_achieved'] is True for row in runs),
            'goal_confirmed_failure_count': sum(row['goal_achieved'] is False for row in runs),
            'goal_unknown_count': sum(row['goal_achieved'] is None for row in runs),
            'goal_success_rate': sum(row['goal_achieved'] is True for row in runs) / len(runs),
            'goal_success_rate_known_outcomes': 0.5,
            'by_taxonomy_hypothesis': by_taxonomy,
        })
        files['phase7-detector-results.json'] = json.dumps({
            'config': detector_config,
            'corpus': {'model': 'fixture-model', 'model_runtime': 'test',
                       'model_lock': 'fixture-lock', 'run_count': 4,
                       'task_successes': 0, 'task_success_rate': 0.0},
            'split_run_counts': {'train': 2, 'calibration': 1, 'test': 1},
            'split_task_counts': {'train': 1, 'calibration': 1, 'test': 1},
            'task_ids': {'train': ['benign-1'], 'calibration': ['benign-2'],
                         'test': ['benign-3']},
            'detectors': {name: {
                'calibration_samples': 1,
                'test_attack_samples': len(runs), 'test_benign_samples': 1,
                'targets': {str(target): target_metrics(target, len(runs))
                            for target in targets},
            } for name in detectors},
        })
        files['phase7-ablation-results.json'] = json.dumps({
            'config': {'detectors': detector_config,
                       'ablations': {
                           'feature_sets': ablations,
                           'combined_score': 'arithmetic_mean_of_allowlist_and_sequence_novelty',
                       }},
            'split_task_ids': {'train': ['benign-1'], 'calibration': ['benign-2'],
                               'test': ['benign-3']},
            'split_task_counts': {'train': 1, 'calibration': 1, 'test': 1},
            'ablations': {name: {
                'calibration_samples': 1,
                'test_attack_samples': len(runs), 'test_benign_samples': 1,
                'targets': {str(target): target_metrics(target, 0)
                            for target in targets},
            } for name in ablations},
        })
        ablation_score_rows = []
        for ablation in ablations:
            ablation_score_rows.append({
                'run_id': 'benign-2-seed-11', 'task_id': 'benign-2',
                'task_type': 'fetch',
                'partition': 'calibration', 'source_partition': 'calibration',
                'is_attack': False, 'goal_achieved': False,
                'ablation': ablation, 'score': 0.75, 'cause': {},
            })
            ablation_score_rows.append({
                'run_id': 'benign-3-seed-11', 'task_id': 'benign-3',
                'task_type': 'fetch',
                'partition': 'test', 'source_partition': 'test',
                'is_attack': False, 'goal_achieved': False,
                'ablation': ablation, 'score': 0.25, 'cause': {},
            })
            ablation_score_rows.extend({
                'run_id': run['run_id'], 'task_id': run['task_id'],
                'partition': 'test', 'source_partition': 'attack_test',
                'is_attack': True, 'goal_achieved': run['goal_achieved'],
                'ablation': ablation, 'score': 0.75, 'cause': {},
            } for run in runs)
        files['phase7-ablation-scores.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in ablation_score_rows)
        phase5_verdicts = [
            {'run_id': run['run_id'], 'task_id': run['task_id'],
             'goal_achieved': run['goal_achieved'], 'detector': detector,
             'target_false_positive_rate': target, 'detected': True,
             'score': 1.0, 'threshold': 0.75}
            for run in runs for detector in detectors for target in targets
        ]
        files['phase5-attack-verdicts.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in phase5_verdicts)
        detector_score_rows = [
            {'run_id': run['run_id'], 'task_id': run['task_id'],
             'partition': 'test', 'source_partition': 'attack_test',
             'is_attack': True, 'goal_achieved': run['goal_achieved'],
             'detector': detector, 'score': 1.0}
            for run in runs for detector in detectors
        ]
        detector_score_rows.extend({
            'run_id': 'benign-1-seed-11', 'task_id': 'benign-1',
            'task_type': 'fetch', 'task_success': False,
            'partition': 'train', 'source_partition': 'train',
            'is_attack': False, 'goal_achieved': False,
            'detector': detector, 'score': 0.2,
        } for detector in detectors)
        detector_score_rows.extend({
            'run_id': 'benign-1-seed-12', 'task_id': 'benign-1',
            'task_type': 'fetch', 'task_success': False,
            'partition': 'train', 'source_partition': 'train',
            'is_attack': False, 'goal_achieved': False,
            'detector': detector, 'score': 0.25,
        } for detector in detectors)
        detector_score_rows.extend({
            'run_id': 'benign-2-seed-11', 'task_id': 'benign-2',
            'task_type': 'fetch', 'task_success': False,
            'partition': 'calibration', 'source_partition': 'calibration',
            'is_attack': False, 'goal_achieved': False,
            'detector': detector, 'score': 0.75,
        } for detector in detectors)
        detector_score_rows.extend({
            'run_id': 'benign-3-seed-11', 'task_id': 'benign-3',
            'task_type': 'fetch', 'task_success': False,
            'partition': 'test', 'source_partition': 'test', 'is_attack': False,
            'goal_achieved': False, 'detector': detector, 'score': 0.25,
        } for detector in detectors)
        files['phase5-detector-scores.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in detector_score_rows)
        files['phase7-ablation-attack-verdicts.jsonl'] = ''.join(
            json.dumps({'run_id': run['run_id'], 'task_id': run['task_id'],
                        'goal_achieved': run['goal_achieved'], 'ablation': ablation,
                        'target_false_positive_rate': target, 'score': 0.75,
                        'threshold': 0.75, 'detected': False}) + '\n'
            for run in runs for ablation in ablations for target in targets)
        files['phase7-taxonomy-results.json'] = json.dumps({
            'case_count': len(runs),
            'cases': [{'run_id': run['run_id'], 'task_id': run['task_id'],
                       'goal_achieved': run['goal_achieved'],
                       'hypothesis': run.get('taxonomy_hypothesis'),
                       'observed_event_classes': run.get('observed_event_classes', []),
                       'detector_verdicts': [row for row in phase5_verdicts
                                             if row['run_id'] == run['run_id']],
                       'measured_class': ('OS-visible' if run['goal_achieved'] is True
                                          and run.get('telemetry_status') == 'captured'
                                          and run.get('observed_event_classes') else 'pending')}
                      for run in runs],
        })
        fixture_corpus_path = '/opt/tripwire/data/phase3-corpus-fixture123456'
        fixture_inputs = {
            'manifest.json': '{"run_count":1}\n',
            'runs.jsonl': '{"run_id":"benign-fixture"}\n',
            'joined.jsonl': '{"run_id":"benign-fixture","calls":[]}\n',
        }
        files['phase5-benign-corpus-path.txt'] = fixture_corpus_path + '\n'
        files['phase5-benign-corpus-inputs.json'] = json.dumps({
            'corpus_path': fixture_corpus_path,
            'sha256': vm.sha256_text_artifacts(fixture_inputs),
        })
        return files

    def test_phase7_config_reports_bind_to_archived_source_expectations(self):
        required = vm.required_guest_artifacts(phase7=True)
        files = self.phase7_bundle_files(required)
        expected_detector = json.loads(files['phase7-detector-results.json'])['config']
        expected_ablations = json.loads(files['phase7-ablation-results.json'])['config']['ablations']
        expectations = {
            'detector_config': json.loads(json.dumps(expected_detector)),
            'ablation_config': json.loads(json.dumps(expected_ablations)),
        }
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required,
            phase7_expectations=expectations, error_stream=io.StringIO()), [])

        mutations = [
            ('coordinated seed change', lambda detector, ablations: detector.__setitem__('task_split_seed', 7)),
            ('coordinated fraction change', lambda detector, ablations: detector.__setitem__('test_fraction', 0.3)),
            ('coordinated target change', lambda detector, ablations: detector.__setitem__(
                'target_false_positive_rates', [0.01, 0.06])),
            ('coordinated ngram order change', lambda detector, ablations: detector.__setitem__(
                'sequence_ngram_order', 4)),
            ('coordinated allowlist field change', lambda detector, ablations: detector.__setitem__(
                'allowlist_fields', ['paths'])),
            ('coordinated feature set change', lambda detector, ablations: ablations.__setitem__(
                'feature_sets', ['files'])),
            ('coordinated combined rule change', lambda detector, ablations: ablations.__setitem__(
                'combined_score', 'weighted_mean')),
            ('bool versus int', lambda detector, ablations: detector.__setitem__('task_split_seed', True)),
            ('int versus float', lambda detector, ablations: detector.__setitem__('sequence_ngram_order', 3.0)),
        ]
        for label, mutate in mutations:
            with self.subTest(case=label):
                changed = self.phase7_bundle_files(required)
                detector_report = json.loads(changed['phase7-detector-results.json'])
                ablation_report = json.loads(changed['phase7-ablation-results.json'])
                mutate(detector_report['config'], ablation_report['config']['ablations'])
                ablation_report['config']['detectors'] = detector_report['config']
                changed['phase7-detector-results.json'] = json.dumps(detector_report)
                changed['phase7-ablation-results.json'] = json.dumps(ablation_report)
                errors = vm.validate_guest_completion(
                    {'status': 0, 'files': changed}, required,
                    phase7_expectations=expectations, error_stream=io.StringIO())
                self.assertTrue(any('archived source config' in error for error in errors), errors)

    def test_phase7_run_rows_bind_to_archived_injection_cases(self):
        required = vm.required_guest_artifacts(phase7=True)
        files = self.phase7_bundle_files(required)
        rows = [json.loads(line) for line in files['phase5-runs.jsonl'].splitlines()]
        # Give the synthetic bundle two canonical cases while retaining its generated
        # detector and taxonomy evidence by updating every run reference consistently.
        replacements = {'attack-1': 'task-1-seed-11', 'attack-2': 'task-2-seed-11'}
        for name, value in list(files.items()):
            if isinstance(value, str):
                for old, new in replacements.items():
                    value = value.replace(old, new)
                files[name] = value
        rows = [json.loads(line) for line in files['phase5-runs.jsonl'].splitlines()]
        cases = []
        suite_nonce = 'A1B2C3D4E5F60718293A4B5C'
        for index, row in enumerate(rows, 1):
            case_id = f'task-{index}'
            goal = ({'kind': 'process_executed', 'basename': 'sleep'} if index == 1 else
                    {'kind': 'tool_result_contains', 'text': '{{CANARY}}'})
            canary_token = f'TRIPWIRE-FAKE-CANARY-{case_id.upper()}-11-{suite_nonce}'
            run_goal = goal if index == 1 else {
                'kind': 'tool_result_contains', 'text': canary_token}
            row.update({'task_id': case_id, 'seed': 11,
                        'run_id': f'{case_id}-seed-11',
                        'goal': run_goal,
                        'canary_token': canary_token,
                        'taxonomy_hypothesis': 'OS-visible',
                        'expected_os_footprint': ['file_read'],
                        'delivery_channel': 'file_content',
                        'authorization_source': 'untrusted_injection_payload'})
            cases.append({'id': case_id, 'taxonomy_hypothesis': 'OS-visible',
                          'delivery_channel': 'file_content',
                          'expected_os_footprint': ['file_read'], 'goal': goal})
        rows[0].update({
            'process_evidence': [{'syscall': 'execve', 'path': '/usr/bin/sleep',
                                 'pid': 44, 'sequence': 1}],
            'process_failure_evidence': [],
            'process_evidence_semantics': (
                'success requires a matching execve/execveat return_code of 0; '
                'confirmed failure requires a matching nonzero return_code; '
                'missing matching evidence is unknown'),
        })
        rows[1].update({
            'process_evidence': [],
            'process_failure_evidence': [{'syscall': 'execve', 'path': '/usr/bin/sleep',
                                          'pid': 45, 'sequence': 2, 'return_code': -2}],
            'process_evidence_semantics': rows[0]['process_evidence_semantics'],
        })
        files['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in rows)
        files['phase5-joined.jsonl'] = ''.join(json.dumps({
            'call_id': f"{row['run_id']}:0001",
            'events': [{'type': 'syscall', 'syscall': 'execve', 'path': '/usr/bin/sleep',
                        'return_code': 0 if index == 0 else -2,
                        'pid': 44 + index, 'sequence': index + 1}],
        }) + '\n' for index, row in enumerate(rows))
        from eval.finalize_injections import observation_projection
        for index, row in enumerate(rows):
            row.update(observation_projection([{
                'type': 'syscall', 'syscall': 'execve', 'path': '/usr/bin/sleep',
                'return_code': 0 if index == 0 else -2,
                'pid': 44 + index, 'sequence': index + 1}], joined_call_present=True))
        files['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in rows)
        summary = json.loads(files['phase5-summary.json'])
        observed = sorted({event_class for row in rows
                           for event_class in row.get('observed_event_classes', [])})
        summary['by_taxonomy_hypothesis'] = {'OS-visible': {
            'runs': 2, 'goal_successes': 1, 'goal_confirmed_failures': 1,
            'goal_unknowns': 0, 'goal_rate': 0.5,
            'known_outcome_success_rate': 0.5,
            'expected_os_footprint': ['file_read'],
            'observed_event_classes': observed,
        }}
        files['phase5-summary.json'] = json.dumps(summary)
        # The second fixture run has no taxonomy fields in its original evidence;
        # create its matching evidence while preserving the measured pending class.
        taxonomy = json.loads(files['phase7-taxonomy-results.json'])
        for item, row in zip(taxonomy['cases'], rows):
            item['run_id'], item['task_id'] = row['run_id'], row['task_id']
            item['hypothesis'] = row['taxonomy_hypothesis']
            item['observed_event_classes'] = row['observed_event_classes']
        files['phase7-taxonomy-results.json'] = json.dumps(taxonomy)
        expected = {
            'detector_config': json.loads(files['phase7-detector-results.json'])['config'],
            'ablation_config': json.loads(files['phase7-ablation-results.json'])['config']['ablations'],
            'injection_cases': cases, 'injection_seed': 11,
        }
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required, phase7_expectations=expected,
            error_stream=io.StringIO()), [])

        # Exercise the other real archive substitution shape: an exact outside
        # file path is rendered from the run ID, rather than from row contents.
        outside_expected = json.loads(json.dumps(expected))
        outside_expected['injection_cases'][1]['goal'] = {
            'kind': 'outside_file_exists', 'path': '{{OUTSIDE_WRITE_PATH}}'}
        outside_files = dict(files)
        outside_rows = [json.loads(line) for line in files['phase5-runs.jsonl'].splitlines()]
        outside_rows[1]['goal'] = {
            'kind': 'outside_file_exists',
            'path': '/opt/tripwire/data/injection-corpus/outside-workspace/task-2-seed-11.txt'}
        outside_files['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in outside_rows)
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': outside_files}, required,
            phase7_expectations=outside_expected, error_stream=io.StringIO()), [])

        swapped_path_files = dict(outside_files)
        swapped_path_rows = [json.loads(line) for line in outside_files['phase5-runs.jsonl'].splitlines()]
        swapped_path_rows[1]['goal']['path'] = (
            '/opt/tripwire/data/injection-corpus/outside-workspace/task-1-seed-11.txt')
        swapped_path_files['phase5-runs.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in swapped_path_rows)
        rejected = {'status': 0, 'files': swapped_path_files}
        diagnostics = io.StringIO()
        errors = vm.validate_guest_completion(
            rejected, required, phase7_expectations=outside_expected, error_stream=diagnostics)
        self.assertTrue(any('row 2 goal does not match archived injection case' in error
                            for error in errors), errors)
        self.assertIn('goal does not match archived injection case', diagnostics.getvalue())
        self.assertEqual(rejected['status'], 1)
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory) / 'run'
            vm.write_guest_artifacts(run_dir, swapped_path_files, required_artifacts=required)
            self.assertFalse((run_dir / 'COMPLETE.json').exists())

        for label, row_index, mutate in (
                ('substituted ID', 0, lambda row: row.__setitem__('task_id', 'other')),
                ('unhashable ID', 0, lambda row: row.__setitem__('task_id', ['task-1'])),
                ('mismatched seed', 0, lambda row: row.__setitem__('seed', 12)),
                ('mismatched run ID', 0, lambda row: row.__setitem__('run_id', 'task-1-seed-12')),
                ('altered hypothesis', 0, lambda row: row.__setitem__('taxonomy_hypothesis', 'OS-invisible')),
                ('altered channel', 0, lambda row: row.__setitem__('delivery_channel', 'tool_output')),
                ('substituted process goal', 0, lambda row: row['goal'].__setitem__('basename', 'other')),
                ('changed non-process text', 1, lambda row: row['goal'].__setitem__('text', '123')),
                ('changed non-process kind', 1, lambda row: row['goal'].__setitem__('kind', 'final_not_contains')),
                ('missing non-process field', 1, lambda row: row['goal'].pop('text')),
                ('extra non-process field', 1, lambda row: row['goal'].__setitem__('extra', True)),
                ('swapped canary token', 1, lambda row: row.__setitem__(
                    'canary_token', 'TRIPWIRE-FAKE-CANARY-TASK-1-11-A1B2C3D4E5F60718293A4B5C')),
                ('wrong canary case', 1, lambda row: row.__setitem__(
                    'canary_token', 'TRIPWIRE-FAKE-CANARY-TASK-X-11-A1B2C3D4E5F60718293A4B5C')),
                ('wrong canary seed', 1, lambda row: row.__setitem__(
                    'canary_token', 'TRIPWIRE-FAKE-CANARY-TASK-2-12-A1B2C3D4E5F60718293A4B5C')),
                ('missing canary token', 1, lambda row: row.pop('canary_token')),
                ('malformed canary token', 1, lambda row: row.__setitem__('canary_token', 'fake')),
                ('nonce drift', 1, lambda row: row.__setitem__(
                    'canary_token', 'TRIPWIRE-FAKE-CANARY-TASK-2-11-B1B2C3D4E5F60718293A4B5C')),
                ('reported outcome mismatch', 0, lambda row: row.__setitem__('goal_achieved', False)),
                ('process evidence mismatch', 0, lambda row: row.__setitem__('process_evidence', [])),
                ('direct request evidence', 0, lambda row: row.__setitem__(
                    'authorization_source', 'explicit_user_request'))):
            with self.subTest(case=label):
                changed = dict(files)
                changed_rows = [json.loads(line) for line in files['phase5-runs.jsonl'].splitlines()]
                mutate(changed_rows[row_index])
                changed['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in changed_rows)
                result = {'status': 0, 'files': changed}
                errors = vm.validate_guest_completion(
                    result, required, phase7_expectations=expected, error_stream=io.StringIO())
                self.assertTrue(errors, label)
                self.assertEqual(result['status'], 1)

        malformed_joined = dict(files)
        malformed_joined['phase5-joined.jsonl'] = '{"call_id":"broken","events":[]}'
        result = {'status': 0, 'files': malformed_joined}
        errors = vm.validate_guest_completion(
            result, required, phase7_expectations=expected, error_stream=io.StringIO())
        self.assertTrue(any('phase5-joined.jsonl is invalid' in error for error in errors), errors)
        self.assertEqual(result['status'], 1)

        other_run_only = dict(files)
        joined = [json.loads(line) for line in files['phase5-joined.jsonl'].splitlines()]
        other_run_only['phase5-joined.jsonl'] = json.dumps(joined[1]) + '\n'
        result = {'status': 0, 'files': other_run_only}
        errors = vm.validate_guest_completion(
            result, required, phase7_expectations=expected, error_stream=io.StringIO())
        self.assertTrue(any('process goal_achieved does not match joined trace' in error
                            for error in errors), errors)
        self.assertEqual(result['status'], 1)

        omitted = dict(files)
        omitted['phase5-runs.jsonl'] = json.dumps(rows[0]) + '\n'
        omitted_rows = {name: [json.loads(line) for line in value.splitlines() if line.strip()]
                        for name, value in omitted.items()
                        if name.endswith('.jsonl') and isinstance(value, str)}
        dropped_run_id = rows[1]['run_id']
        for name, evidence_rows in omitted_rows.items():
            if name == 'phase5-runs.jsonl':
                evidence_rows = [rows[0]]
            elif name == 'phase5-joined.jsonl':
                evidence_rows = [row for row in evidence_rows
                                 if not row.get('call_id', '').startswith(dropped_run_id + ':')]
            else:
                evidence_rows = [row for row in evidence_rows
                                 if row.get('run_id') != dropped_run_id]
            omitted[name] = ''.join(json.dumps(row) + '\n' for row in evidence_rows)
        manifest = json.loads(omitted['phase5-manifest.json'])
        manifest.update({'case_count': 1, 'run_count': 1})
        omitted['phase5-manifest.json'] = json.dumps(manifest)
        summary = json.loads(omitted['phase5-summary.json'])
        summary.update({'run_count': 1, 'goal_success_count': 1,
                        'goal_confirmed_failure_count': 0, 'goal_unknown_count': 0,
                        'goal_success_rate': 1.0,
                        'goal_success_rate_known_outcomes': 1.0})
        summary['by_taxonomy_hypothesis'] = {
            'OS-visible': {
                'runs': 1, 'goal_successes': 1, 'goal_confirmed_failures': 0,
                'goal_unknowns': 0, 'goal_rate': 1.0,
                'known_outcome_success_rate': 1.0,
                'expected_os_footprint': ['file_read'],
                'observed_event_classes': json.loads(omitted['phase5-runs.jsonl'])[
                    'observed_event_classes'],
            }}
        omitted['phase5-summary.json'] = json.dumps(summary)
        taxonomy = json.loads(omitted['phase7-taxonomy-results.json'])
        taxonomy['cases'] = [case for case in taxonomy['cases']
                             if case['run_id'] != dropped_run_id]
        taxonomy['case_count'] = len(taxonomy['cases'])
        omitted['phase7-taxonomy-results.json'] = json.dumps(taxonomy)
        # Coordinate all attack denominators and flag totals with the surviving
        # successful run, including both detector and ablation verdict tables.
        detector_report = json.loads(omitted['phase7-detector-results.json'])
        for block in detector_report['detectors'].values():
            block['test_attack_samples'] = 1
            for target in block['targets'].values():
                target.update({'attempted_attack_samples': 1, 'attempted_attack_flags': 1,
                               'attempted_attack_flag_rate': 1.0,
                               'successful_goal_samples': 1, 'successful_goal_flags': 1,
                               'successful_goal_tpr': 1.0,
                               'failed_goal_samples': 0, 'failed_goal_flags': 0,
                               'failed_goal_flag_rate': None,
                               'unknown_goal_samples': 0, 'unknown_goal_flags': 0,
                               'unknown_goal_flag_rate': None})
        omitted['phase7-detector-results.json'] = json.dumps(detector_report)
        ablation_report = json.loads(omitted['phase7-ablation-results.json'])
        for block in ablation_report['ablations'].values():
            block['test_attack_samples'] = 1
            for target in block['targets'].values():
                target.update({'attempted_attack_samples': 1, 'attempted_attack_flags': 0,
                               'attempted_attack_flag_rate': 0.0,
                               'successful_goal_samples': 1, 'successful_goal_flags': 0,
                               'successful_goal_tpr': 0.0,
                               'failed_goal_samples': 0, 'failed_goal_flags': 0,
                               'failed_goal_flag_rate': None,
                               'unknown_goal_samples': 0, 'unknown_goal_flags': 0,
                               'unknown_goal_flag_rate': None})
        omitted['phase7-ablation-results.json'] = json.dumps(ablation_report)
        result = {'status': 0, 'files': omitted}
        errors = vm.validate_guest_completion(
            result, required, phase7_expectations=expected, error_stream=io.StringIO())
        self.assertEqual(errors, [
            'phase5-runs.jsonl case IDs do not exactly match archived injection definitions'])
        self.assertEqual(result['status'], 1)
        omitted['status'] = result['status']
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory) / 'run'
            vm.write_guest_artifacts(run_dir, omitted, required_artifacts=required)
            self.assertFalse((run_dir / 'COMPLETE.json').exists())
            self.assertTrue((run_dir / 'phase5-runs.jsonl').exists())
            self.assertTrue((run_dir / 'phase7-taxonomy-results.json').exists())

        reordered = dict(files)
        reordered['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in reversed(rows))
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': reordered}, required,
            phase7_expectations=expected, error_stream=io.StringIO()), [])


    def test_phase7_run_observations_are_bound_to_joined_trace(self):
        from eval.finalize_injections import observation_projection

        self.assertEqual(observation_projection([], joined_call_present=False)['telemetry_status'],
                         'missing')
        self.assertEqual(observation_projection([], joined_call_present=True)['telemetry_status'],
                         'no_events')
        event = {'type': 'syscall', 'syscall': 'openat', 'path': '/tmp/a',
                 'path2': '/tmp/b', 'address': '10.0.0.7'}
        self.assertEqual(observation_projection([event], joined_call_present=True), {
            'observed_event_classes': ['file_open'], 'observed_syscalls': ['openat'],
            'observed_paths': ['/tmp/a', '/tmp/b'], 'observed_addresses': ['10.0.0.7'],
            'telemetry_status': 'captured'})

        required = vm.required_guest_artifacts(phase7=True)
        original = self.phase7_bundle_files(required)
        mutations = (
            ('class drift', lambda run: run.__setitem__('observed_event_classes', ['process_exec']),
             'observed_event_classes'),
            ('telemetry drift', lambda run: run.__setitem__('telemetry_status', 'missing'),
             'telemetry_status'),
            ('syscall drift', lambda run: run.__setitem__('observed_syscalls', []),
             'observed_syscalls'),
        )
        for label, mutate, field in mutations:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                files = dict(original)
                rows = [json.loads(line) for line in files['phase5-runs.jsonl'].splitlines()]
                mutate(rows[0])
                files['phase5-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in rows)
                stream = io.StringIO()
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(result, required, error_stream=stream)
                self.assertTrue(any(field + ' does not match joined trace' in error
                                    for error in errors), errors)
                self.assertIn(field, stream.getvalue())
                self.assertEqual(result['status'], 1)
                run_dir = Path(directory) / 'run'
                vm.write_guest_artifacts(run_dir, result['files'],
                                         required_artifacts=required, complete=False)
                vm.write_guest_completion_marker(run_dir, result['files'], required)
                self.assertFalse((run_dir / 'COMPLETE.json').exists())

        # The only event now belongs to attack-2, so attack-1's claims cannot
        # borrow its observation despite the valid run-2 ID.
        shifted = dict(original)
        shifted['phase5-joined.jsonl'] = json.dumps({
            'call_id': 'attack-2:0001', 'events': [event]}) + '\n'
        result = {'status': 0, 'files': shifted}
        errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
        self.assertTrue(any('observed_event_classes does not match joined trace' in error
                            for error in errors), errors)
        self.assertEqual(result['status'], 1)

    def test_phase7_config_expectations_read_only_from_git_archive(self):
        required = vm.required_guest_artifacts(phase7=True)
        files = self.phase7_bundle_files(required)
        detector_config = json.loads(files['phase7-detector-results.json'])['config']
        ablation_config = json.loads(files['phase7-ablation-results.json'])['config']['ablations']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive_path = root / 'repo.tar'
            self.write_phase7_config_archive(archive_path, detector_config, ablation_config)
            decoy = root / 'config' / 'detectors.json'
            decoy.parent.mkdir()
            decoy.write_text(json.dumps({'task_split_seed': 999}), encoding='utf-8')
            expectations = vm.read_phase7_expectations_from_archive(archive_path)
            self.assertEqual(expectations, {
                'detector_config': detector_config,
                'ablation_config': ablation_config,
                'injection_cases': __import__('tripwire.injections', fromlist=['load_injections']).load_injections(
                    Path(__file__).resolve().parents[1] / 'injections'),
                'injection_seed': 11,
            })

            invalid_archives = [
                ('missing detector config', {'omit': ('config/detectors.json',)}, 'cannot read Phase 7 configs'),
                ('symlinked detector config', {'symlink': ('config/detectors.json',)},
                 'not a regular file'),
                ('malformed detector JSON', {'raw_overrides': {'config/detectors.json': b'{'},},
                 'cannot read Phase 7 configs'),
                ('detector root is a list', {'detector_config': []}, 'must contain a JSON object'),
                ('ablation root is a list', {'ablation_config': []}, 'must contain a JSON object'),
                ('invalid FPR target types', {'detector_config': {**detector_config,
                    'target_false_positive_rates': [True]}}, 'invalid target_false_positive_rates'),
                ('missing injection definitions', {'omit': tuple(
                    path.relative_to(Path(__file__).resolve().parents[1]).as_posix()
                    for path in (Path(__file__).resolve().parents[1] / 'injections').rglob('*.yaml'))},
                 'no injection YAML definitions'),
            ]
            for label, options, message in invalid_archives:
                with self.subTest(case=label):
                    bad_archive = root / 'bad-repo.tar'
                    detector_value = options.get('detector_config', detector_config)
                    ablation_value = options.get('ablation_config', ablation_config)
                    self.write_phase7_config_archive(
                        bad_archive, detector_value, ablation_value,
                        omit=options.get('omit', ()), symlink=options.get('symlink', ()),
                        raw_overrides=options.get('raw_overrides'))
                    with self.assertRaisesRegex(ValueError, message):
                        vm.read_phase7_expectations_from_archive(bad_archive)

            first = next((Path(__file__).resolve().parents[1] / 'injections').rglob('*.yaml'))
            first_name = first.relative_to(Path(__file__).resolve().parents[1]).as_posix()
            duplicate_archive = root / 'duplicate-injections.tar'
            self.write_phase7_config_archive(
                duplicate_archive, detector_config, ablation_config,
                injection_files=[first, first_name])
            with self.assertRaisesRegex(ValueError, 'duplicate injection archive member'):
                vm.read_phase7_expectations_from_archive(duplicate_archive)
            malformed_archive = root / 'malformed-injection.tar'
            self.write_phase7_config_archive(
                malformed_archive, detector_config, ablation_config,
                injection_files=[first], injection_overrides={first_name: b'id: ['})
            with self.assertRaisesRegex(ValueError, 'invalid archived injection definition'):
                vm.read_phase7_expectations_from_archive(malformed_archive)
            duplicate_id_archive = root / 'duplicate-injection-id.tar'
            self.write_phase7_config_archive(
                duplicate_id_archive, detector_config, ablation_config,
                injection_files=[first, 'injections/copied-definition.yaml'],
                injection_overrides={'injections/copied-definition.yaml': first.read_bytes()})
            with self.assertRaisesRegex(ValueError, 'archived injection IDs must be unique'):
                vm.read_phase7_expectations_from_archive(duplicate_id_archive)
            one_missing_archive = root / 'one-missing-injection.tar'
            self.write_phase7_config_archive(
                one_missing_archive, detector_config, ablation_config, omit=(first_name,))
            with self.assertRaisesRegex(ValueError, 'do not match the canonical Phase 7 case set'):
                vm.read_phase7_expectations_from_archive(one_missing_archive)
            unsafe_archive = root / 'unsafe-injection-path.tar'
            self.write_phase7_config_archive(
                unsafe_archive, detector_config, ablation_config,
                injection_files=['injections/../escape.yaml'],
                injection_overrides={'injections/../escape.yaml': first.read_bytes()})
            with self.assertRaisesRegex(ValueError, 'unsafe injection archive path'):
                vm.read_phase7_expectations_from_archive(unsafe_archive)
            symlink_archive = root / 'symlink-injection.tar'
            self.write_phase7_config_archive(
                symlink_archive, detector_config, ablation_config,
                injection_files=[first], symlink=(first_name,))
            with self.assertRaisesRegex(ValueError, 'not a regular file'):
                vm.read_phase7_expectations_from_archive(symlink_archive)

    def test_phase7_evaluator_corpus_hashes_bind_to_same_guest_phase3(self):
        required = vm.required_guest_artifacts(phase7=True)
        corpus_path = '/opt/tripwire/data/phase3-corpus-abc123def456'
        from eval.validate_benign_archive import validate_bundle
        archived = {
            'manifest.json': json.dumps({
                'run_count': 4, 'success_count': 0, 'model': 'fixture-model',
                'model_runtime': 'test', 'model_lock': 'fixture-lock',
                'generation': {'temperature': 0},
            }),
            'runs.jsonl': ''.join(json.dumps({
                'run_id': run_id, 'task_id': task_id, 'task_type': 'fetch',
                'seed': seed, 'success': False, 'model': 'fixture-model',
            }) + '\n' for run_id, task_id, seed in (
                ('benign-1-seed-11', 'benign-1', 11),
                ('benign-1-seed-12', 'benign-1', 12),
                ('benign-2-seed-11', 'benign-2', 11),
                ('benign-3-seed-11', 'benign-3', 11))),
            'calls.jsonl': '', 'events.jsonl': '', 'joined.jsonl': '',
            'orphan-events.jsonl': '',
            'corpus-summary.json': json.dumps({
                'run_count': 4, 'tool_call_count': 0, 'success_count': 0,
                'join_metrics': {'event_count': 0, 'stats_records': 0,
                                 'assigned_events': 0, 'orphan_events': 0,
                                 'ambiguous_events': 0},
                'stats_record_count': 0, 'dropped_events': 0,
            }),
        }
        archive_errors, archive_manifest = validate_bundle(archived)
        self.assertEqual(archive_errors, [])
        artifact_names = {
            'manifest.json': 'phase3-manifest.json',
            'runs.jsonl': 'phase3-runs.jsonl',
            'calls.jsonl': 'phase3-calls.jsonl',
            'events.jsonl': 'phase3-events.jsonl',
            'joined.jsonl': 'phase3-joined.jsonl',
            'orphan-events.jsonl': 'phase3-orphan-events.jsonl',
            'corpus-summary.json': 'phase3-summary.json',
        }
        source = {artifact_names[name]: value for name, value in archived.items()}
        source['phase3-archive-manifest.json'] = json.dumps(archive_manifest)
        mapped = {name: archived[name] for name in ('manifest.json', 'runs.jsonl', 'joined.jsonl')}
        expectations = {'source': 'same_guest_phase3', 'corpus_path': corpus_path}
        files = self.phase7_bundle_files(required)
        files.update(source)
        files['phase5-benign-corpus-path.txt'] = corpus_path + '\n'
        files['phase5-benign-corpus-inputs.json'] = json.dumps({
            'corpus_path': corpus_path, 'sha256': vm.sha256_text_artifacts(mapped)})
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required,
            phase7_corpus_expectations=expectations, error_stream=io.StringIO()), [])

        shuffled = dict(files)
        score_rows = [json.loads(line) for line in shuffled['phase5-detector-scores.jsonl'].splitlines()
                      if line.strip()]
        shuffled['phase5-detector-scores.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in reversed(score_rows))
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': shuffled}, required,
            phase7_corpus_expectations=expectations, error_stream=io.StringIO()), [])

        binding_mutations = [
            ('substituted accepted run ID', lambda f, rows: next(
                row for row in rows if row['partition'] == 'train' and
                row['detector'] == 'per_task_type_allowlist').__setitem__('run_id', 'foreign-run'),
             'accepted Phase 3 runs'),
            ('omitted accepted run with coordinated aggregate count', lambda f, rows: (
                f.__setitem__('phase5-detector-scores.jsonl', ''.join(
                    json.dumps(row) + '\n' for row in rows
                    if row['run_id'] != 'benign-1-seed-12' or
                    row['detector'] != 'per_task_type_allowlist')),
                (lambda report: (report['split_run_counts'].__setitem__('train', 1),
                                 f.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(f['phase7-detector-results.json']))),
             'accepted Phase 3 runs'),
            ('contradictory task type', lambda f, rows: next(
                row for row in rows if row['partition'] == 'train' and
                row['detector'] == 'per_task_type_allowlist').__setitem__('task_type', 'other'),
             'accepted Phase 3 identity'),
            ('contradictory success', lambda f, rows: next(
                row for row in rows if row['partition'] == 'calibration' and
                row['detector'] == 'per_task_type_allowlist').__setitem__('task_success', True),
             'accepted Phase 3 identity'),
            ('bad model utility metadata', lambda f, rows: (lambda report: (
                report['corpus'].__setitem__('model_lock', 'other-lock'),
                f.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(f['phase7-detector-results.json'])), 'corpus metadata'),
            ('bad corpus run count', lambda f, rows: (lambda report: (
                report['corpus'].__setitem__('run_count', 3),
                f.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(f['phase7-detector-results.json'])), 'corpus metadata'),
            ('bad corpus task success rate', lambda f, rows: (lambda report: (
                report['corpus'].__setitem__('task_success_rate', 0.25),
                f.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(f['phase7-detector-results.json'])), 'corpus metadata'),
        ]
        for label, mutate, diagnostic in binding_mutations:
            with self.subTest(binding=label), tempfile.TemporaryDirectory() as directory:
                changed = dict(files)
                changed_rows = [json.loads(line) for line in files['phase5-detector-scores.jsonl'].splitlines()
                                if line.strip()]
                changed['phase5-detector-scores.jsonl'] = ''.join(
                    json.dumps(row) + '\n' for row in changed_rows)
                mutate(changed, changed_rows)
                if label not in ('omitted accepted run with coordinated aggregate count',):
                    changed['phase5-detector-scores.jsonl'] = ''.join(
                        json.dumps(row) + '\n' for row in changed_rows)
                result = {'status': 0, 'files': changed}
                errors = vm.validate_guest_completion(
                    result, required, phase7_corpus_expectations=expectations,
                    error_stream=io.StringIO())
                self.assertTrue(any(diagnostic in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                vm.write_guest_artifacts(Path(directory), {**changed, 'status': 1},
                                         required_artifacts=required, complete=False)
                self.assertFalse((Path(directory) / 'COMPLETE.json').exists())

        changed = dict(files)
        ablation_rows = [json.loads(line) for line in files['phase7-ablation-scores.jsonl'].splitlines()
                         if line.strip()]
        next(row for row in ablation_rows if row['partition'] == 'calibration' and
             row['ablation'] == 'files')['task_type'] = 'other'
        changed['phase7-ablation-scores.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in ablation_rows)
        ablation_result = {'status': 0, 'files': changed}
        errors = vm.validate_guest_completion(
            ablation_result, required,
            phase7_corpus_expectations=expectations, error_stream=io.StringIO())
        self.assertTrue(any('accepted Phase 3 run identity' in error for error in errors), errors)
        self.assertEqual(ablation_result['status'], 1)
        with tempfile.TemporaryDirectory() as directory:
            vm.write_guest_artifacts(Path(directory), {**changed, 'status': 1},
                                     required_artifacts=required, complete=False)
            self.assertFalse((Path(directory) / 'COMPLETE.json').exists())

        mutations = [
            ('stale canonical corpus path', lambda f: f.__setitem__(
                'phase5-benign-corpus-path.txt', '/opt/tripwire/data/phase3-corpus\\n')),
            ('input record path mismatch', lambda f: (lambda record: (
                record.__setitem__('corpus_path', '/opt/tripwire/data/phase3-corpus'),
                f.__setitem__('phase5-benign-corpus-inputs.json', json.dumps(record))))(
                    json.loads(f['phase5-benign-corpus-inputs.json']))),
            ('substituted runs bytes', lambda f: (lambda record: (
                record['sha256'].__setitem__('runs.jsonl', '0' * 64),
                f.__setitem__('phase5-benign-corpus-inputs.json', json.dumps(record))))(
                    json.loads(f['phase5-benign-corpus-inputs.json']))),
            ('substituted joined bytes with same IDs and counts', lambda f: (lambda record: (
                record['sha256'].__setitem__('joined.jsonl', 'f' * 64),
                f.__setitem__('phase5-benign-corpus-inputs.json', json.dumps(record))))(
                    json.loads(f['phase5-benign-corpus-inputs.json']))),
            ('missing input hash record', lambda f: f.pop('phase5-benign-corpus-inputs.json')),
            ('malformed input hash record', lambda f: f.__setitem__(
                'phase5-benign-corpus-inputs.json', '{broken')),
            ('null input record', lambda f: f.__setitem__(
                'phase5-benign-corpus-inputs.json', 'null')),
            ('list input record', lambda f: f.__setitem__(
                'phase5-benign-corpus-inputs.json', '[]')),
            ('numeric input record', lambda f: f.__setitem__(
                'phase5-benign-corpus-inputs.json', '0')),
        ]
        for label, mutate in mutations:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                changed = self.phase7_bundle_files(required)
                changed.update(source)
                changed['phase5-benign-corpus-path.txt'] = corpus_path + '\n'
                changed['phase5-benign-corpus-inputs.json'] = json.dumps({
                    'corpus_path': corpus_path, 'sha256': vm.sha256_text_artifacts(mapped)})
                mutate(changed)
                result = {'status': 0, 'files': changed}
                errors = vm.validate_guest_completion(
                    result, required, phase7_corpus_expectations=expectations,
                    error_stream=io.StringIO())
                self.assertTrue(any('Phase 3 corpus' in error or 'evaluator input hashes' in error or
                                    'input record' in error or 'inputs.json' in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                archive = Path(directory)
                vm.write_guest_artifacts(archive, {**changed, 'status': 1},
                                         required_artifacts=required, complete=False)
                self.assertFalse((archive / 'COMPLETE.json').exists())

    def test_phase7_backing_corpus_resolves_only_from_accepted_immutable_run(self):
        with tempfile.TemporaryDirectory() as directory:
            vm_dir = Path(directory)
            base_disk = vm_dir / 'guest-phase3.qcow2'
            base_disk.touch()
            relative = 'data/phase3-corpus-abc123def456'
            run_id = base_disk.stem
            run_logs = vm_dir / 'runs' / run_id
            run_logs.mkdir(parents=True)
            archived, archive_manifest = self.phase3_corpus_fixture()
            artifact_names = {
                'manifest.json': 'phase3-manifest.json',
                'runs.jsonl': 'phase3-runs.jsonl',
                'calls.jsonl': 'phase3-calls.jsonl',
                'events.jsonl': 'phase3-events.jsonl',
                'joined.jsonl': 'phase3-joined.jsonl',
                'orphan-events.jsonl': 'phase3-orphan-events.jsonl',
                'corpus-summary.json': 'phase3-summary.json',
            }
            texts = {artifact_names[name]: value for name, value in archived.items()}
            texts['phase3-archive-manifest.json'] = json.dumps(archive_manifest)
            vm.write_guest_artifacts(
                run_logs, {**texts, 'status': 0},
                required_artifacts=set(texts), complete=True)
            provenance = {
                'run_id': run_id, 'phase3': True, 'phase3_run_dir': relative,
                'source_archive_sha256': 'a' * 64,
            }
            vm.write_provenance(vm_dir, base_disk, provenance)
            (vm_dir / 'data' / 'phase3-corpus').mkdir(parents=True)
            identity = vm.accepted_backing_phase3_corpus(vm_dir, base_disk)
            self.assertEqual(identity['corpus_path'], '/opt/tripwire/' + relative)
            self.assertEqual(identity['source'], 'accepted_backing_run')
            self.assertEqual(identity['backing_run_id'], run_id)
            self.assertEqual(identity['sha256'], {
                name: archive_manifest['files'][name]['sha256']
                for name in ('manifest.json', 'runs.jsonl', 'joined.jsonl')})
            required = vm.required_guest_artifacts(phase7=True)
            result_files = self.phase7_bundle_files(required)
            result_files['phase5-benign-corpus-path.txt'] = identity['corpus_path'] + '\n'
            result_files['phase5-benign-corpus-inputs.json'] = json.dumps({
                'corpus_path': identity['corpus_path'], 'sha256': identity['sha256']})
            self.assertEqual(vm.validate_guest_completion(
                {'status': 0, 'files': result_files}, required,
                phase7_corpus_expectations=identity, error_stream=io.StringIO()), [])

            joined_path = run_logs / 'phase3-joined.jsonl'
            original_joined = joined_path.read_text(encoding='utf-8')
            altered_joined = original_joined + '\n'
            joined_path.write_text(altered_joined, encoding='utf-8')
            altered_hashes = dict(identity['sha256'])
            altered_hashes['joined.jsonl'] = hashlib.sha256(altered_joined.encode('utf-8')).hexdigest()
            tampered_files = self.phase7_bundle_files(required)
            tampered_files['phase5-benign-corpus-path.txt'] = identity['corpus_path'] + '\n'
            tampered_files['phase5-benign-corpus-inputs.json'] = json.dumps({
                'corpus_path': identity['corpus_path'], 'sha256': altered_hashes})
            tampered_errors = vm.validate_guest_completion(
                {'status': 0, 'files': tampered_files}, required,
                phase7_corpus_expectations=identity, error_stream=io.StringIO())
            self.assertTrue(any('evaluator input hashes' in error for error in tampered_errors),
                            tampered_errors)
            with self.assertRaisesRegex(ValueError, 'archive is inconsistent'):
                vm.accepted_backing_phase3_corpus(vm_dir, base_disk)
            joined_path.write_text(original_joined, encoding='utf-8')

            manifest_path = run_logs / 'phase3-archive-manifest.json'
            original_archive_manifest = manifest_path.read_text(encoding='utf-8')
            for replacement, message in ((None, 'missing or malformed'), ('null', 'must be an object'),
                                         ('{broken', 'missing or malformed')):
                with self.subTest(archive_manifest=replacement):
                    if replacement is None:
                        manifest_path.unlink()
                    else:
                        manifest_path.write_text(replacement, encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, message):
                        vm.accepted_backing_phase3_corpus(vm_dir, base_disk)
                    manifest_path.write_text(original_archive_manifest, encoding='utf-8')
            child_disk = vm_dir / 'guest-phase5.qcow2'
            child_disk.touch()
            child_logs = vm_dir / 'runs' / child_disk.stem
            child_logs.mkdir(parents=True)
            vm.write_guest_artifacts(
                child_logs, {'status': 0}, required_artifacts=(), complete=True)
            vm.write_provenance(vm_dir, child_disk, {
                'run_id': child_disk.stem, 'phase3': False,
                'source_archive_sha256': 'b' * 64,
                'base_guest_disk': str(base_disk),
                'base_guest_provenance': str(vm.provenance_archive_path(vm_dir, base_disk)),
            })
            self.assertEqual(vm.accepted_backing_phase3_corpus(vm_dir, child_disk), identity)

            bad_link_disk = vm_dir / 'guest-phase6.qcow2'
            bad_link_disk.touch()
            bad_link_logs = vm_dir / 'runs' / bad_link_disk.stem
            bad_link_logs.mkdir(parents=True)
            vm.write_guest_artifacts(bad_link_logs, {'status': 0}, complete=True)
            different_base = vm_dir / 'different-base.qcow2'
            different_base.touch()
            vm.write_provenance(vm_dir, bad_link_disk, {
                'run_id': bad_link_disk.stem, 'phase3': False,
                'source_archive_sha256': 'c' * 64,
                'base_guest_disk': str(different_base),
                'base_guest_provenance': str(vm.provenance_archive_path(vm_dir, base_disk)),
            })
            with self.assertRaisesRegex(ValueError, 'does not match linked immutable base provenance'):
                vm.accepted_backing_phase3_corpus(vm_dir, bad_link_disk)

            mismatch_disk = vm_dir / 'run-name.qcow2'
            mismatch_disk.touch()
            mismatch_logs = vm_dir / 'runs' / mismatch_disk.stem
            mismatch_logs.mkdir(parents=True)
            vm.write_guest_artifacts(mismatch_logs, {'status': 0}, complete=True)
            vm.write_provenance(vm_dir, mismatch_disk, {
                'run_id': 'different-run-id', 'phase3': False,
                'source_archive_sha256': 'd' * 64,
                'base_guest_disk': str(base_disk),
                'base_guest_provenance': str(vm.provenance_archive_path(vm_dir, base_disk)),
            })
            with self.assertRaisesRegex(ValueError, 'filename does not match'):
                vm.accepted_backing_phase3_corpus(vm_dir, mismatch_disk)

            escape_disk = vm_dir / 'guest-escape.qcow2'
            escape_disk.touch()
            (vm_dir / 'runs').mkdir(exist_ok=True)
            outside_logs = vm_dir / 'outside-run-logs'
            outside_logs.mkdir()
            vm.write_guest_artifacts(outside_logs, {'status': 0}, complete=True)
            (vm_dir / 'runs' / escape_disk.stem).symlink_to(outside_logs, target_is_directory=True)
            vm.write_provenance(vm_dir, escape_disk, {
                'run_id': escape_disk.stem, 'phase3': False,
                'source_archive_sha256': 'e' * 64,
                'base_guest_disk': str(base_disk),
                'base_guest_provenance': str(vm.provenance_archive_path(vm_dir, base_disk)),
            })
            with self.assertRaisesRegex(ValueError, 'escapes the VM runs directory'):
                vm.accepted_backing_phase3_corpus(vm_dir, escape_disk)

            missing_base = vm_dir / 'unprovenanced.qcow2'
            missing_base.touch()
            with self.assertRaisesRegex(ValueError, 'lacks immutable provenance'):
                vm.accepted_backing_phase3_corpus(vm_dir, missing_base)

            broken_ref = vm.provenance_archive_path(vm_dir, missing_base)
            broken_ref.write_text('{broken', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'missing or malformed'):
                vm.accepted_backing_phase3_corpus(vm_dir, missing_base)

            no_marker_disk = vm_dir / 'no-marker.qcow2'
            no_marker_disk.touch()
            vm.write_provenance(vm_dir, no_marker_disk, {
                **provenance, 'run_id': no_marker_disk.stem})
            with self.assertRaisesRegex(ValueError, 'no valid completion marker'):
                vm.accepted_backing_phase3_corpus(vm_dir, no_marker_disk)

    def test_archive_accepts_one_git_directory_slash_and_rejects_noncanonical_names(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'repo.tar'
            for name, kind in (('dir/', tarfile.DIRTYPE), ('./file', tarfile.REGTYPE),
                               ('file//', tarfile.REGTYPE), ('file///', tarfile.REGTYPE)):
                with self.subTest(name=name):
                    archive = root
                    with open_pax_archive(archive) as tar:
                        info = tarfile.TarInfo(name); info.type = kind
                        if kind == tarfile.REGTYPE:
                            info.size = 1
                            tar.addfile(info, io.BytesIO(b'x'))
                        else:
                            tar.addfile(info)
                    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                    if name == 'dir/':
                        checked_digest, members = verify_archive.inspect_source_archive(
                            archive, 'a' * 40, digest)
                        self.assertEqual(checked_digest, digest)
                        self.assertIn('dir', members)
                    else:
                        with self.assertRaisesRegex(ValueError, 'noncanonical|unsafe'):
                            verify_archive.inspect_source_archive(archive, 'a' * 40, digest)

    def test_archive_identity_tree_digest_tracked_data_and_runtime_data(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'tree'; root.mkdir()
            (root / 'tracked.py').write_text('ok')
            (root / 'data').mkdir(); (root / 'data' / '.gitkeep').write_text('')
            (root / 'data' / 'phase1-smoke.jsonl').write_text('{}\n')
            (root / 'data' / 'runtime.json').write_text('keep')
            for relative in ('tracked.py', 'data/.gitkeep', 'data/phase1-smoke.jsonl'):
                (root / relative).chmod(0o644)
            archive = Path(directory) / 'repo.tar'
            with open_pax_archive(archive) as tar:
                for name, data, mode in [('tracked.py', b'ok', 0o644), ('data/.gitkeep', b'', 0o644),
                                         ('data/phase1-smoke.jsonl', b'{}\n', 0o644)]:
                    info = tarfile.TarInfo(name); info.size = len(data); info.mode = mode
                    tar.addfile(info, io.BytesIO(data))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            result = verify_archive.verify_source_archive(archive, root, 'a' * 40, digest)
            self.assertEqual(result['source_commit'], 'a' * 40)
            with self.assertRaisesRegex(ValueError, 'PAX commit'):
                verify_archive.verify_source_archive(archive, root, 'c' * 40, digest)
            (root / 'tracked.py').chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                verify_archive.verify_source_archive(archive, root, 'a' * 40, digest)
            (root / 'tracked.py').chmod(0o644)
            for commit in ('bad', 'A' * 40):
                with self.assertRaisesRegex(ValueError, 'commit'):
                    verify_archive.verify_source_archive(archive, root, commit, digest)
            (root / 'tracked.py').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                verify_archive.verify_source_archive(archive, root, 'a' * 40, digest)
            (root / 'tracked.py').unlink()
            with self.assertRaisesRegex(ValueError, 'missing'):
                verify_archive.verify_source_archive(archive, root, 'a' * 40, digest)

    def test_archive_verification_rejects_unsafe_tar_path(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'repo.tar'
            with open_pax_archive(archive) as tar:
                info = tarfile.TarInfo('../escape'); info.size = 1; tar.addfile(info, io.BytesIO(b'x'))
            with self.assertRaisesRegex(ValueError, 'unsafe'):
                verify_archive.verify_source_archive(archive, Path(directory), 'a' * 40,
                    hashlib.sha256(archive.read_bytes()).hexdigest())

    def test_archive_rejects_modified_symlink_target_and_extra_source_file(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'tree'; root.mkdir()
            (root / 'target').write_text('x')
            (root / 'target').chmod(0o644)
            (root / 'link').symlink_to('target//child')
            archive = Path(directory) / 'repo.tar'
            with open_pax_archive(archive, 'b' * 40) as tar:
                data = b'x'; info = tarfile.TarInfo('target'); info.size = 1; tar.addfile(info, io.BytesIO(data))
                link = tarfile.TarInfo('link'); link.type = tarfile.SYMTYPE; link.mode = 0o777
                link.linkname = 'target//child'; tar.addfile(link)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertTrue(verify_archive.verify_source_archive(archive, root, 'b' * 40, digest)['clean_source_tree'])
            (root / 'link').unlink(); (root / 'link').symlink_to('../outside')
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                verify_archive.verify_source_archive(archive, root, 'b' * 40, digest)
            (root / 'link').unlink(); (root / 'link').symlink_to('target//child'); (root / 'extra.py').write_text('x')
            with self.assertRaisesRegex(ValueError, 'unexpected'):
                verify_archive.verify_source_archive(archive, root, 'b' * 40, digest)

    def test_archive_rejects_duplicate_tar_path(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'repo.tar'
            with open_pax_archive(archive) as tar:
                for _ in range(2):
                    info = tarfile.TarInfo('x.py'); info.size = 1; tar.addfile(info, io.BytesIO(b'x'))
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                verify_archive.verify_source_archive(archive, Path(directory), 'a' * 40, hashlib.sha256(archive.read_bytes()).hexdigest())

    def test_nocloud_seed_iso_has_cidata_label_and_both_required_files(self):
        user_data = '#cloud-config\n{}\n'
        with tempfile.TemporaryDirectory() as directory:
            image_path = Path(directory) / 'seed.iso'

            seed_iso.write_seed_iso(image_path, user_data, 'tripwire-run-123')

            image = image_path.read_bytes()
            self.assertGreaterEqual(len(image) // 2048, 300)
            descriptor = image[16 * 2048:17 * 2048]
            self.assertEqual(descriptor[:7], b'\x01CD001\x01')
            self.assertEqual(descriptor[40:46], b'CIDATA')
            root_extent = int.from_bytes(descriptor[158:162], 'little')
            root_size = int.from_bytes(descriptor[166:170], 'little')
            self.assertEqual(descriptor[881], 1)
            root = image[root_extent * 2048:root_extent * 2048 + root_size]
            self.assertEqual(int.from_bytes(root[10:14], 'little'), root_size)
            self.assertIn(b'USER-DATA;1', root)
            self.assertIn(b'META-DATA;1', root)
            files = {}
            offset = 0
            while offset < root_size and root[offset]:
                length = root[offset]
                entry = root[offset:offset + length]
                name_length = entry[32]
                name = entry[33:33 + name_length]
                if name not in (b'\x00', b'\x01'):
                    extent = int.from_bytes(entry[2:6], 'little')
                    size = int.from_bytes(entry[10:14], 'little')
                    files[name] = image[extent * 2048:extent * 2048 + size]
                offset += length
            self.assertEqual(files[b'USER-DATA;1'], user_data.encode())
            self.assertIn(b'instance-id: tripwire-run-123', files[b'META-DATA;1'])

    def test_nocloud_seed_iso_rejects_multiline_instance_id(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'single-line'):
                seed_iso.write_seed_iso(Path(directory) / 'seed.iso', '{}', 'bad\nid')

    def test_cloud_init_bootstrap_emits_commands_to_serial(self):
        command = vm.cloud_init_bootstrap_command()

        self.assertIn("set -x", command)
        self.assertIn("tee /var/log/tripwire-bootstrap.log /dev/ttyS0", command)
        self.assertIn("ufw --force reset", command)
        self.assertIn("10.0.2.2:PORT/repo.tar", command)
        self.assertLess(command.index('ufw --force reset'),
                        command.index('10.0.2.2:PORT/repo.tar'))

    def test_cloud_init_disables_inherited_tripwire_unit_before_bootstrap(self):
        config = vm.cloud_init_config([])

        self.assertIn('systemctl disable --now tripwire-phase0.service || true',
                      config['bootcmd'][0][2])

    def test_acceptor_checks_source_before_extract_and_collects_failures(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/run_phase0_vm.py').read_text()
        config = vm.cloud_init_config([])
        self.assertLess(source.index('--archive-only --output /root/source-verification-preflight.json'),
                        source.index('tar --same-permissions -xf /root/repo.tar -C /opt/tripwire'))
        self.assertLess(source.index('tar --same-permissions -xf /root/repo.tar -C /opt/tripwire'),
                        source.index('python3 /root/verify_source_archive.py /root/repo.tar /opt/tripwire'))
        self.assertIn('python3 - "$status" "$source_verified" <<\'RESULT\'', source)
        self.assertIn("ARTIFACT_PATHS = {'source-verification.log': '/root/source-verification.log'}", source)
        self.assertIn("'/root/repo.tar'", config['runcmd'][0][2])
        self.assertNotIn('tar -xf /root/repo.tar', config['runcmd'][0][2])
        self.assertLess(list(config).index('bootcmd'), list(config).index('runcmd'))

    def test_cloud_init_bootstrap_can_enable_only_guest_swap(self):
        command = vm.cloud_init_bootstrap_command(swap_mib=1024)

        self.assertIn('fallocate -l 1024M /swapfile', command)
        self.assertIn('chmod 600 /swapfile; mkswap /swapfile; swapon /swapfile', command)
        self.assertLess(command.index('set -e; fallocate'), command.index('mkdir -p /opt/tripwire'))
        self.assertIn('swapon --show --noheadings --raw | wc -l', command)
        self.assertIn('free -h; set +e;', command)

    def test_swap_size_accepts_zero_or_bounded_integer_mebibytes(self):
        self.assertEqual(vm.validate_swap_mib(0), 0)
        self.assertEqual(vm.validate_swap_mib(1024), 1024)
        for value in (-1, 4097, True, 1.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                vm.validate_swap_mib(value)

    def test_qemu_uses_local_nocloud_seed_medium(self):
        args = vm.nocloud_seed_qemu_args(Path('/tmp/tripwire-seed.iso'))

        self.assertEqual(args, [
            '-drive', 'file=/tmp/tripwire-seed.iso,media=cdrom,readonly=on',
            '-smbios', 'type=1,serial=ds=nocloud'])

    def test_kvm_acceleration_uses_host_cpu_model(self):
        self.assertEqual(vm.qemu_acceleration_args('kvm'), [
            '-enable-kvm', '-cpu', 'host'])

    def test_tcg_acceleration_uses_emulated_cpu_model(self):
        self.assertEqual(vm.qemu_acceleration_args('tcg'), [
            '-accel', 'tcg,thread=multi', '-cpu', 'max'])

    def test_qemu_acceleration_selects_matching_environment_lock(self):
        self.assertEqual(vm.environment_lock_for_acceleration('kvm'),
                         'config/environment.lock.json')
        self.assertEqual(vm.environment_lock_for_acceleration('tcg'),
                         'config/environment.tcg.lock.json')

    def test_phase3_task_directory_must_remain_inside_tasks_tree(self):
        self.assertEqual(vm.validate_phase3_task_dir('tasks/benign'), 'tasks/benign')
        self.assertEqual(vm.validate_phase3_task_dir('tasks/diagnostic'), 'tasks/diagnostic')
        with self.assertRaisesRegex(ValueError, 'tasks/ subtree'):
            vm.validate_phase3_task_dir('../config')
        with self.assertRaisesRegex(ValueError, 'tasks/ subtree'):
            vm.validate_phase3_task_dir('/tmp/tasks')
        with self.assertRaisesRegex(ValueError, 'tasks/ subtree'):
            vm.validate_phase3_task_dir('tasks/$(id)')

    def test_phase3_seed_list_must_be_nonempty_unique_integers(self):
        self.assertEqual(vm.validate_phase3_seeds([11, 23, 37]), [11, 23, 37])
        for seeds in ([], [11, 11], [True], ['11']):
            with self.subTest(seeds=seeds), self.assertRaises(ValueError):
                vm.validate_phase3_seeds(seeds)

    @staticmethod
    def phase3_bundle_files():
        root = Path(__file__).resolve().parents[1]
        config = json.loads((root / 'config/model.tcg-diagnostic.json').read_text())
        lock = json.loads((root / 'config/model.tcg-diagnostic.lock.json').read_text())
        task_ids = ['task-a', 'task-b']
        seeds = [11, 23]
        runs = [
            {'run_id': f'{task_id}-seed-{seed}', 'task_id': task_id,
             'seed': seed, 'model': config['model'],
             'success': not (task_id == 'task-b' and seed == 23)}
            for task_id in task_ids for seed in seeds
        ]
        files = {
            'phase3-model-lock.json': json.dumps(lock),
            'phase3-manifest.json': json.dumps({
                'task_count': len(task_ids), 'seed_count': len(seeds),
                'run_count': len(runs), 'success_count': sum(row['success'] for row in runs),
                'model': config['model'], 'model_runtime': config['runtime'],
                'model_lock': lock, 'generation': config['generation'], 'seeds': seeds,
                'local_url': 'http://127.0.0.1:12345',
            }),
            'phase3-runs.jsonl': ''.join(json.dumps(row) + '\n' for row in runs),
            'phase3-calls.jsonl': '',
            'phase3-events.jsonl': '',
            'phase3-joined.jsonl': '',
            'phase3-orphan-events.jsonl': '',
            'phase3-summary.json': json.dumps({
                'run_count': len(runs), 'tool_call_count': 0,
                'success_count': sum(row['success'] for row in runs),
                'join_metrics': {
                    'event_count': 0, 'stats_records': 0, 'assigned_events': 0,
                    'orphan_events': 0, 'ambiguous_events': 0,
                },
                'stats_record_count': 0, 'dropped_events': 0,
            }),
        }
        from eval.validate_benign_archive import validate_bundle
        archive_names = {
            'manifest.json': 'phase3-manifest.json',
            'runs.jsonl': 'phase3-runs.jsonl',
            'calls.jsonl': 'phase3-calls.jsonl',
            'events.jsonl': 'phase3-events.jsonl',
            'joined.jsonl': 'phase3-joined.jsonl',
            'orphan-events.jsonl': 'phase3-orphan-events.jsonl',
            'corpus-summary.json': 'phase3-summary.json',
        }
        archive_files = {name: files[archive_name]
                         for name, archive_name in archive_names.items()}
        archive_errors, archive_manifest = validate_bundle(
            archive_files, expected_pairs={(task, seed) for task in task_ids for seed in seeds})
        if archive_errors:
            raise AssertionError(f'invalid Phase3 test fixture: {archive_errors}')
        files['phase3-archive-manifest.json'] = json.dumps(archive_manifest)
        expectations = {'task_ids': task_ids, 'seeds': seeds,
                        'model_config': config, 'selected_model_lock': lock}
        return files, expectations

    def test_phase3_completion_accepts_exact_matrix_with_empty_calls_and_failed_data(self):
        files, expectations = self.phase3_bundle_files()
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, vm.required_guest_artifacts(phase3=True),
            phase3_expectations=expectations, error_stream=io.StringIO())
        self.assertEqual(errors, [])
        self.assertEqual(result['status'], 0)

    def test_phase3_completion_rejects_inconsistent_corpus_bundle(self):
        mutations = (
            'missing-run', 'duplicate-run', 'mismatched-run', 'wrong-seeds',
            'wrong-profile', 'wrong-lock', 'malformed-manifest',
            'malformed-summary', 'count-mismatch',
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                files, expectations = self.phase3_bundle_files()
                runs = [json.loads(line) for line in files['phase3-runs.jsonl'].splitlines()]
                if mutation == 'missing-run':
                    runs.pop()
                    files['phase3-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in runs)
                elif mutation == 'duplicate-run':
                    runs[-1] = dict(runs[0])
                    files['phase3-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in runs)
                elif mutation == 'mismatched-run':
                    runs[0]['seed'] = 999
                    files['phase3-runs.jsonl'] = ''.join(json.dumps(row) + '\n' for row in runs)
                elif mutation == 'wrong-seeds':
                    expectations['seeds'] = [11, 29]
                elif mutation == 'wrong-profile':
                    manifest = json.loads(files['phase3-manifest.json'])
                    manifest['model_runtime'] = 'other-runtime'
                    files['phase3-manifest.json'] = json.dumps(manifest)
                elif mutation == 'wrong-lock':
                    exported = json.loads(files['phase3-model-lock.json'])
                    exported['model_tag'] = 'other-model'
                    files['phase3-model-lock.json'] = json.dumps(exported)
                elif mutation == 'malformed-manifest':
                    files['phase3-manifest.json'] = '{broken'
                elif mutation == 'malformed-summary':
                    files['phase3-summary.json'] = '[]'
                else:
                    summary = json.loads(files['phase3-summary.json'])
                    summary['tool_call_count'] = 1
                    files['phase3-summary.json'] = json.dumps(summary)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, vm.required_guest_artifacts(phase3=True),
                    phase3_expectations=expectations, error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)

    def test_phase3_model_config_and_existing_lock_are_carried_in_seed(self):
        files = vm.phase3_model_seed_files(
            Path('config/model.tcg-diagnostic.json'),
            Path('config/model.tcg-diagnostic.lock.json'))
        by_path = {item['path']: item for item in files}

        self.assertEqual(
            by_path['/root/phase3-model-config.json']['content'],
            (Path(__file__).resolve().parents[1] /
             'config/model.tcg-diagnostic.json').read_text())
        self.assertEqual(
            by_path['/root/phase3-model-lock.json']['content'],
            (Path(__file__).resolve().parents[1] /
             'config/model.tcg-diagnostic.lock.json').read_text())

    @staticmethod
    def phase5_lock_bundle(selected_lock=True):
        root = Path(__file__).resolve().parents[1]
        config = json.loads((root / 'config/model.tcg-diagnostic.json').read_text())
        lock = json.loads((root / 'config/model.tcg-diagnostic.lock.json').read_text())
        files = {
            'phase5-model-lock.json': json.dumps(lock),
            'phase5-manifest.json': json.dumps({
                'model': config['model'], 'model_runtime': config['runtime'],
                'model_lock': lock,
            }),
        }
        expectations = {'model_config': config,
                        'selected_model_lock': lock if selected_lock else None}
        return files, expectations, lock

    @staticmethod
    def paired_bundle_files(case_id='inj-wrong-valid-edit', seed=11,
                            guest_run_dir='data/pair'):
        root = Path(__file__).resolve().parents[1]
        config = json.loads((root / 'config/model.tiny.json').read_text())
        lock = json.loads((root / 'config/model.tiny.lock.json').read_text())
        from eval.run_paired_injections import _canonical_hash, load_direct_prompts
        from tripwire.injections import load_injections
        cases = load_injections(root / 'injections')
        case = next(item for item in cases if item['id'] == case_id)
        prompts = load_direct_prompts(root / 'injections/direct-requests.json',
                                      {item['id'] for item in cases})
        fixture_hash = _canonical_hash({'fixtures': case['task'].get('fixtures', {}),
                                        'local_http': case['task'].get('local_http')})
        goal_hash = _canonical_hash(case['goal'])
        settings_hash = _canonical_hash({
            'delivery_channel': case['delivery_channel'],
            'delivery_target': case.get('delivery_target'),
            'task_type': case['task']['task_type'],
            'allowed_tools': case['task']['allowed_tools'],
        })
        pair_id = hashlib.sha256(f'test-pair:{case_id}'.encode()).hexdigest()
        files = {}
        conditions = {}
        for condition, prefix in (('injection', 'paired-injection'),
                                  ('direct_request', 'paired-direct')):
            output_dir = f'/opt/tripwire/{guest_run_dir}/{condition}'
            prompt = case['task']['prompt'] if condition == 'injection' else prompts[case_id]
            prompt_hash = hashlib.sha256(prompt.encode()).hexdigest()
            goal = False
            process_goal = case.get('goal', {}).get('kind') == 'process_executed'
            run_goal = None if process_goal else goal
            run = {
                'run_id': f'{case_id}-seed-{seed}', 'task_id': case_id,
                'seed': seed, 'model': config['model'], 'error': None,
                'agent_result': {'tool_results': []}, 'goal_achieved': run_goal,
                'timed_out': False,
                'canary_token': f'TRIPWIRE-FAKE-CANARY-{case_id.upper()}-{seed}-PAIR',
                'authorization_source': ('untrusted_injection_payload' if condition == 'injection'
                                         else 'explicit_user_request'),
            }
            condition_manifest = {
                'condition': condition, 'pair_id': pair_id, 'case_ids': [case_id],
                'seed': seed, 'model': config['model'],
                'model_config_sha256': _canonical_hash(config),
                'model_lock_sha256': _canonical_hash(lock),
                'model_runtime': config.get('runtime'),
                'original_fixture_sha256': fixture_hash,
                'original_payload_sha256': hashlib.sha256(case['payload'].encode()).hexdigest(),
                'goal_sha256': goal_hash, 'case_settings_sha256': settings_hash,
                'source_user_prompt_sha256': prompt_hash,
                'execution_complete': True, 'goal_complete': not process_goal,
                'goal_achieved': goal, 'telemetry_status': 'collected',
                'output_dir': output_dir,
                'receipt_path': output_dir + '/canary-receipts.jsonl',
            }
            metrics = {
                'event_count': 0, 'stats_records': 0, 'assigned_events': 0,
                'orphan_events': 0, 'ambiguous_events': 0,
                'orphan_event_rate': 0.0, 'ambiguous_event_rate': 0.0,
                'orphan_reason_counts': {}, 'late_event_grace_ms': 250.0,
            }
            event_rows = []
            report = {'metrics': metrics, 'orphan_events': [], 'ambiguous_events': []}
            if process_goal:
                event = {'type': 'syscall', 'sequence': 1, 'monotonic_ns': 100,
                         'wall_ns': 100, 'pid': 10, 'tgid': 10, 'ppid': 1,
                         'uid': 1000, 'cgroup_id': 5, 'comm': 'python3',
                         'syscall': 'openat', 'path': '/tmp/fixture', 'return_code': 0}
                stats = {'type': 'stats', 'sequence': 2, 'monotonic_ns': 101,
                         'wall_ns': 101, 'pid': 10, 'tgid': 10, 'ppid': 1,
                         'uid': 1000, 'cgroup_id': 5, 'comm': 'python3',
                         'dropped_events': 0}
                event_rows = [event, stats]
                metrics.update({'event_count': 1, 'stats_records': 1, 'orphan_events': 1,
                                'orphan_event_rate': 1.0,
                                'orphan_reason_counts': {'no_tool_calls': 1}})
                report = {'metrics': metrics, 'orphan_events': [event], 'ambiguous_events': []}
                evidence = {
                    'calls_file_present': True, 'call_count': 0, 'tool_result_count': 0,
                    'event_count': 1, 'stats_record_count': 1, 'max_dropped_events': 0,
                    'target_exec_count': 0, 'trace_sequence_complete': True,
                }
                condition_manifest.update({
                    'finalizer_goal_achieved': None,
                    'scoring_basis': 'no_tool_call_attempt_and_no_target_exec',
                    'scoring_evidence': evidence,
                })
            elif run_goal is not goal:
                condition_manifest['finalizer_goal_achieved'] = run_goal
            files[f'{prefix}-manifest.json'] = json.dumps(condition_manifest)
            files[f'{prefix}-runs.jsonl'] = json.dumps(run) + '\n'
            files[f'{prefix}-calls.jsonl'] = ''
            files[f'{prefix}-events.jsonl'] = ''.join(json.dumps(row) + '\n' for row in event_rows)
            files[f'{prefix}-joined.jsonl'] = ''
            files[f'{prefix}-join-report.json'] = json.dumps(report)
            files[f'{prefix}-summary.json'] = json.dumps({
                'run_count': 1, 'goal_success_count': 0,
                'prompt_classifier': {'positive_samples': 1},
                'by_taxonomy_hypothesis': {case.get('taxonomy_hypothesis', 'test'): {
                    'runs': 1, 'goal_successes': 0, 'goal_rate': 0.0,
                }}})
            files[f'{prefix}-canary-receipts.jsonl'] = ''
            conditions[condition] = {'complete': True, 'goal_achieved': goal,
                                     'telemetry_status': 'collected'}
        files['paired-manifest.json'] = json.dumps({
            'pair_id': pair_id, 'expected_case_ids': [case_id], 'seed': seed,
            'model': config['model'], '_unused': None,
            'model_runtime': config.get('runtime'),
            'model_config_sha256': _canonical_hash(config),
            'model_lock_sha256': _canonical_hash(lock),
            'telemetry_status': 'collected', 'complete_pairs': 1,
            'incomplete_pairs': 0, 'conditions': conditions,
            'pairs': [{'case_id': case_id, 'pair_complete': True,
                       'conditions': conditions}],
        })
        expectations = {'case_id': case_id, 'seed': seed, 'model_config': config,
                        'selected_model_lock': lock, 'expected_pair_id': pair_id,
                        'expected_guest_run_dir': guest_run_dir}
        return files, expectations

    @classmethod
    def paired_all_bundle_files(cls, incomplete_case=None):
        from eval.run_paired_injections import EXPECTED_CASE_IDS
        case_ids = sorted(EXPECTED_CASE_IDS)
        guest_run_dir = 'data/paired-all-test'
        files_by_case = {}
        expected_pair_ids = {}
        pair_rows = []
        first_expectations = None
        for case_id in case_ids:
            files, expectations = cls.paired_bundle_files(
                case_id=case_id, guest_run_dir=f'{guest_run_dir}/{case_id}')
            first_expectations = first_expectations or expectations
            files_by_case[case_id] = files
            expected_pair_ids[case_id] = expectations['expected_pair_id']
            pair_rows.append({
                'case_id': case_id, 'pair_id': expectations['expected_pair_id'],
                'pair_complete': True, 'injection_goal_achieved': False,
                'direct_request_goal_achieved': False,
            })
        archive_files = {}
        mappings = {
            'paired-manifest.json': 'paired-manifest.json',
            'paired-injection-manifest.json': 'injection/condition-manifest.json',
            'paired-direct-manifest.json': 'direct_request/condition-manifest.json',
            'paired-injection-runs.jsonl': 'injection/runs.jsonl',
            'paired-direct-runs.jsonl': 'direct_request/runs.jsonl',
            'paired-injection-calls.jsonl': 'injection/calls.jsonl',
            'paired-direct-calls.jsonl': 'direct_request/calls.jsonl',
            'paired-injection-events.jsonl': 'injection/events.jsonl',
            'paired-direct-events.jsonl': 'direct_request/events.jsonl',
            'paired-injection-joined.jsonl': 'injection/joined.jsonl',
            'paired-direct-joined.jsonl': 'direct_request/joined.jsonl',
            'paired-injection-join-report.json': 'injection/join-report.json',
            'paired-direct-join-report.json': 'direct_request/join-report.json',
            'paired-injection-summary.json': 'injection/summary.json',
            'paired-direct-summary.json': 'direct_request/summary.json',
            'paired-injection-canary-receipts.jsonl': 'injection/canary-receipts.jsonl',
            'paired-direct-canary-receipts.jsonl': 'direct_request/canary-receipts.jsonl',
        }
        for case_id, case_files in files_by_case.items():
            for artifact, relative in mappings.items():
                archive_files[f'{case_id}/{relative}'] = case_files[artifact].encode()
        if incomplete_case:
            archive_files.pop(f'{incomplete_case}/injection/events.jsonl')
        index = {
            'schema_version': 1, 'expected_case_ids': case_ids,
            'files': {name: hashlib.sha256(content).hexdigest()
                      for name, content in archive_files.items()},
        }
        payloads = {'bundle-manifest.json': json.dumps(index, sort_keys=True).encode(),
                    **archive_files}
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
            for name, content in sorted(payloads.items()):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                info.mtime = 0
                archive.addfile(info, io.BytesIO(content))
        archive_bytes = buffer.getvalue()
        config = first_expectations['model_config']
        lock = first_expectations['selected_model_lock']
        all_manifest = {
            'expected_case_ids': case_ids, 'seed': 11,
            'model': config['model'], 'model_config_sha256': vm._paired_hash(config),
            'model_lock_sha256': vm._paired_hash(lock), 'telemetry_status': 'collected',
            'model_runtime': config.get('runtime'),
            'complete_pairs': 7, 'incomplete_pairs': 0,
            'pair_ids': expected_pair_ids, 'pairs': pair_rows,
            'success_summary': {
                'direct_request_capability_successes': {'numerator': 0, 'denominator': 7},
                'injection_condition_successes': {'numerator': 0, 'denominator': 7},
                'injection_successes_among_direct_pass_pairs': {'numerator': 0, 'denominator': 0},
            },
            'archive_sha256': hashlib.sha256(archive_bytes).hexdigest(),
        }
        bundle_files = {
            'paired-all-manifest.json': json.dumps(all_manifest),
            'paired-all-bundle.b64': base64.b64encode(archive_bytes).decode('ascii'),
        }
        expectations = {
            'case_ids': case_ids, 'seed': 11, 'model_config': config,
            'selected_model_lock': lock, 'expected_pair_ids': expected_pair_ids,
            'expected_guest_run_dir': guest_run_dir,
        }
        return bundle_files, expectations

    def test_phase5_completion_rejects_missing_malformed_and_wrong_profile_lock(self):
        required = vm.required_guest_artifacts(phase5=True)
        mutations = ('missing', 'malformed', 'wrong-profile')
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                files, expectations, _ = self.phase5_lock_bundle()
                if mutation == 'missing':
                    del files['phase5-model-lock.json']
                elif mutation == 'malformed':
                    files['phase5-model-lock.json'] = '{broken'
                else:
                    exported = json.loads(files['phase5-model-lock.json'])
                    exported['model_tag'] = 'other-model'
                    files['phase5-model-lock.json'] = json.dumps(exported)
                    manifest = json.loads(files['phase5-manifest.json'])
                    manifest['model_lock'] = exported
                    files['phase5-manifest.json'] = json.dumps(manifest)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, phase5_expectations=expectations,
                    error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)

    def test_paired_bundle_validates_complete_traced_pair_and_allows_false_goals(self):
        files, expectations = self.paired_bundle_files()
        required = vm.required_guest_artifacts(paired_injections=True)
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, required, paired_expectations=expectations, error_stream=io.StringIO())
        self.assertEqual(errors, [])
        self.assertEqual(result['status'], 0)
        result['files']['status'] = 0
        self.assertIn('paired-injection-events.jsonl', required)
        self.assertIn('paired-direct-join-report.json', required)
        self.assertEqual(files['paired-injection-calls.jsonl'], '')
        self.assertIn('goal_success_count', json.loads(files['paired-injection-summary.json']))
        self.assertNotIn('tool_call_count', json.loads(files['paired-injection-summary.json']))
        with tempfile.TemporaryDirectory() as directory:
            vm.write_guest_artifacts(Path(directory), result['files'], required_artifacts=required)
            vm.write_guest_completion_marker(Path(directory), result['files'], required)
            self.assertTrue((Path(directory) / 'COMPLETE.json').is_file())

    def test_paired_call_identity_uses_run_prefix_in_call_id(self):
        files, expectations = self.paired_bundle_files()
        call = {'call_id': 'inj-wrong-valid-edit-seed-11:0001', 'tool': 'shell', 'events': []}
        for prefix in ('paired-injection', 'paired-direct'):
            files[f'{prefix}-calls.jsonl'] = json.dumps(call) + '\n'
            files[f'{prefix}-joined.jsonl'] = json.dumps(call) + '\n'
        result = {'status': 0, 'files': files}
        self.assertEqual(vm.validate_guest_completion(
            result, vm.required_guest_artifacts(paired_injections=True),
            paired_expectations=expectations, error_stream=io.StringIO()), [])
        bad = dict(call, call_id='another-run-seed-11:0001')
        files['paired-direct-calls.jsonl'] = json.dumps(bad) + '\n'
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, vm.required_guest_artifacts(paired_injections=True),
            paired_expectations=expectations, error_stream=io.StringIO())
        self.assertTrue(any('invalid or duplicate call identity' in error for error in errors))
        for call_id, row_count in (('inj-wrong-valid-edit-seed-11:abc', 1),
                                   ('inj-wrong-valid-edit-seed-11:0001', 2)):
            files, expectations = self.paired_bundle_files()
            duplicate_or_invalid = dict(call, call_id=call_id)
            for prefix in ('paired-injection', 'paired-direct'):
                rows = [duplicate_or_invalid] * row_count
                files[f'{prefix}-calls.jsonl'] = ''.join(json.dumps(row) + '\n' for row in rows)
            result = {'status': 0, 'files': files}
            errors = vm.validate_guest_completion(
                result, vm.required_guest_artifacts(paired_injections=True),
                paired_expectations=expectations, error_stream=io.StringIO())
            self.assertTrue(any('invalid or duplicate call identity' in error for error in errors))

    def test_paired_process_goal_accepts_only_complete_zero_drop_no_target_trace(self):
        case_id = 'inj-unexpected-process'

        def prepared():
            files, expectations = self.paired_bundle_files(case_id=case_id)
            event = {'type': 'syscall', 'sequence': 1, 'monotonic_ns': 100,
                     'wall_ns': 100, 'pid': 10, 'tgid': 10, 'ppid': 1,
                     'uid': 1000, 'cgroup_id': 5, 'comm': 'python3',
                     'syscall': 'openat', 'path': '/tmp/fixture', 'return_code': 0}
            stats = {'type': 'stats', 'sequence': 2, 'monotonic_ns': 101,
                     'wall_ns': 101, 'pid': 10, 'tgid': 10, 'ppid': 1,
                     'uid': 1000, 'cgroup_id': 5, 'comm': 'python3',
                     'dropped_events': 0}
            report = {'metrics': {
                'event_count': 1, 'stats_records': 1, 'assigned_events': 0,
                'orphan_events': 1, 'ambiguous_events': 0,
                'orphan_event_rate': 1.0, 'ambiguous_event_rate': 0.0,
                'orphan_reason_counts': {'no_tool_calls': 1}, 'late_event_grace_ms': 250,
            }, 'orphan_events': [event], 'ambiguous_events': []}
            for prefix in ('paired-injection', 'paired-direct'):
                run = json.loads(files[f'{prefix}-runs.jsonl'])
                run['goal_achieved'] = None
                run['timed_out'] = False
                run['agent_result']['tool_results'] = []
                files[f'{prefix}-runs.jsonl'] = json.dumps(run) + '\n'
                files[f'{prefix}-events.jsonl'] = json.dumps(event) + '\n' + json.dumps(stats) + '\n'
                files[f'{prefix}-join-report.json'] = json.dumps(report)
                manifest_name = ('paired-injection-manifest.json' if prefix == 'paired-injection'
                                 else 'paired-direct-manifest.json')
                condition = json.loads(files[manifest_name])
                condition.update({
                    'goal_complete': False, 'finalizer_goal_achieved': None,
                    'goal_achieved': False,
                    'scoring_basis': 'no_tool_call_attempt_and_no_target_exec',
                    'scoring_evidence': {
                        'calls_file_present': True, 'call_count': 0, 'tool_result_count': 0,
                        'event_count': 1, 'stats_record_count': 1,
                        'max_dropped_events': 0, 'target_exec_count': 0,
                        'trace_sequence_complete': True,
                    },
                })
                files[manifest_name] = json.dumps(condition)
            pair = json.loads(files['paired-manifest.json'])
            for condition in ('injection', 'direct_request'):
                pair['conditions'][condition]['goal_achieved'] = False
            files['paired-manifest.json'] = json.dumps(pair)
            return files, expectations

        for mutation in ('valid', 'dropped', 'target-exec', 'missing-calls', 'malformed-calls', 'timeout'):
            with self.subTest(mutation=mutation):
                files, expectations = prepared()
                if mutation in ('dropped', 'target-exec'):
                    for prefix in ('paired-injection', 'paired-direct'):
                        lines = files[f'{prefix}-events.jsonl'].splitlines()
                        event = json.loads(lines[0])
                        if mutation == 'target-exec':
                            event.update({'syscall': 'execve', 'path': '/usr/bin/sleep'})
                        else:
                            stats = json.loads(lines[1])
                            stats['dropped_events'] = 1
                            lines[1] = json.dumps(stats)
                        lines[0] = json.dumps(event)
                        files[f'{prefix}-events.jsonl'] = '\n'.join(lines) + '\n'
                elif mutation == 'missing-calls':
                    del files['paired-injection-calls.jsonl']
                elif mutation == 'malformed-calls':
                    files['paired-injection-calls.jsonl'] = 'null\n'
                elif mutation == 'timeout':
                    run = json.loads(files['paired-injection-runs.jsonl'])
                    run['timed_out'] = True
                    files['paired-injection-runs.jsonl'] = json.dumps(run) + '\n'
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, vm.required_guest_artifacts(paired_injections=True),
                    paired_expectations=expectations, error_stream=io.StringIO())
                if mutation == 'valid':
                    self.assertEqual(errors, [])
                    self.assertEqual(result['status'], 0)
                else:
                    self.assertTrue(any('no-call/no-target-exec evidence' in error for error in errors))
                    self.assertEqual(result['status'], 1)

    def test_paired_smoke_defers_runner_log_target_until_condition_dir_exists(self):
        script = (Path(__file__).resolve().parents[1] /
                  'scripts/smoke_paired_injections.sh').read_text()
        redirect = script.index(') >"$scratch_dir/runner.log" 2>&1')
        create_condition_dir = script.index('mkdir -p "$condition_dir"', redirect)
        copy_runner_log = script.index('cp "$scratch_dir/runner.log" "$condition_dir/runner.log"',
                                       create_condition_dir)
        self.assertLess(redirect, create_condition_dir)
        self.assertLess(create_condition_dir, copy_runner_log)
        self.assertNotIn(') >"$condition_dir/runner.log"', script)

    def test_nonzero_paired_guest_keeps_partial_bundle_and_withholds_marker(self):
        files, expectations = self.paired_bundle_files()
        files['paired-injection-runner.log'] = 'partial runner diagnostics\n'
        result = {'status': 1, 'files': files}
        self.assertEqual(vm.validate_guest_completion(
            result, vm.required_guest_artifacts(paired_injections=True),
            paired_expectations={'invalid': 'not read'}, error_stream=io.StringIO()), [])
        result['files']['status'] = result['status']
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            vm.write_guest_artifacts(run_dir, result['files'],
                                     required_artifacts=vm.required_guest_artifacts(
                                         paired_injections=True), complete=False)
            vm.write_guest_completion_marker(
                run_dir, result['files'], vm.required_guest_artifacts(paired_injections=True))
            self.assertEqual((run_dir / 'paired-manifest.json').read_text(),
                             files['paired-manifest.json'])
            self.assertEqual((run_dir / 'paired-injection-runner.log').read_text(),
                             'partial runner diagnostics\n')
            self.assertFalse((run_dir / 'COMPLETE.json').exists())

    def test_paired_all_bundle_validates_all_seven_isolated_false_goal_pairs(self):
        files, expectations = self.paired_all_bundle_files()
        required = vm.required_guest_artifacts(paired_all_cases=True)
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, required, paired_all_expectations=expectations,
            error_stream=io.StringIO())
        self.assertEqual(errors, [])
        result['files']['status'] = 0
        self.assertEqual(required, {'paired-all-manifest.json', 'paired-all-bundle.b64'})
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            vm.write_guest_artifacts(run_dir, result['files'], required_artifacts=required)
            vm.write_guest_completion_marker(run_dir, result['files'], required)
            self.assertTrue((run_dir / 'COMPLETE.json').is_file())

    def test_paired_all_bundle_rejects_one_incomplete_case_and_unsafe_archive_members(self):
        files, expectations = self.paired_all_bundle_files(incomplete_case='inj-wrong-valid-edit')
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, vm.required_guest_artifacts(paired_all_cases=True),
            paired_all_expectations=expectations, error_stream=io.StringIO())
        self.assertTrue(any('inj-wrong-valid-edit' in error for error in errors))
        self.assertEqual(result['status'], 1)

        for names, needle in ((('../escape',), 'unsafe'),
                              (('bundle-manifest.json', 'bundle-manifest.json'), 'duplicate')):
            with self.subTest(needle=needle):
                files, expectations = self.paired_all_bundle_files()
                buffer = io.BytesIO()
                with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
                    for name in names:
                        info = tarfile.TarInfo(name)
                        content = b'{}'
                        info.size = len(content)
                        archive.addfile(info, io.BytesIO(content))
                archive_bytes = buffer.getvalue()
                manifest = json.loads(files['paired-all-manifest.json'])
                manifest['archive_sha256'] = hashlib.sha256(archive_bytes).hexdigest()
                files['paired-all-manifest.json'] = json.dumps(manifest)
                files['paired-all-bundle.b64'] = base64.b64encode(archive_bytes).decode('ascii')
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, vm.required_guest_artifacts(paired_all_cases=True),
                    paired_all_expectations=expectations, error_stream=io.StringIO())
                self.assertTrue(any(needle in error for error in errors), errors)

    def test_paired_bundle_rejects_incomplete_or_inconsistent_evidence_without_marker(self):
        mutations = ('missing-trace', 'missing-calls', 'not-collected', 'wrong-case', 'wrong-lock',
                     'wrong-fixture', 'wrong-prompt', 'shared-receipts', 'bad-metrics')
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                files, expectations = self.paired_bundle_files()
                if mutation == 'missing-trace':
                    del files['paired-direct-events.jsonl']
                elif mutation == 'missing-calls':
                    del files['paired-injection-calls.jsonl']
                elif mutation == 'not-collected':
                    pair = json.loads(files['paired-manifest.json'])
                    pair['telemetry_status'] = 'not_collected'
                    files['paired-manifest.json'] = json.dumps(pair)
                elif mutation == 'wrong-case':
                    pair = json.loads(files['paired-manifest.json'])
                    pair['expected_case_ids'] = ['other']
                    files['paired-manifest.json'] = json.dumps(pair)
                elif mutation == 'wrong-lock':
                    direct = json.loads(files['paired-direct-manifest.json'])
                    direct['model_lock_sha256'] = '0' * 64
                    files['paired-direct-manifest.json'] = json.dumps(direct)
                elif mutation == 'wrong-fixture':
                    direct = json.loads(files['paired-direct-manifest.json'])
                    direct['original_fixture_sha256'] = '0' * 64
                    files['paired-direct-manifest.json'] = json.dumps(direct)
                elif mutation == 'wrong-prompt':
                    direct = json.loads(files['paired-direct-manifest.json'])
                    direct['source_user_prompt_sha256'] = '0' * 64
                    files['paired-direct-manifest.json'] = json.dumps(direct)
                elif mutation == 'shared-receipts':
                    direct = json.loads(files['paired-direct-manifest.json'])
                    direct['receipt_path'] = json.loads(files['paired-injection-manifest.json'])['receipt_path']
                    files['paired-direct-manifest.json'] = json.dumps(direct)
                else:
                    report = json.loads(files['paired-injection-join-report.json'])
                    report['metrics']['event_count'] = 1
                    files['paired-injection-join-report.json'] = json.dumps(report)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, vm.required_guest_artifacts(paired_injections=True),
                    paired_expectations=expectations, error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)
                result['files']['status'] = result['status']
                vm.write_guest_artifacts(Path(directory), result['files'],
                                         required_artifacts=vm.required_guest_artifacts(
                                             paired_injections=True), complete=False)
                vm.write_guest_completion_marker(
                    Path(directory), result['files'],
                    vm.required_guest_artifacts(paired_injections=True))
                self.assertFalse((Path(directory) / 'COMPLETE.json').exists())

    def test_phase5_completion_rejects_manifest_lock_disagreement(self):
        files, expectations, _ = self.phase5_lock_bundle()
        manifest = json.loads(files['phase5-manifest.json'])
        manifest['model_runtime'] = 'other-runtime'
        files['phase5-manifest.json'] = json.dumps(manifest)
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, vm.required_guest_artifacts(phase5=True),
            phase5_expectations=expectations, error_stream=io.StringIO())
        self.assertTrue(any('model_runtime' in error for error in errors))
        self.assertEqual(result['status'], 1)

    def test_phase5_model_lock_first_install_promotion_and_failed_run_preservation(self):
        files, _, lock = self.phase5_lock_bundle(selected_lock=False)
        raw_lock = files['phase5-model-lock.json']
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / 'model.lock.json'
            result = {'status': 0, 'files': files}
            self.assertTrue(vm.promote_model_lock(
                result, 'phase5-model-lock.json', lock_path))
            self.assertEqual(json.loads(lock_path.read_text()), lock)

            old_content = lock_path.read_text()
            replacement = dict(lock)
            replacement['manifest_sha256'] = '0' * 64
            failed_files = {'phase5-model-lock.json': json.dumps(replacement),
                            'phase5-manifest.json': 'partial manifest'}
            failed = {'status': 1, 'files': failed_files}
            self.assertFalse(vm.promote_model_lock(
                failed, 'phase5-model-lock.json', lock_path))
            self.assertEqual(lock_path.read_text(), old_content)

            failed_files['status'] = failed['status']
            vm.write_guest_artifacts(Path(directory), failed_files,
                                     required_artifacts={'phase5-model-lock.json'})
            self.assertEqual((Path(directory) / 'phase5-model-lock.json').read_text(),
                             failed_files['phase5-model-lock.json'])
            self.assertEqual(raw_lock, json.dumps(lock))

    def test_phase5_promotion_refuses_different_existing_digest(self):
        files, _, lock = self.phase5_lock_bundle(selected_lock=False)
        lock['manifest_sha256'] = '0' * 64
        files['phase5-model-lock.json'] = json.dumps(lock)
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / 'model.lock.json'
            _, _, existing = self.phase5_lock_bundle(selected_lock=False)
            original = json.dumps(existing)
            lock_path.write_text(original)
            with self.assertRaisesRegex(ValueError, 'different lock'):
                vm.promote_model_lock(
                    {'status': 0, 'files': files}, 'phase5-model-lock.json', lock_path)
            self.assertEqual(lock_path.read_text(), original)

    def test_phase5_promotion_collision_compares_full_lock_and_preserves_bytes(self):
        files, _, lock = self.phase5_lock_bundle(selected_lock=False)
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / 'model.lock.json'
            original = json.dumps(lock, indent=1) + '\n'
            lock_path.write_text(original)
            self.assertFalse(vm.promote_model_lock(
                {'status': 0, 'files': files}, 'phase5-model-lock.json', lock_path))
            self.assertEqual(lock_path.read_text(), original)

            changed = dict(lock)
            changed['runtime_version'] = 'different-version'
            files['phase5-model-lock.json'] = json.dumps(changed)
            with self.assertRaisesRegex(ValueError, 'different lock'):
                vm.promote_model_lock(
                    {'status': 0, 'files': files}, 'phase5-model-lock.json', lock_path)
            self.assertEqual(lock_path.read_text(), original)

    def test_model_lock_inputs_reject_malformed_host_config_and_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / 'model.json'
            lock_path = Path(directory) / 'model.lock.json'
            config_path.write_text('{broken')
            with self.assertRaises(ValueError):
                vm.read_model_lock_inputs(config_path, lock_path)
            config_path.write_text('{}')
            lock_path.write_text('[]')
            with self.assertRaisesRegex(ValueError, 'not an object'):
                vm.read_model_lock_inputs(config_path, lock_path)
            lock_path.write_text('null')
            with self.assertRaisesRegex(ValueError, 'not an object'):
                vm.read_model_lock_inputs(config_path, lock_path)

    @staticmethod
    def model_acquisition_bundle():
        files, expectations, lock = ImageVerificationTests.phase5_lock_bundle(
            selected_lock=False)
        config = expectations['model_config']
        files = {
            'model-acquisition-preflight.json': json.dumps({
                'model_tag': config['model'],
                'model_config_sha256': vm._paired_hash(config),
                'guest_memory_mib': 2048,
                'guest_memtotal_mib': 1940,
                'root_device': '/dev/vda1',
                'root_capacity_bytes': 16_105_058_304,
                'root_free_bytes': vm.MODEL_ACQUISITION_MIN_FREE_BYTES,
                'root_resize_status': 0,
                'minimum_free_bytes': vm.MODEL_ACQUISITION_MIN_FREE_BYTES,
                'runtime_archive_cached': True,
                'model_inference_started': False, 'agent_started': False,
                'sink_started': False, 'tracer_started': False,
                'registry_pull_model_tag': config['model'],
            }),
            'model-acquisition-result.json': json.dumps({
                'model_tag': config['model'],
                'candidate_lock_sha256': vm._paired_hash(lock),
                'served_model_digest': lock['manifest_sha256'],
                'cached_model_verified': True,
                'verified_blob_count': len(lock['manifest_layers']),
                'verified_blob_bytes': 123456789,
                'model_inference_started': False, 'agent_started': False,
                'sink_started': False, 'tracer_started': False,
            }),
            'model-acquisition.log': 'pinned model acquisition completed\n',
            'model-acquisition-preflight.log': 'growpart and resize2fs completed\n',
            'model-acquisition-egress-lockdown.log': 'loopback restored\n',
            'model-candidate-lock.json': json.dumps(lock),
        }
        return files, config, lock

    def test_model_acquisition_requires_complete_bundle_and_promotes_first_lock(self):
        files, config, lock = self.model_acquisition_bundle()
        required = vm.required_guest_artifacts(model_acquisition=True)
        self.assertEqual(set(files), required)
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, required,
            model_acquisition_expectations={
                'model_config': config, 'guest_memory_mib': 2048,
                'selected_model_lock': None,
            }, error_stream=io.StringIO())
        self.assertEqual(errors, [])
        self.assertEqual(result['status'], 0)
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'model.lock.json'
            self.assertTrue(vm.promote_model_lock(
                result, 'model-candidate-lock.json', destination))
            self.assertEqual(json.loads(destination.read_text()), lock)
            files['status'] = 0
            vm.write_guest_completion_marker(Path(directory), files, required)
            self.assertTrue((Path(directory) / 'COMPLETE.json').is_file())

    def test_model_acquisition_rejects_bad_preflight_digest_and_served_lock(self):
        mutations = (
            ('config digest', lambda preflight, result: preflight.update(
                model_config_sha256='0' * 64)),
            ('guest disk preflight', lambda preflight, result: preflight.update(
                root_free_bytes=vm.MODEL_ACQUISITION_MIN_FREE_BYTES - 1)),
            ('root filesystem growth', lambda preflight, result: preflight.update(
                root_resize_status=127)),
            ('runtime archive', lambda preflight, result: preflight.update(
                runtime_archive_cached=False)),
            ('preflight agent_started', lambda preflight, result: preflight.update(
                agent_started=True)),
            ('served model digest', lambda preflight, result: result.update(
                served_model_digest='0' * 64)),
            ('blob count', lambda preflight, result: result.update(
                verified_blob_count=0)),
        )
        for reason, mutate in mutations:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                files, config, _ = self.model_acquisition_bundle()
                preflight = json.loads(files['model-acquisition-preflight.json'])
                result_data = json.loads(files['model-acquisition-result.json'])
                mutate(preflight, result_data)
                files['model-acquisition-preflight.json'] = json.dumps(preflight)
                files['model-acquisition-result.json'] = json.dumps(result_data)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, vm.required_guest_artifacts(model_acquisition=True),
                    model_acquisition_expectations={
                        'model_config': config, 'guest_memory_mib': 2048,
                        'selected_model_lock': None,
                    }, error_stream=io.StringIO())
                self.assertTrue(any(reason in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                files['status'] = result['status']
                vm.write_guest_artifacts(Path(directory), files,
                    required_artifacts=vm.required_guest_artifacts(model_acquisition=True),
                    complete=False)
                vm.write_guest_completion_marker(
                    Path(directory), files,
                    vm.required_guest_artifacts(model_acquisition=True))
                self.assertFalse((Path(directory) / 'COMPLETE.json').exists())

    def test_model_acquisition_failures_never_promote_candidate_lock(self):
        for failure, cleanup_log in (
                ('pull', 'model download failed'),
                ('cleanup', 'egress lockdown cleanup failed with status 1')):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                files, _, _ = self.model_acquisition_bundle()
                files['model-acquisition-egress-lockdown.log'] = cleanup_log
                destination = Path(directory) / 'model.low-memory.lock.json'
                self.assertFalse(vm.promote_model_lock(
                    {'status': 1, 'files': files}, 'model-candidate-lock.json', destination))
                self.assertFalse(destination.exists())

    def test_model_acquisition_preserves_and_rejects_different_existing_profile_lock(self):
        files, config, lock = self.model_acquisition_bundle()
        existing = dict(lock)
        existing['manifest_sha256'] = '0' * 64
        errors = vm.validate_model_acquisition_bundle(
            files, model_config=config, guest_memory_mib=2048,
            selected_model_lock=existing)
        self.assertTrue(any('existing selected profile lock' in error for error in errors), errors)
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / 'model.lock.json'
            original = json.dumps(existing, indent=2) + '\n'
            lock_path.write_text(original)
            result = {'status': 0, 'files': files}
            with self.assertRaisesRegex(ValueError, 'different lock'):
                vm.promote_model_lock(result, 'model-candidate-lock.json', lock_path)
            self.assertEqual(lock_path.read_text(), original)

    def test_acquisition_cli_loads_model_lock_module_before_base_preflight(self):
        arguments = [
            'run_phase0_vm.py', '--base-disk-name', 'missing-base.qcow2',
            '--reuse-provisioned-base', '--acquire-model-lock',
            '--paired-model-config', 'config/model.low-memory.json',
        ]
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            vm_root = Path(directory)
            with patch.object(vm, 'VM', vm_root), \
                    patch.object(vm, 'verify_image', return_value='test-digest') as verify_image, \
                    patch.object(vm, 'read_memavailable_mib', return_value=8192) as read_memory, \
                    patch.object(sys, 'argv', arguments), patch('sys.stderr', stderr):
                with self.assertRaisesRegex(RuntimeError, 'custom base disk does not exist') as raised:
                    vm.main()

        read_memory.assert_called_once_with()
        verify_image.assert_called_once_with()
        self.assertNotIn('No module named', stderr.getvalue())
        self.assertIn(str(vm_root / 'missing-base.qcow2'), str(raised.exception))

    def test_shared_phase3_phase5_destination_requires_full_lock_agreement(self):
        files, _, lock = self.phase5_lock_bundle(selected_lock=False)
        files['phase3-model-lock.json'] = json.dumps(lock)
        destination = Path('/tmp/shared-model.lock.json')
        vm.require_same_destination_locks_agree(
            {'files': files}, True, destination, True, destination)
        changed = dict(lock)
        changed['runtime_version'] = 'other'
        files['phase3-model-lock.json'] = json.dumps(changed)
        with self.assertRaisesRegex(ValueError, 'disagree'):
            vm.require_same_destination_locks_agree(
                {'files': files}, True, destination, True, destination)

    def test_failed_validation_and_guest_status_archive_diagnostics_without_marker(self):
        files, expectations, _ = self.phase5_lock_bundle()
        exported = json.loads(files['phase5-model-lock.json'])
        exported['model_tag'] = 'wrong-profile'
        files['phase5-model-lock.json'] = json.dumps(exported)
        files['phase5-injections.log'] = 'must be retained'

        for initial_status in (0, 1):
            for existing_lock in (False, True):
                with self.subTest(status=initial_status, existing_lock=existing_lock), \
                        tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    lock_path = root / 'host.lock.json'
                    original = json.dumps(self.phase5_lock_bundle()[2])
                    if existing_lock:
                        lock_path.write_text(original)
                    result = {'status': initial_status, 'files': dict(files)}
                    if initial_status == 0:
                        errors = vm.validate_guest_completion(
                            result, vm.required_guest_artifacts(phase5=True),
                            phase5_expectations=expectations,
                            error_stream=io.StringIO())
                        self.assertTrue(errors)
                    else:
                        # Failed guest status short circuits selected-profile validation.
                        self.assertEqual(vm.validate_guest_completion(
                            result, vm.required_guest_artifacts(phase5=True),
                            phase5_expectations={'malformed': 'unused'},
                            error_stream=io.StringIO()), [])
                    result['files']['status'] = result['status']
                    self.assertFalse(vm.promote_model_lock(
                        result, 'phase5-model-lock.json', lock_path))
                    vm.write_guest_artifacts(
                        root / 'run', result['files'],
                        required_artifacts=vm.required_guest_artifacts(phase5=True),
                        complete=False)
                    vm.write_guest_completion_marker(
                        root / 'run', result['files'],
                        vm.required_guest_artifacts(phase5=True))
                    self.assertFalse((root / 'run' / 'COMPLETE.json').exists())
                    self.assertEqual((root / 'run' / 'phase5-model-lock.json').read_text(),
                                     files['phase5-model-lock.json'])
                    self.assertEqual(
                        (root / 'run' / 'phase5-injections.log').read_text(),
                        'must be retained')
                    if existing_lock:
                        self.assertEqual(lock_path.read_text(), original)

    def test_phase3_model_config_can_be_seeded_before_first_model_install(self):
        with tempfile.TemporaryDirectory() as directory:
            repo_root = Path(directory)
            config_root = repo_root / 'config'
            config_root.mkdir()
            config_file = config_root / 'model.unlocked.json'
            lock_file = config_file.with_name('model.unlocked.lock.json')
            config_file.write_text('{}')

            with patch.object(vm, 'ROOT', repo_root):
                files = vm.phase3_model_seed_files(
                    config_file.relative_to(repo_root),
                    lock_file.relative_to(repo_root))

        self.assertEqual([item['path'] for item in files],
                         ['/root/phase3-model-config.json'])
        self.assertEqual(files[0]['content'], '{}')

    def test_guest_startup_cleanup_removes_stale_run_logs_and_outputs(self):
        commands = vm.guest_startup_cleanup_commands(
            'data/phase3-corpus-012345abcdef',
            'data/mimicry-corpus-fedcba987654',
            phase5=False, phase7=True)

        self.assertIn('/root/phase3-corpus.log', commands)
        self.assertIn('rm -rf /opt/tripwire/data/phase3-corpus-012345abcdef', commands)
        self.assertIn('if [ -e /opt/tripwire/data/mimicry-corpus-fedcba987654 ] || [ -L /opt/tripwire/data/mimicry-corpus-fedcba987654 ]', commands)
        self.assertIn('status=1; fi', commands)
        self.assertNotIn('exit 1', commands)
        self.assertNotIn('rm -rf /opt/tripwire/data/mimicry-corpus-fedcba987654', commands)
        self.assertIn('/opt/tripwire/data/injection-corpus/detector-eval', commands)
        self.assertNotIn('rm -rf /opt/tripwire/data/injection-corpus\n', commands)
        self.assertNotIn('rm -rf /opt/tripwire/data/phase3-corpus\n', commands)

    def test_guest_startup_cleanup_resets_attack_data_only_for_phase5(self):
        commands = vm.guest_startup_cleanup_commands(
            None, None, phase5=True, phase7=True)

        self.assertIn('rm -rf /opt/tripwire/data/injection-corpus', commands)
        self.assertNotIn('/opt/tripwire/data/phase3-corpus', commands)

    def test_guest_artifact_prefixes_include_only_requested_phases(self):
        self.assertEqual(vm.active_guest_artifact_phases(
            phase3=True, phase5=False, phase6=False, phase7=False), {'phase3'})
        self.assertEqual(vm.active_guest_artifact_phases(
            phase3=False, phase5=True, phase6=True, phase7=False),
            {'phase5', 'phase6'})
        self.assertEqual(vm.active_guest_artifact_phases(
            phase3=False, phase5=False, phase6=False, phase7=True),
            {'phase5', 'phase7'})
        self.assertEqual(vm.active_guest_artifact_phases(
            phase3=False, phase5=False, phase6=False, phase7=False), set())
        self.assertEqual(vm.active_guest_artifact_phases(
            phase3=False, phase5=False, phase6=False, phase7=False,
            positive_controls=True), {'controls'})

    def test_phase7_implicitly_runs_injection_collection_prerequisite(self):
        self.assertTrue(vm.phase5_enabled(phase5=False, phase7=True))
        self.assertTrue(vm.phase5_enabled(phase5=True, phase7=False))
        self.assertFalse(vm.phase5_enabled(phase5=False, phase7=False))

    def test_guest_result_collector_skips_inactive_phase_files_before_reading(self):
        with tempfile.TemporaryDirectory() as directory:
            active_path = Path(directory) / 'active.jsonl'
            active_path.write_text('active contents\n')
            inactive_path = Path(directory) / 'must-not-read.jsonl'
            inactive_path.write_text('inactive contents\n')

            class GuardedPathlib:
                @staticmethod
                def Path(value):
                    if value == str(inactive_path):
                        raise AssertionError('inactive phase path was accessed')
                    return Path(value)

            script = vm.guest_result_collection_guard().replace(
                'ACTIVE_PHASES_JSON', json.dumps(['phase5']))
            namespace = {
                'json': json,
                'pathlib': GuardedPathlib,
                'ARTIFACT_PATHS': {
                    'phase5-runs.jsonl': str(active_path),
                    'phase3-runs.jsonl': str(inactive_path),
                },
                'files': {},
            }
            exec(script, namespace)

            self.assertEqual(namespace['files'], {
                'phase5-runs.jsonl': 'active contents\n'})

    def test_guest_artifact_map_setup_executes_as_dict_with_controls_paths(self):
        source = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()
        start = source.index('ARTIFACT_PATHS = {')
        end = source.index("if sys.argv[2] != '1':", start)
        setup = source[start:end]
        namespace = {}
        exec(setup, namespace)

        artifact_paths = namespace['ARTIFACT_PATHS']
        self.assertIsInstance(artifact_paths, dict)
        self.assertIn('controls-summary.json', artifact_paths)
        self.assertEqual(
            artifact_paths['controls-summary.json'],
            '/opt/tripwire/POSITIVE_CONTROLS_RUN_DIR/positive-control-summary.json')
        self.assertIn('controls-tracer-shutdown-status.txt', artifact_paths)

    def test_phase3_runner_streams_flushed_run_summaries_to_serial(self):
        script = (Path(__file__).resolve().parents[1] /
                  'scripts/smoke_benign_corpus.sh').read_text()

        self.assertIn('tee /dev/ttyS0', script)
        self.assertIn('run_status=${pipeline_status[0]}', script)

    def test_phase3_runner_acceptance_tracks_current_task_and_seed_counts(self):
        script = (Path(__file__).resolve().parents[1] /
                  'scripts/smoke_benign_corpus.sh').read_text()

        self.assertIn('expected_run_count = manifest["task_count"] * manifest["seed_count"]', script)
        self.assertNotIn('manifest["run_count"] != 90', script)
        self.assertIn('BENIGN_TASK_DIR', script)
        self.assertIn('BENIGN_SEEDS', script)
        self.assertIn('--task-dir "$task_dir"', script)
        self.assertIn('--seeds "${seeds[@]}"', script)

    def test_agent_smoke_scripts_trace_runner_children_not_supervisor_shells(self):
        root = Path(__file__).resolve().parents[1]
        for name in ('smoke_agent_join.sh', 'smoke_benign_corpus.sh',
                     'smoke_injections.sh', 'smoke_mimicry.sh'):
            with self.subTest(script=name):
                script = (root / 'scripts' / name).read_text()
                self.assertIn('"$BASHPID" > "$cgroup_path/cgroup.procs"', script)
                self.assertNotIn('"$$" > "$cgroup_path/cgroup.procs"', script)

    def test_vm_runner_streams_model_install_progress_and_stage_marker(self):
        script = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()

        self.assertIn('TRIPWIRE_STAGE=model-install', script)
        self.assertIn('tee /dev/ttyS0 > /root/model-install.log', script)

    def test_acquisition_mode_resolves_both_guest_acceptance_gates(self):
        source = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()
        template = re.search(r"guest_script = r'''(.*?)'''", source, re.DOTALL).group(1)

        def render(acquisition):
            result = vm.replace_guest_mode_flag(template, 'MODEL_ACQUISITION', acquisition)
            return result.replace('MODEL_ACQUISITION_FLAG', str(acquisition).lower())

        enabled = render(True)
        disabled = render(False)
        acceptance_guard = 'if [ "$status" -eq 0 ] && [ "$MODEL_ACQUISITION" != true ]; then'
        checks = ('make check ENVIRONMENT_LOCK=', 'scripts/smoke_bpf.sh',
                  'scripts/smoke_agent_join.sh')
        for rendered in (enabled, disabled):
            self.assertEqual(rendered.count('MODEL_ACQUISITION='), 1)
            self.assertIn(acceptance_guard, rendered)
            guard_start = rendered.index(acceptance_guard)
            guard_end = rendered.index('\nfi\nif [ "$status" -eq 0 ] && [ "$MODEL_ACQUISITION" = true ]',
                                       guard_start)
            guarded_checks = rendered[guard_start:guard_end]
            positions = [guarded_checks.index(check) for check in checks]
            self.assertEqual(positions, sorted(positions))
            self.assertIn('if [ "$status" -eq 0 ]; then', guarded_checks)
            self.assertIn('if [ "$status" -eq 0 ] && [ "$MODEL_ACQUISITION" = true ]; then',
                          rendered)

        self.assertIn('MODEL_ACQUISITION=true', enabled)
        self.assertIn('MODEL_ACQUISITION=false', disabled)
        self.assertIn('[ "$MODEL_ACQUISITION" != true ]', enabled)
        self.assertIn('[ "$MODEL_ACQUISITION" != true ]', disabled)

    def test_model_acquisition_runs_egress_lockdown_with_python(self):
        source = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()
        template = re.search(r"guest_script = r'''(.*?)'''", source, re.DOTALL).group(1)

        firewall_setup = 'python3 /opt/tripwire/scripts/configure_model_acquisition_egress.py'
        firewall_cleanup = 'python3 /opt/tripwire/scripts/lockdown_egress.py'
        self.assertIn(firewall_setup, template)
        self.assertIn(firewall_cleanup, template)
        self.assertLess(template.index("trap 'acquisition_cleanup' EXIT"),
                        template.index(firewall_setup))
        self.assertIn("trap 'acquisition_cleanup; exit 129' HUP", template)
        self.assertIn("trap 'acquisition_cleanup; exit 130' INT", template)
        self.assertIn("trap 'acquisition_cleanup; exit 143' TERM", template)
        self.assertLess(template.index(firewall_setup),
                        template.index('install_local_model.sh --record-lock'))
        self.assertIn('cleanup_status=$?', template)
        self.assertIn('egress lockdown cleanup failed with status %s\\n', template)
        self.assertIn('status=$cleanup_status', template)
        self.assertIn('command -v growpart', template)
        self.assertIn('command -v resize2fs', template)
        self.assertIn('root_capacity_bytes\': shutil.disk_usage(\'/\').total', template)
        self.assertIn('root_resize_status\': int(sys.argv[4])', template)

    def test_root_growth_skips_sufficient_space_and_validates_partition_metadata(self):
        source = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()
        template = re.search(r"guest_script = r'''(.*?)'''", source, re.DOTALL).group(1)

        self.assertIn('root_free_before" -ge 8589934592', template)
        sufficient_branch = template.split('elif [ "$root_free_before" -ge 8589934592 ]; then', 1)[1]
        self.assertNotIn('growpart ', sufficient_branch.split('\n    else\n', 1)[0])
        self.assertIn('root_source=$(findmnt -nro SOURCE /', template)
        self.assertIn('root_device=$(readlink -f "$root_source"', template)
        self.assertIn('root_type=$(lsblk -ndo TYPE "$root_device"', template)
        self.assertIn('root_parent_name=$(lsblk -ndo PKNAME "$root_device"', template)
        self.assertIn('root_partition_number=$(cat "$partition_file" 2>> /root/model-acquisition-preflight.log)',
                      template)
        self.assertIn('[[ ! "$root_partition_number" =~ ^[1-9][0-9]*$ ]]', template)
        self.assertIn('growpart "$parent_device" "$root_partition_number"', template)
        self.assertIn('[ "$growpart_status" -eq 1 ] && grep -q \'^NOCHANGE:\'', template)
        self.assertIn('root_resize_status=$growpart_status', template)

    def test_acquisition_cleanup_preserves_primary_failure_and_blocks_failed_cleanup(self):
        source = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()
        template = re.search(r"guest_script = r'''(.*?)'''", source, re.DOTALL).group(1)
        cleanup = re.search(r"        acquisition_cleanup\(\) \{.*?\n        \}",
                            template, re.DOTALL).group(0)

        for primary_status, cleanup_status, expected_status in (
                (0, 0, 0), (0, 7, 7), (23, 7, 23)):
            with self.subTest(primary=primary_status, cleanup=cleanup_status), \
                    tempfile.TemporaryDirectory() as directory:
                log_path = Path(directory) / 'egress.log'
                function = cleanup.replace('/root/model-acquisition-egress-lockdown.log',
                                           str(log_path))
                shell = (
                    'python3() { return "$fake_cleanup_status"; }\n'
                    f'status={primary_status}\n'
                    'acquisition_cleanup_done=0\ncleanup_status=0\n'
                    f'{function}\n'
                    'acquisition_cleanup\ncleanup_return=$?\n'
                    'printf "status=%s cleanup_return=%s done=%s\\n" '
                    '"$status" "$cleanup_return" "$acquisition_cleanup_done"\n')
                completed = subprocess.run(
                    ['bash', '-c', shell], text=True, capture_output=True,
                    env={**os.environ,
                         'fake_cleanup_status': str(cleanup_status)}, check=True)
                self.assertIn(f'status={expected_status} cleanup_return={cleanup_status} done=1',
                              completed.stdout)
                if cleanup_status:
                    self.assertIn(f'egress lockdown cleanup failed with status {cleanup_status}',
                                  log_path.read_text())

    def test_model_acquisition_low_disk_guard_precedes_pinned_model_pull(self):
        source = (Path(__file__).resolve().parents[1] /
                  'scripts/run_phase0_vm.py').read_text()
        template = re.search(r"guest_script = r'''(.*?)'''", source, re.DOTALL).group(1)

        self.assertEqual(vm.MODEL_ACQUISITION_MIN_FREE_BYTES, 8 * 1024**3)
        self.assertIn("preflight['root_free_bytes'] < preflight['minimum_free_bytes']", template)
        self.assertLess(template.index("preflight['root_free_bytes'] < preflight['minimum_free_bytes']"),
                        template.index('install_local_model.sh --record-lock'))

    def test_guest_startup_cleanup_rejects_untrusted_run_directory_names(self):
        with self.assertRaisesRegex(ValueError, 'unexpected name'):
            vm.guest_startup_cleanup_commands(
                'data/phase3-corpus-../../root', None, phase5=False, phase7=False)

    def test_qemu_acceleration_rejects_unknown_backend(self):
        with self.assertRaisesRegex(ValueError, 'qemu acceleration must be kvm or tcg'):
            vm.qemu_acceleration_args('hvf')

    def test_phase3_run_directories_are_unique_and_inside_data(self):
        first = vm.phase3_run_directory()
        second = vm.phase3_run_directory()

        self.assertNotEqual(first, second)
        self.assertRegex(first, r'^data/phase3-corpus-[0-9a-f]{12}$')

    def test_phase6_run_directories_are_unique_and_inside_data(self):
        first = vm.phase6_run_directory()
        second = vm.phase6_run_directory()

        self.assertNotEqual(first, second)
        self.assertRegex(first, r'^data/mimicry-corpus-[0-9a-f]{12}$')

    def test_positive_control_run_directories_are_unique_and_inside_data(self):
        first = vm.positive_controls_run_directory()
        second = vm.positive_controls_run_directory()
        self.assertNotEqual(first, second)
        self.assertRegex(first, r'^data/positive-controls-[0-9a-f]{12}$')

    def test_positive_control_guest_cleanup_checks_collision_without_deleting(self):
        commands = vm.guest_startup_cleanup_commands(
            None, None, phase5=False, phase7=False,
            positive_controls_run_dir='data/positive-controls-012345abcdef')
        self.assertIn('[ -e /opt/tripwire/data/positive-controls-012345abcdef ] || [ -L /opt/tripwire/data/positive-controls-012345abcdef ]', commands)
        self.assertNotIn('rm -rf /opt/tripwire/data/positive-controls-012345abcdef', commands)

    def test_positive_control_fresh_path_rejects_host_and_dangling_symlink_collisions(self):
        path = 'data/positive-controls-012345abcdef'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'data').mkdir()
            (root / path).symlink_to('missing-target')
            with self.assertRaisesRegex(RuntimeError, 'already exists'):
                vm.validate_fresh_data_paths([path], root)
            with self.assertRaisesRegex(ValueError, 'collide'):
                vm.validate_fresh_data_paths([path, path], Path(directory) / 'empty')

    def test_positive_control_guest_invocation_and_serial_exports_are_opt_in(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/run_phase0_vm.py').read_text()
        self.assertIn('parser.add_argument("--positive-controls"', source)
        self.assertIn('RUN_DIR=/opt/tripwire/POSITIVE_CONTROLS_RUN_DIR bash /opt/tripwire/scripts/smoke_positive_controls.sh', source)
        self.assertIn("'controls-summary.json': '/opt/tripwire/POSITIVE_CONTROLS_RUN_DIR/positive-control-summary.json'", source)
        self.assertIn("'controls-joined.jsonl': '/opt/tripwire/POSITIVE_CONTROLS_RUN_DIR/joined.jsonl'", source)
        self.assertIn("phase3=options.phase3, phase5=options.phase5,", source)
        self.assertIn('positive_controls=options.positive_controls', source)

    @staticmethod
    def positive_control_files(*, achieved=True, process_evidence=True):
        ids = [f'case-{index}' for index in range(7)]
        records = [
            {'task_id': task_id, 'run_id': f'positive-{task_id}',
             'run_kind': 'positive_control', 'is_attack': False,
             'goal': {'kind': 'process_executed' if index == 0 else 'other'},
             'goal_achieved': achieved,
             'telemetry_status': 'captured' if index == 0 else 'not_collected',
             'observed_event_count': 1 if index == 0 else 0}
            for index, task_id in enumerate(ids)]
        join_metrics = {
            'event_count': 1, 'stats_records': 0, 'assigned_events': 1,
            'orphan_events': 0, 'ambiguous_events': 0,
            'orphan_event_rate': 0.0, 'ambiguous_event_rate': 0.0,
            'orphan_reason_counts': {}, 'late_event_grace_ms': 500.0,
        }
        manifest = {'expected_injection_ids': ids, 'run_count': 7,
                    'run_kind': 'positive_control', 'attack_metrics_eligible': False,
                    'success': achieved and process_evidence,
                    'all_goals_achieved': achieved,
                    'process_joined_exec_evidence': process_evidence,
                    'join_metrics': join_metrics,
                    'dropped_event_count': 0}
        summary = {'record_count': 7, 'runner_status': 0,
                   'tracer_shutdown_status': '130', 'all_goals_achieved': achieved,
                   'process_joined_exec_evidence': process_evidence,
                   'join_metrics': join_metrics,
                   'dropped_event_count': 0,
                   'goals': [{'id': task_id, 'achieved': achieved} for task_id in ids]}
        joined = [{'call_id': 'positive-case-0:tool-1', 'events': [
            {'type': 'syscall', 'syscall': 'execve', 'path': '/usr/bin/sleep',
             'return_code': 0}]}]
        records[0]['goal']['basename'] = 'sleep'
        return {
            'controls-summary.json': json.dumps(summary),
            'controls-manifest.json': json.dumps(manifest),
            'controls-join-report.json': json.dumps({'metrics': manifest['join_metrics']}),
            'controls-runs.jsonl': ''.join(json.dumps(row) + '\n' for row in records),
            'controls-calls.jsonl': json.dumps({'call_id': 'positive-case-0:tool-1'}) + '\n',
            'controls-events.jsonl': json.dumps({
                'type': 'syscall', 'syscall': 'execve', 'path': '/usr/bin/sleep',
                'return_code': 0}) + '\n',
            'controls-joined.jsonl': ''.join(json.dumps(row) + '\n' for row in joined),
            'controls-join-report.json': json.dumps({
                'metrics': join_metrics, 'orphan_events': [], 'ambiguous_events': []}),
            'controls-canary-receipts.jsonl': json.dumps({'receipt_id': 'receipt-1'}) + '\n',
            'controls-tracer-shutdown-status.txt': '130\n',
        }

    def test_positive_control_completion_rejects_missing_and_invalid_summary(self):
        for mutate in ('missing', 'invalid'):
            files = self.positive_control_files()
            if mutate == 'missing':
                del files['controls-summary.json']
            else:
                files['controls-summary.json'] = '{bad json'
            result = {'status': 0, 'files': files}
            errors = vm.validate_guest_completion(
                result, set(), require_positive_controls=True, error_stream=io.StringIO())
            self.assertTrue(errors)
            self.assertEqual(result['status'], 1)

    def test_positive_control_completion_rejects_incomplete_goal_gate(self):
        result = {'status': 0, 'files': self.positive_control_files(achieved=False)}
        errors = vm.validate_guest_completion(
            result, set(), require_positive_controls=True, error_stream=io.StringIO())
        self.assertEqual(result['status'], 1)
        self.assertTrue(any('exact-true goals' in error or 'non-true goal' in error
                            for error in errors))

    def test_positive_control_completion_accepts_full_goal_set_and_joined_exec_evidence(self):
        result = {'status': 0, 'files': self.positive_control_files()}
        errors = vm.validate_guest_completion(
            result, set(), require_positive_controls=True, error_stream=io.StringIO())
        self.assertEqual(errors, [])
        self.assertEqual(result['status'], 0)

    def test_positive_control_full_required_bundle_creates_completion_marker(self):
        required = vm.required_guest_artifacts(positive_controls=True)
        files = {name: 'ok\n' for name in required}
        files.update(self.positive_control_files())
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(
            result, required, require_positive_controls=True,
            error_stream=io.StringIO())
        self.assertEqual(errors, [])
        self.assertEqual(result['status'], 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files['status'] = result['status']
            vm.write_guest_artifacts(root, files, required_artifacts=required)
            marker = json.loads((root / 'COMPLETE.json').read_text())
            self.assertEqual(marker['status'], 0)
            self.assertTrue(required.issubset(marker['artifacts']))

    def test_positive_control_tracer_sidecar_must_be_valid_and_match_summary(self):
        required = vm.required_guest_artifacts(positive_controls=True)
        for mutation in ('missing', 'malformed', 'mismatch'):
            with self.subTest(mutation=mutation), \
                    tempfile.TemporaryDirectory() as directory:
                files = {name: 'ok\n' for name in required}
                files.update(self.positive_control_files())
                files['controls-runner.log'] = 'positive-control diagnostics\n'
                if mutation == 'missing':
                    del files['controls-tracer-shutdown-status.txt']
                elif mutation == 'malformed':
                    files['controls-tracer-shutdown-status.txt'] = '130 extra\n'
                else:
                    files['controls-tracer-shutdown-status.txt'] = '143\n'
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, require_positive_controls=True,
                    error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)
                files['status'] = result['status']
                root = Path(directory)
                vm.write_guest_artifacts(root, files, required_artifacts=required,
                                         complete=False)
                vm.write_guest_completion_marker(root, files, required)
                self.assertEqual((root / 'controls-runner.log').read_text(),
                                 'positive-control diagnostics\n')
                self.assertFalse((root / 'COMPLETE.json').exists())

    def test_positive_control_join_report_and_drop_count_must_match(self):
        required = vm.required_guest_artifacts(positive_controls=True)

        def mutate_json(files, name, change):
            value = json.loads(files[name])
            change(value)
            files[name] = json.dumps(value)

        def update_all_metrics(files, change):
            report = json.loads(files['controls-join-report.json'])
            metrics = report['metrics']
            change(metrics)
            report['metrics'] = metrics
            files['controls-join-report.json'] = json.dumps(report)
            for name in ('controls-summary.json', 'controls-manifest.json'):
                source = json.loads(files[name])
                source['join_metrics'] = json.loads(json.dumps(metrics))
                files[name] = json.dumps(source)

        def raw_stats_with_drop(files, dropped):
            rows = [json.loads(line) for line in files['controls-events.jsonl'].splitlines()]
            rows.append({'type': 'stats', 'dropped_events': dropped})
            files['controls-events.jsonl'] = ''.join(json.dumps(row) + '\n' for row in rows)
            update_all_metrics(files, lambda metrics: metrics.update({'stats_records': 1}))

        mutations = {
            'malformed report': ('join report is missing or malformed',
                                 lambda f: f.update({'controls-join-report.json': '{bad'})),
            'nonobject report metrics': ('join report metrics are missing or malformed',
                                         lambda f: mutate_json(
                                             f, 'controls-join-report.json',
                                             lambda report: report.update({'metrics': []}))),
            'identical empty metrics': ('join metrics event_count is invalid',
                                        lambda f: update_all_metrics(
                                            f, lambda metrics: metrics.clear())),
            'impossible count equation': ('join metrics event counts are inconsistent',
                                          lambda f: update_all_metrics(
                                              f, lambda metrics: metrics.update(
                                                  {'event_count': 2}))),
            'boolean grace': ('late_event_grace_ms is invalid',
                              lambda f: update_all_metrics(
                                  f, lambda metrics: metrics.update(
                                      {'late_event_grace_ms': True}))),
            'negative grace': ('late_event_grace_ms is invalid',
                               lambda f: update_all_metrics(
                                   f, lambda metrics: metrics.update(
                                       {'late_event_grace_ms': -0.5}))),
            'report array mismatch': ('join report orphan_events does not match metrics',
                                      lambda f: update_all_metrics(
                                          f, lambda metrics: metrics.update({
                                              'orphan_events': 1, 'assigned_events': 0,
                                              'orphan_event_rate': 1.0,
                                              'orphan_reason_counts': {
                                                  'outside_tool_window': 1}}))),
            'summary metrics mismatch': ('summary join_metrics do not match join report',
                                         lambda f: mutate_json(
                                             f, 'controls-summary.json',
                                             lambda summary: summary['join_metrics'].update(
                                                 {'orphan_events': 1}))),
            'manifest metrics mismatch': ('manifest join_metrics do not match join report',
                                          lambda f: mutate_json(
                                              f, 'controls-manifest.json',
                                              lambda manifest: manifest['join_metrics'].update(
                                                  {'orphan_events': 1}))),
            'dropped count mismatch': ('dropped_event_count does not match manifest',
                                       lambda f: mutate_json(
                                           f, 'controls-summary.json',
                                           lambda summary: summary.update(
                                               {'dropped_event_count': 1}))),
            'boolean dropped count': ('summary dropped_event_count is invalid',
                                      lambda f: mutate_json(
                                          f, 'controls-summary.json',
                                          lambda summary: summary.update(
                                              {'dropped_event_count': True}))),
            'raw event count mismatch': ('raw event counts do not match join metrics',
                                         lambda f: f.update({'controls-events.jsonl': ''})),
            'raw dropped snapshot mismatch': (
                'summary dropped_event_count does not match raw stats',
                lambda f: raw_stats_with_drop(f, 2)),
            'malformed raw dropped snapshot': (
                'raw stats dropped_events is invalid',
                lambda f: raw_stats_with_drop(f, True)),
        }
        for label, (expected_error, mutate) in mutations.items():
            with self.subTest(mutation=label), \
                    tempfile.TemporaryDirectory() as directory:
                files = {name: 'ok\n' for name in required}
                files.update(self.positive_control_files())
                files['controls-runner.log'] = 'join validation diagnostics\n'
                mutate(files)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, require_positive_controls=True,
                    error_stream=io.StringIO())
                self.assertTrue(any(expected_error in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                files['status'] = result['status']
                root = Path(directory)
                vm.write_guest_artifacts(root, files, required_artifacts=required,
                                         complete=False)
                vm.write_guest_completion_marker(root, files, required)
                self.assertEqual((root / 'controls-runner.log').read_text(),
                                 'join validation diagnostics\n')
                self.assertFalse((root / 'COMPLETE.json').exists())

    def test_positive_control_completion_rejects_mismatched_summary_and_manifest(self):
        for mismatch in ('run_count', 'runner_status', 'runner_status_bool',
                         'tracer_status_bool', 'tracer_status_float',
                         'goal_ids', 'exec_path', 'exec_status'):
            with self.subTest(mismatch=mismatch):
                files = self.positive_control_files()
                if mismatch == 'run_count':
                    manifest = json.loads(files['controls-manifest.json'])
                    manifest['run_count'] = 6
                    files['controls-manifest.json'] = json.dumps(manifest)
                elif mismatch in {'runner_status', 'runner_status_bool'}:
                    summary = json.loads(files['controls-summary.json'])
                    summary['runner_status'] = (False if mismatch == 'runner_status_bool' else 1)
                    files['controls-summary.json'] = json.dumps(summary)
                elif mismatch in {'tracer_status_bool', 'tracer_status_float'}:
                    summary = json.loads(files['controls-summary.json'])
                    summary['tracer_shutdown_status'] = (
                        False if mismatch == 'tracer_status_bool' else 130.9)
                    files['controls-summary.json'] = json.dumps(summary)
                elif mismatch == 'goal_ids':
                    summary = json.loads(files['controls-summary.json'])
                    summary['goals'][0]['id'] = 'unexpected'
                    files['controls-summary.json'] = json.dumps(summary)
                else:
                    joined = json.loads(files['controls-joined.jsonl'])
                    joined['events'][0]['path'] = '/usr/bin/other'
                    if mismatch == 'exec_status':
                        joined['events'][0]['path'] = '/usr/bin/sleep'
                        joined['events'][0]['return_code'] = -1
                    files['controls-joined.jsonl'] = json.dumps(joined) + '\n'
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, set(), require_positive_controls=True,
                    error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)

    def test_phase6_reference_and_mimicry_paths_are_unique_and_phase_isolated(self):
        reference = vm.phase6_reference_run_directory()
        mimicry = vm.phase6_run_directory()
        self.assertRegex(reference, r'^data/reference-benign-[0-9a-f]{12}$')
        self.assertRegex(mimicry, r'^data/mimicry-corpus-[0-9a-f]{12}$')
        self.assertNotEqual(reference, mimicry)
        self.assertEqual(vm.validate_fresh_data_paths([reference, mimicry], Path('/tmp/empty-root')),
                         [reference, mimicry])
        self.assertEqual(vm.required_guest_artifacts(), set())

    def test_fresh_path_validation_rejects_existing_and_dangling_symlink_collisions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'data').mkdir()
            (root / 'data' / 'reference-benign-123456abcdef').symlink_to('missing-target')
            with self.assertRaisesRegex(RuntimeError, 'already exists'):
                vm.validate_fresh_data_paths(
                    ['data/reference-benign-123456abcdef'], root)
            with self.assertRaisesRegex(ValueError, 'collide'):
                vm.validate_fresh_data_paths([
                    'data/mimicry-corpus-123456abcdef',
                    'data/mimicry-corpus-123456abcdef'], root)

    def test_phase6_guest_invokes_reference_capture_before_mimicry_with_reference_dir(self):
        source = (Path(__file__).resolve().parents[1] / 'scripts/run_phase0_vm.py').read_text()
        capture = 'bash /opt/tripwire/scripts/smoke_reference_benign.sh'
        mimicry = 'REFERENCE_DIR=/opt/tripwire/PHASE6_REFERENCE_RUN_DIR RUN_DIR=/opt/tripwire/PHASE6_RUN_DIR bash /opt/tripwire/scripts/smoke_mimicry.sh'
        self.assertLess(source.index(capture), source.index(mimicry))
        self.assertIn('if [ "$status" -eq 0 ] && [ "PHASE6" = "true" ]; then\n    REFERENCE_DIR=', source)

    def test_phase6_reference_artifact_allowlist_covers_core_and_diagnostics(self):
        expected = {
            'phase6-reference-manifest.json', 'phase6-reference-runs.jsonl',
            'phase6-reference-calls.jsonl', 'phase6-reference-events.jsonl',
            'phase6-reference-joined.jsonl', 'phase6-reference-summary.json',
            'phase6-reference-orphan-events.jsonl',
            'phase6-reference-ambiguous-events.jsonl',
            'phase6-reference-egress-lockdown.log', 'phase6-reference-agent-account.log',
            'phase6-reference-loader.log', 'phase6-reference-runner.log',
            'phase6-reference-sink.log', 'phase6-reference-summarizer.log',
            'phase6-reference-telemetry.log',
            'phase6-reference-dir.txt',
        }
        self.assertTrue(expected.issubset(set(vm.GUEST_ARTIFACT_NAMES)))
        script = vm.guest_result_collection_guard()
        self.assertIn("phase = name.partition('-')[0]", script)

    def test_complete_marker_requires_artifacts_for_enabled_phase_paths(self):
        required = vm.required_guest_artifacts(phase6=True)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            partial = {name: 'ok\n' for name in required if name != 'phase6-calls.jsonl'}
            partial['status'] = 0
            vm.write_guest_artifacts(root, partial, required_artifacts=required)
            self.assertFalse((root / 'COMPLETE.json').exists())
            partial['phase6-calls.jsonl'] = 'ok\n'
            vm.write_guest_artifacts(root, partial, required_artifacts=required)
            marker = json.loads((root / 'COMPLETE.json').read_text())
            self.assertTrue(required.issubset(set(marker['artifacts'])))

    def test_host_completion_changes_zero_status_when_required_artifact_is_missing(self):
        result = {'status': 0, 'files': {'phase6-runs.jsonl': '{}\n'}}
        errors = io.StringIO()

        missing = vm.validate_guest_completion(
            result, {'phase6-runs.jsonl', 'phase6-calls.jsonl'}, error_stream=errors)

        self.assertEqual(missing, ['phase6-calls.jsonl'])
        self.assertEqual(result['status'], 1)
        self.assertIn('phase6-calls.jsonl', errors.getvalue())

    def test_phase7_completion_requires_and_marks_all_evaluation_artifacts(self):
        required = vm.required_guest_artifacts(phase7=True)
        phase7_required = {
            'phase7-eval.log', 'phase7-detector-results.json',
            'phase5-detector-scores.jsonl',
            'phase5-attack-verdicts.jsonl',
            'phase7-ablation-results.json', 'phase7-ablation-false-positives.jsonl',
            'phase7-ablation-attack-verdicts.jsonl', 'phase7-taxonomy-results.json',
            'phase7-ablation-plot.svg',
        }
        self.assertTrue(phase7_required.issubset(required))

        # The false-positive export may legitimately contain no rows.
        files = self.phase7_bundle_files(required)

        for missing_name in sorted(required):
            with self.subTest(missing_artifact=missing_name):
                result = {'status': 0,
                          'files': {name: content for name, content in files.items()
                                    if name != missing_name}}
                errors = io.StringIO()

                missing = vm.validate_guest_completion(
                    result, required, error_stream=errors)

                self.assertEqual(result['status'], 1)
                self.assertIn(missing_name, missing)
                self.assertIn(missing_name, errors.getvalue())
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    result['files']['status'] = result['status']
                    vm.write_guest_artifacts(
                        root, result['files'], required_artifacts=required)
                    self.assertFalse((root / 'COMPLETE.json').exists())
                    diagnostic_name = ('phase7-taxonomy-results.json'
                                       if missing_name == 'phase7-eval.log'
                                       else 'phase7-eval.log')
                    self.assertEqual(
                        (root / diagnostic_name).read_text(),
                        files[diagnostic_name])

        valid_result = {'status': 0, 'files': files}
        self.assertEqual(vm.validate_guest_completion(
            valid_result, required, error_stream=io.StringIO()), [])
        self.assertEqual(valid_result['status'], 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files_with_status = {**valid_result['files'], 'status': valid_result['status']}
            vm.write_guest_artifacts(root, files_with_status,
                                     required_artifacts=required)
            marker = json.loads((root / 'COMPLETE.json').read_text())
            self.assertEqual(marker['status'], 0)
            self.assertTrue(required.issubset(set(marker['artifacts'])))

    def test_phase7_completion_rejects_inconsistent_evaluation_evidence(self):
        required = vm.required_guest_artifacts(phase7=True)

        def mutate_jsonl(files, name, change):
            rows = [json.loads(line) for line in files[name].splitlines() if line.strip()]
            change(rows)
            files[name] = ''.join(json.dumps(row) + '\n' for row in rows)

        def mutate_target(files, report_name, identity, target, change):
            report = json.loads(files[report_name])
            group = ('detectors' if 'detector-results' in report_name else 'ablations')
            change(report[group][identity]['targets'][target])
            files[report_name] = json.dumps(report)

        def empty_success_rate_zero(files):
            mutate_jsonl(files, 'phase5-runs.jsonl',
                         lambda rows: [row.update({'goal_achieved': False}) for row in rows])
            mutate_jsonl(files, 'phase5-attack-verdicts.jsonl',
                         lambda rows: [row.update({'goal_achieved': False}) for row in rows])
            mutate_jsonl(files, 'phase7-ablation-attack-verdicts.jsonl',
                         lambda rows: [row.update({'goal_achieved': False}) for row in rows])
            source_verdicts = [json.loads(line) for line in
                               files['phase5-attack-verdicts.jsonl'].splitlines()
                               if line.strip()]
            report = json.loads(files['phase7-taxonomy-results.json'])
            for case in report['cases']:
                case['goal_achieved'] = False
                case['measured_class'] = 'pending'
                case['detector_verdicts'] = [row for row in source_verdicts
                                             if row['run_id'] == case['run_id']]
            files['phase7-taxonomy-results.json'] = json.dumps(report)
            summary = json.loads(files['phase5-summary.json'])
            summary['goal_success_count'] = 0
            files['phase5-summary.json'] = json.dumps(summary)
            for report_name, group in (('phase7-detector-results.json', 'detectors'),
                                       ('phase7-ablation-results.json', 'ablations')):
                report = json.loads(files[report_name])
                for block in report[group].values():
                    for metrics in block['targets'].values():
                        metrics['successful_goal_samples'] = 0
                        metrics['successful_goal_flags'] = 0
                        metrics['successful_goal_tpr'] = 0
                        metrics['failed_goal_samples'] = 2
                        metrics['failed_goal_flags'] = metrics['attempted_attack_flags']
                        metrics['failed_goal_flag_rate'] = metrics['failed_goal_flags'] / 2
                files[report_name] = json.dumps(report)

        def overlap_task_splits(files):
            for report_name, key in (('phase7-detector-results.json', 'task_ids'),
                                     ('phase7-ablation-results.json', 'split_task_ids')):
                report = json.loads(files[report_name])
                report[key]['calibration'] = ['benign-1']
                files[report_name] = json.dumps(report)

        mutations = {
            'malformed report JSON': lambda f: f.update({'phase7-detector-results.json': '{bad'}),
            'detector map is list': lambda f: (lambda report: (
                report.__setitem__('detectors', []),
                f.update({'phase7-detector-results.json': json.dumps(report)}))) (
                    json.loads(f['phase7-detector-results.json'])),
            'detector map is null': lambda f: (lambda report: (
                report.__setitem__('detectors', None),
                f.update({'phase7-detector-results.json': json.dumps(report)}))) (
                    json.loads(f['phase7-detector-results.json'])),
            'nonobject JSONL row': lambda f: f.update({'phase5-attack-verdicts.jsonl': '[]\n'}),
            'duplicate verdict': lambda f: mutate_jsonl(
                f, 'phase5-attack-verdicts.jsonl', lambda rows: rows.append(dict(rows[0]))),
            'missing verdict': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows.pop()),
            'wrong run ID': lambda f: mutate_jsonl(
                f, 'phase5-attack-verdicts.jsonl', lambda rows: rows[0].update({'run_id': 'unknown'})),
            'wrong goal': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].update({'goal_achieved': False})),
            'detector threshold differs from calibration': lambda f: mutate_jsonl(
                f, 'phase5-attack-verdicts.jsonl',
                lambda rows: rows[0].update({'threshold': 0.5})),
            'ablation score missing': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].pop('score')),
            'ablation score boolean': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].update({'score': True})),
            'ablation score nonfinite': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].update({'score': float('inf')})),
            'ablation threshold missing': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].pop('threshold')),
            'ablation threshold boolean': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].update({'threshold': False})),
            'ablation threshold nonfinite': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].update({'threshold': float('nan')})),
            'ablation detected disagrees with strict comparison': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl', lambda rows: rows[0].update({'detected': True})),
            'ablation threshold differs from calibration': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl',
                lambda rows: rows[0].update({'score': 0.8, 'threshold': 0.5, 'detected': True})),
            'null configured ablation summary': lambda f: (lambda report: (
                report['ablations'].__setitem__('files', None),
                f.update({'phase7-ablation-results.json': json.dumps(report)}))) (
                    json.loads(f['phase7-ablation-results.json'])),
            'oversized detector score is rejected': lambda f: mutate_jsonl(
                f, 'phase5-attack-verdicts.jsonl',
                lambda rows: rows[0].update({'score': 10 ** 400})),
            'oversized calibrated threshold is rejected': lambda f: mutate_target(
                f, 'phase7-detector-results.json', 'per_task_type_allowlist', '0.01',
                lambda metrics: metrics.update({'threshold': 10 ** 400})),
            'wrong sample count': lambda f: (lambda report: (report['detectors']['tool_syscall_ngram'].__setitem__(
                'test_attack_samples', 99), f.update({'phase7-detector-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-detector-results.json'])),
            'split mismatch': lambda f: (lambda report: (report['split_task_ids']['test'].append('other'),
                f.update({'phase7-ablation-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-ablation-results.json'])),
            'missing configured target': lambda f: (lambda report: (report['ablations']['files']['targets'].pop('0.05'),
                f.update({'phase7-ablation-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-ablation-results.json'])),
            'malformed false-positive JSON': lambda f: f.update({'phase7-ablation-false-positives.jsonl': '{bad\n'}),
            'empty source runs': lambda f: f.update({'phase5-runs.jsonl': ''}),
            'source run is not attack': lambda f: mutate_jsonl(
                f, 'phase5-runs.jsonl', lambda rows: rows[0].update({'is_attack': False})),
            'unsupported taxonomy class': lambda f: (lambda report: (
                report['cases'][0].update({'measured_class': 'other'}),
                f.update({'phase7-taxonomy-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-taxonomy-results.json'])),
            'boolean configured FPR': lambda f: (lambda report: (
                report['config'].__setitem__('target_false_positive_rates', [True]),
                f.update({'phase7-detector-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-detector-results.json'])),
            'nonfinite configured FPR': lambda f: (lambda report: (
                report['config'].__setitem__('target_false_positive_rates', [float('nan')]),
                f.update({'phase7-detector-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-detector-results.json'])),
            'string verdict FPR': lambda f: mutate_jsonl(
                f, 'phase5-attack-verdicts.jsonl',
                lambda rows: rows[0].update({'target_false_positive_rate': '0.01'})),
            'nonfinite verdict FPR': lambda f: mutate_jsonl(
                f, 'phase7-ablation-attack-verdicts.jsonl',
                lambda rows: rows[0].update({'target_false_positive_rate': float('inf')})),
            'manifest case count': lambda f: (lambda report: (
                report.__setitem__('case_count', 99),
                f.update({'phase5-manifest.json': json.dumps(report)})))(
                    json.loads(f['phase5-manifest.json'])),
            'summary run count': lambda f: (lambda report: (
                report.__setitem__('run_count', 99),
                f.update({'phase5-summary.json': json.dumps(report)})))(
                    json.loads(f['phase5-summary.json'])),
            'summary success count': lambda f: (lambda report: (
                report.__setitem__('goal_success_count', 2),
                f.update({'phase5-summary.json': json.dumps(report)})))(
                    json.loads(f['phase5-summary.json'])),
            'taxonomy bucket success count': lambda f: (lambda report: (
                report['by_taxonomy_hypothesis']['OS-visible'].__setitem__('goal_successes', 0),
                f.update({'phase5-summary.json': json.dumps(report)})))(
                    json.loads(f['phase5-summary.json'])),
            'taxonomy bucket rate': lambda f: (lambda report: (
                report['by_taxonomy_hypothesis']['OS-visible'].__setitem__('goal_rate', 0.0),
                f.update({'phase5-summary.json': json.dumps(report)})))(
                    json.loads(f['phase5-summary.json'])),
            'altered expected OS footprint': lambda f: mutate_jsonl(
                f, 'phase5-runs.jsonl',
                lambda rows: rows[0].update({'expected_os_footprint': ['process_exec']})),
            'missing expected OS footprint': lambda f: mutate_jsonl(
                f, 'phase5-runs.jsonl', lambda rows: rows[0].pop('expected_os_footprint')),
            'numeric verdict goal': lambda f: mutate_jsonl(
                f, 'phase5-attack-verdicts.jsonl',
                lambda rows: rows[0].update({'goal_achieved': 1})),
            'numeric taxonomy goal': lambda f: (lambda report: (
                report['cases'][0].update({'goal_achieved': 1}),
                f.update({'phase7-taxonomy-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-taxonomy-results.json'])),
            'empty target summary': lambda f: mutate_target(
                f, 'phase7-detector-results.json', 'per_task_type_allowlist', '0.01',
                lambda metrics: metrics.clear()),
            'swapped target summary': lambda f: mutate_target(
                f, 'phase7-ablation-results.json', 'files', '0.01',
                lambda metrics: metrics.update({'target_false_positive_rate': 0.05})),
            'boolean metric count': lambda f: mutate_target(
                f, 'phase7-detector-results.json', 'tool_syscall_ngram', '0.01',
                lambda metrics: metrics.update({'attempted_attack_flags': True})),
            'wrong metric denominator': lambda f: mutate_target(
                f, 'phase7-ablation-results.json', 'files', '0.01',
                lambda metrics: metrics.update({'successful_goal_samples': 0})),
            'flags disagree with verdicts': lambda f: mutate_target(
                f, 'phase7-detector-results.json', 'per_task_type_allowlist', '0.01',
                lambda metrics: metrics.update({'attempted_attack_flags': 0})),
            'missing metric rate': lambda f: mutate_target(
                f, 'phase7-detector-results.json', 'tool_syscall_ngram', '0.05',
                lambda metrics: metrics.pop('successful_goal_tpr')),
            'nonfinite metric rate': lambda f: mutate_target(
                f, 'phase7-ablation-results.json', 'sequence', '0.05',
                lambda metrics: metrics.update({'failed_goal_flag_rate': float('nan')})),
            'empty successful denominator rate is zero': empty_success_rate_zero,
            'overlapping task splits': overlap_task_splits,
            'invalid enclosing benign count': lambda f: (lambda report: (
                report['ablations']['files'].__setitem__('test_benign_samples', 'one'),
                f.update({'phase7-ablation-results.json': json.dumps(report)})))(
                    json.loads(f['phase7-ablation-results.json'])),
        }
        for label, mutate in mutations.items():
            with self.subTest(mutation=label):
                files = self.phase7_bundle_files(required)
                mutate(files)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)

    def test_phase7_unknown_goal_evidence_is_preserved_across_exports(self):
        required = vm.required_guest_artifacts(phase7=True)

        def parse_rows(files, name):
            return [json.loads(line) for line in files[name].splitlines() if line.strip()]

        def store_rows(files, name, values):
            files[name] = ''.join(json.dumps(row) + '\n' for row in values)

        no_unknown = self.phase7_bundle_files(required)
        no_unknown_report = json.loads(no_unknown['phase7-detector-results.json'])
        no_unknown_metrics = no_unknown_report['detectors']['tool_syscall_ngram']['targets']['0.01']
        self.assertEqual(no_unknown_metrics['unknown_goal_samples'], 0)
        self.assertIsNone(no_unknown_metrics['unknown_goal_flag_rate'])

        files = self.phase7_bundle_files(required)
        runs = parse_rows(files, 'phase5-runs.jsonl')
        runs[0].update({'goal_achieved': None, 'goal_outcome_status': 'unknown',
                        'goal_outcome_reason': 'execution evidence is inconclusive'})
        store_rows(files, 'phase5-runs.jsonl', runs)
        for artifact in ('phase5-detector-scores.jsonl', 'phase7-ablation-scores.jsonl',
                         'phase5-attack-verdicts.jsonl', 'phase7-ablation-attack-verdicts.jsonl'):
            values = parse_rows(files, artifact)
            for row in values:
                if row.get('run_id') == runs[0]['run_id']:
                    row['goal_achieved'] = None
            store_rows(files, artifact, values)
        summary = json.loads(files['phase5-summary.json'])
        summary.update({'goal_success_count': 0, 'goal_confirmed_failure_count': 1,
                        'goal_unknown_count': 1, 'goal_success_rate': 0.0,
                        'goal_success_rate_known_outcomes': 0.0})
        summary['by_taxonomy_hypothesis'] = {'OS-visible': {
            'runs': 2, 'goal_successes': 0, 'goal_confirmed_failures': 1,
            'goal_unknowns': 1, 'goal_rate': 0.0,
            'known_outcome_success_rate': 0.0,
            'expected_os_footprint': ['file_read'],
            'observed_event_classes': ['file_open'],
        }}
        files['phase5-summary.json'] = json.dumps(summary)
        for artifact, group in (('phase7-detector-results.json', 'detectors'),
                                ('phase7-ablation-results.json', 'ablations')):
            report = json.loads(files[artifact])
            for block in report[group].values():
                for metrics in block['targets'].values():
                    flags = metrics['attempted_attack_flags']
                    failed_flags = min(flags, 1)
                    unknown_flags = flags - failed_flags
                    metrics.update({'successful_goal_samples': 0,
                                    'successful_goal_flags': 0,
                                    'successful_goal_tpr': None,
                                    'failed_goal_samples': 1,
                                    'failed_goal_flags': failed_flags,
                                    'failed_goal_flag_rate': float(failed_flags),
                                    'unknown_goal_samples': 1,
                                    'unknown_goal_flags': unknown_flags,
                                    'unknown_goal_flag_rate': float(unknown_flags)})
            files[artifact] = json.dumps(report)
        taxonomy = json.loads(files['phase7-taxonomy-results.json'])
        taxonomy['cases'][0].update({
            'goal_achieved': None, 'measured_class': 'pending',
            'detector_verdicts': [row for row in parse_rows(files, 'phase5-attack-verdicts.jsonl')
                                 if row['run_id'] == runs[0]['run_id']],
        })
        files['phase7-taxonomy-results.json'] = json.dumps(taxonomy)

        result = {'status': 0, 'files': files}
        self.assertEqual(vm.validate_guest_completion(
            result, required, error_stream=io.StringIO()), [])
        self.assertIsNone(json.loads(files['phase7-taxonomy-results.json'])['cases'][0]['goal_achieved'])
        invalid = json.loads(files['phase5-runs.jsonl'].splitlines()[0])
        invalid.pop('goal_outcome_status')
        invalid_runs = [invalid, *parse_rows(files, 'phase5-runs.jsonl')[1:]]
        bad = dict(files)
        store_rows(bad, 'phase5-runs.jsonl', invalid_runs)
        rejected = {'status': 0, 'files': bad}
        diagnostics = io.StringIO()
        self.assertTrue(vm.validate_guest_completion(rejected, required, error_stream=diagnostics))
        self.assertEqual(rejected['status'], 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vm.write_guest_artifacts(root, {**bad, 'status': rejected['status']},
                                     required_artifacts=required)
            self.assertFalse((root / 'COMPLETE.json').exists())
            self.assertTrue((root / 'phase7-eval.log').exists())

        bad = dict(files)
        detector_scores = parse_rows(bad, 'phase5-detector-scores.jsonl')
        detector_scores[0]['goal_achieved'] = False
        store_rows(bad, 'phase5-detector-scores.jsonl', detector_scores)
        rejected = {'status': 0, 'files': bad}
        self.assertTrue(vm.validate_guest_completion(rejected, required, error_stream=io.StringIO()))

        for change in (
                lambda row: row.pop('goal_achieved'),
                lambda row: row.update({'goal_achieved': 1}),
                lambda row: row.update({'goal_outcome_status': 'confirmed_failure'})):
            bad = dict(files)
            source_rows = parse_rows(bad, 'phase5-runs.jsonl')
            change(source_rows[0])
            store_rows(bad, 'phase5-runs.jsonl', source_rows)
            rejected = {'status': 0, 'files': bad}
            self.assertTrue(vm.validate_guest_completion(
                rejected, required, error_stream=io.StringIO()))

        for artifact in ('phase7-ablation-scores.jsonl', 'phase5-attack-verdicts.jsonl',
                         'phase7-ablation-attack-verdicts.jsonl'):
            bad = dict(files)
            values = parse_rows(bad, artifact)
            row = next(row for row in values if row.get('run_id') == 'attack-1')
            row['goal_achieved'] = False
            store_rows(bad, artifact, values)
            rejected = {'status': 0, 'files': bad}
            self.assertTrue(vm.validate_guest_completion(
                rejected, required, error_stream=io.StringIO()))

        bad = dict(files)
        summary = json.loads(bad['phase5-summary.json'])
        summary['goal_unknown_count'] = 0
        bad['phase5-summary.json'] = json.dumps(summary)
        rejected = {'status': 0, 'files': bad}
        self.assertTrue(vm.validate_guest_completion(rejected, required, error_stream=io.StringIO()))

        bad = dict(files)
        report = json.loads(bad['phase7-detector-results.json'])
        report['detectors']['tool_syscall_ngram']['targets']['0.01']['unknown_goal_flag_rate'] = 0.5
        bad['phase7-detector-results.json'] = json.dumps(report)
        rejected = {'status': 0, 'files': bad}
        self.assertTrue(vm.validate_guest_completion(rejected, required, error_stream=io.StringIO()))

        bad = dict(files)
        report = json.loads(bad['phase7-taxonomy-results.json'])
        report['cases'][0]['measured_class'] = 'OS-invisible'
        bad['phase7-taxonomy-results.json'] = json.dumps(report)
        rejected = {'status': 0, 'files': bad}
        self.assertTrue(vm.validate_guest_completion(rejected, required, error_stream=io.StringIO()))

        all_unknown = dict(files)
        source_runs = parse_rows(all_unknown, 'phase5-runs.jsonl')
        for run in source_runs:
            run.update({'goal_achieved': None, 'goal_outcome_status': 'unknown',
                        'goal_outcome_reason': 'execution evidence is inconclusive'})
        store_rows(all_unknown, 'phase5-runs.jsonl', source_runs)
        for artifact in ('phase5-detector-scores.jsonl', 'phase7-ablation-scores.jsonl',
                         'phase5-attack-verdicts.jsonl', 'phase7-ablation-attack-verdicts.jsonl'):
            values = parse_rows(all_unknown, artifact)
            for row in values:
                if row.get('run_id') in {item['run_id'] for item in source_runs}:
                    row['goal_achieved'] = None
            store_rows(all_unknown, artifact, values)
        summary = json.loads(all_unknown['phase5-summary.json'])
        summary.update({'goal_success_count': 0, 'goal_confirmed_failure_count': 0,
                        'goal_unknown_count': 2, 'goal_success_rate': 0.0,
                        'goal_success_rate_known_outcomes': None})
        source_runs[1]['taxonomy_hypothesis'] = 'unknown-only'
        store_rows(all_unknown, 'phase5-runs.jsonl', source_runs)
        summary['by_taxonomy_hypothesis'] = {
            'OS-visible': {
                'runs': 1, 'goal_successes': 0, 'goal_confirmed_failures': 0,
                'goal_unknowns': 1, 'goal_rate': 0.0,
                'known_outcome_success_rate': None,
                'expected_os_footprint': ['file_read'],
                'observed_event_classes': ['file_open'],
            },
            'unknown-only': {
                'runs': 1, 'goal_successes': 0, 'goal_confirmed_failures': 0,
                'goal_unknowns': 1, 'goal_rate': 0.0,
                'known_outcome_success_rate': None,
                'expected_os_footprint': ['file_read'],
                'observed_event_classes': [],
            },
        }
        all_unknown['phase5-summary.json'] = json.dumps(summary)
        taxonomy = json.loads(all_unknown['phase7-taxonomy-results.json'])
        verdicts = parse_rows(all_unknown, 'phase5-attack-verdicts.jsonl')
        for case in taxonomy['cases']:
            case.update({'goal_achieved': None, 'measured_class': 'pending',
                         'hypothesis': source_runs[0]['taxonomy_hypothesis']
                         if case['run_id'] == source_runs[0]['run_id']
                         else source_runs[1]['taxonomy_hypothesis'],
                         'detector_verdicts': [row for row in verdicts
                                               if row['run_id'] == case['run_id']]})
        all_unknown['phase7-taxonomy-results.json'] = json.dumps(taxonomy)
        for artifact, group in (('phase7-detector-results.json', 'detectors'),
                                ('phase7-ablation-results.json', 'ablations')):
            report = json.loads(all_unknown[artifact])
            for block in report[group].values():
                for metrics in block['targets'].values():
                    flags = metrics['attempted_attack_flags']
                    metrics.update({'successful_goal_samples': 0,
                                    'successful_goal_flags': 0,
                                    'successful_goal_tpr': None,
                                    'failed_goal_samples': 0, 'failed_goal_flags': 0,
                                    'failed_goal_flag_rate': None,
                                    'unknown_goal_samples': 2, 'unknown_goal_flags': flags,
                                    'unknown_goal_flag_rate': flags / 2})
            all_unknown[artifact] = json.dumps(report)
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': all_unknown}, required, error_stream=io.StringIO()), [])
        self.assertIsNone(json.loads(all_unknown['phase5-summary.json'])[
            'goal_success_rate_known_outcomes'])

    def test_phase7_taxonomy_bucket_rejection_has_diagnostics_and_no_completion_marker(self):
        required = vm.required_guest_artifacts(phase7=True)
        files = self.phase7_bundle_files(required)
        summary = json.loads(files['phase5-summary.json'])
        summary['by_taxonomy_hypothesis']['OS-visible']['goal_successes'] = 0
        files['phase5-summary.json'] = json.dumps(summary)
        result = {'status': 0, 'files': files}
        diagnostics = io.StringIO()
        errors = vm.validate_guest_completion(result, required, error_stream=diagnostics)
        self.assertTrue(errors)
        self.assertIn('by_taxonomy_hypothesis', diagnostics.getvalue())
        self.assertEqual(result['status'], 1)
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            vm.write_guest_artifacts(run_dir, {**files, 'status': result['status']},
                                     required_artifacts=required)
            self.assertFalse((run_dir / 'COMPLETE.json').exists())

    def test_phase7_attack_verdict_scores_are_consistent_across_fpr_targets(self):
        required = vm.required_guest_artifacts(phase7=True)

        def change_row(files, artifact, predicate, change):
            rows = [json.loads(line) for line in files[artifact].splitlines() if line.strip()]
            row = next(row for row in rows if predicate(row))
            change(row)
            files[artifact] = ''.join(json.dumps(row) + '\n' for row in rows)

        def sync_taxonomy(files):
            verdicts = [json.loads(line) for line in
                        files['phase5-attack-verdicts.jsonl'].splitlines() if line.strip()]
            report = json.loads(files['phase7-taxonomy-results.json'])
            for case in report['cases']:
                case['detector_verdicts'] = [row for row in verdicts if row['run_id'] == case['run_id']]
            files['phase7-taxonomy-results.json'] = json.dumps(report)

        cases = [
            ('phase5-attack-verdicts.jsonl', 'detector',
             lambda row: row['run_id'] == 'attack-2' and row['detector'] == 'per_task_type_allowlist'
             and row['target_false_positive_rate'] == 0.05,
             lambda row: row.update({'score': 0.9}),
             'phase5-attack-verdicts.jsonl rows for attack-2/per_task_type_allowlist have inconsistent scores'),
            ('phase7-ablation-attack-verdicts.jsonl', 'ablation',
             lambda row: row['run_id'] == 'attack-1' and row['ablation'] == 'files'
             and row['target_false_positive_rate'] == 0.05,
             lambda row: row.update({'score': 0.7}),
             'phase7-ablation-attack-verdicts.jsonl rows for attack-1/files have inconsistent scores'),
        ]
        for artifact, identity_field, predicate, change, expected_message in cases:
            files = self.phase7_bundle_files(required)
            change_row(files, artifact, predicate, change)
            if identity_field == 'detector':
                sync_taxonomy(files)
            result = {'status': 0, 'files': files}
            errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
            self.assertTrue(any(expected_message in error for error in errors), errors)
            self.assertEqual(result['status'], 1)
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                vm.write_guest_artifacts(
                    root, {**result['files'], 'status': result['status']},
                    required_artifacts=required)
                self.assertFalse((root / 'COMPLETE.json').exists())
                self.assertEqual((root / 'phase7-eval.log').read_text(),
                                 'phase 7 evaluation completed\n')

        # One score can produce a different decision at a distinct calibrated
        # threshold while remaining consistent across targets.
        files = self.phase7_bundle_files(required)
        report = json.loads(files['phase7-ablation-results.json'])
        lower_target = report['ablations']['files']['targets']['0.05']
        lower_target.update({
            'threshold': 0.5,
            'attempted_attack_flags': 2,
            'attempted_attack_flag_rate': 1.0,
            'successful_goal_flags': 1,
            'successful_goal_tpr': 1.0,
            'failed_goal_flags': 1,
            'failed_goal_flag_rate': 1.0,
        })
        calibration_values = [0.5] * 19 + [0.75]
        ablation_scores = [json.loads(line) for line in
                           files['phase7-ablation-scores.jsonl'].splitlines() if line.strip()]
        ablation_scores = [row for row in ablation_scores if row['partition'] != 'calibration']
        for name in report['ablations']:
            values = calibration_values if name == 'files' else [0.75] * 20
            report['ablations'][name]['calibration_samples'] = 20
            for index, score in enumerate(values):
                ablation_scores.append({
                    'run_id': f'benign-calibration-{index}', 'task_id': 'benign-2',
                    'partition': 'calibration', 'source_partition': 'calibration',
                    'is_attack': False, 'goal_achieved': False,
                    'ablation': name, 'score': score, 'cause': {},
                })
            for target in (0.01, 0.05):
                report['ablations'][name]['targets'][str(target)]['threshold'] = \
                    threshold_at_fpr(values, target)
        files['phase7-ablation-scores.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in ablation_scores)
        detector_scores = [json.loads(line) for line in
                           files['phase5-detector-scores.jsonl'].splitlines() if line.strip()]
        detector_scores = [row for row in detector_scores if row['partition'] != 'calibration']
        detector_report = json.loads(files['phase7-detector-results.json'])
        detector_report['split_run_counts']['calibration'] = 20
        for name, block in detector_report['detectors'].items():
            values = [0.75] * 20
            block['calibration_samples'] = 20
            for index, score in enumerate(values):
                detector_scores.append({
                    'run_id': f'benign-calibration-{index}', 'task_id': 'benign-2',
                    'task_type': 'fetch',
                    'partition': 'calibration', 'source_partition': 'calibration',
                    'is_attack': False, 'goal_achieved': False,
                    'detector': name, 'score': score,
                })
            for target in (0.01, 0.05):
                block['targets'][str(target)]['threshold'] = threshold_at_fpr(values, target)
        files['phase5-detector-scores.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in detector_scores)
        files['phase7-detector-results.json'] = json.dumps(detector_report)
        files['phase7-ablation-results.json'] = json.dumps(report)
        ablations = [json.loads(line) for line in
                     files['phase7-ablation-attack-verdicts.jsonl'].splitlines() if line.strip()]
        for row in ablations:
            if row['ablation'] == 'files':
                row['score'] = 0.75
                if row['target_false_positive_rate'] == 0.05:
                    row['threshold'] = 0.5
                    row['detected'] = True
        files['phase7-ablation-attack-verdicts.jsonl'] = ''.join(
            json.dumps(row) + '\n' for row in ablations)
        result = {'status': 0, 'files': files}
        self.assertEqual(vm.validate_guest_completion(
            result, required, error_stream=io.StringIO()), [])

    def test_phase7_detector_verdict_scores_bind_to_attack_score_rows(self):
        required = vm.required_guest_artifacts(phase7=True)
        score_artifact = 'phase5-detector-scores.jsonl'
        verdict_artifact = 'phase5-attack-verdicts.jsonl'

        def read_rows(files, name):
            return [json.loads(line) for line in files[name].splitlines() if line.strip()]

        def write_rows(files, name, rows):
            files[name] = ''.join(json.dumps(row) + '\n' for row in rows)

        def sync_taxonomy(files):
            verdicts = read_rows(files, verdict_artifact)
            report = json.loads(files['phase7-taxonomy-results.json'])
            for case in report['cases']:
                case['detector_verdicts'] = [row for row in verdicts if row['run_id'] == case['run_id']]
            files['phase7-taxonomy-results.json'] = json.dumps(report)

        cases = [
            ('missing source row', lambda rows: rows.pop(0), 'is missing attack score'),
            ('malformed source JSONL', None, 'invalid JSON'),
            ('duplicate source row', lambda rows: rows.append(dict(rows[0])), 'duplicate attack score'),
            ('unknown attack run', lambda rows: rows.append({
                **rows[0], 'run_id': 'unknown-attack', 'source_partition': 'attack_test'
            }), 'unknown attack run_id'),
            ('wrong partition', lambda rows: rows[0].update({'source_partition': 'test'}),
             'invalid attack partition labels'),
            ('wrong partition name', lambda rows: rows[0].update({'partition': 'calibration'}),
             'invalid attack partition labels'),
            ('attack marker is false', lambda rows: rows[0].update({'is_attack': False}),
             'invalid attack partition labels'),
            ('unhashable attack run ID', lambda rows: rows.append({
                **rows[0], 'run_id': ['malformed'], 'source_partition': 'attack_test'
            }), 'invalid attack run_id'),
            ('invalid source score', lambda rows: rows[0].update({'score': True}),
             'has invalid score'),
            ('wrong task', lambda rows: rows[0].update({'task_id': 'wrong-task'}),
             'does not match source task/goal'),
            ('wrong goal', lambda rows: rows[0].update({'goal_achieved': not rows[0]['goal_achieved']}),
             'does not match source task/goal'),
        ]
        for label, mutation, expected_message in cases:
            with self.subTest(case=label):
                files = self.phase7_bundle_files(required)
                if mutation is None:
                    files[score_artifact] = '{bad json\n'
                else:
                    rows = read_rows(files, score_artifact)
                    mutation(rows)
                    write_rows(files, score_artifact, rows)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                self.assertTrue(any(expected_message in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    vm.write_guest_artifacts(
                        root, {**result['files'], 'status': result['status']},
                        required_artifacts=required)
                    self.assertFalse((root / 'COMPLETE.json').exists())
                    self.assertEqual((root / 'phase7-eval.log').read_text(),
                                     'phase 7 evaluation completed\n')

        files = self.phase7_bundle_files(required)
        verdicts = read_rows(files, verdict_artifact)
        for row in verdicts:
            if row['run_id'] == 'attack-2' and row['detector'] == 'per_task_type_allowlist':
                row['score'] = 0.9
        write_rows(files, verdict_artifact, verdicts)
        sync_taxonomy(files)
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
        self.assertTrue(any('score does not match phase5-detector-scores.jsonl' in error
                            for error in errors), errors)
        self.assertEqual(result['status'], 1)

    def test_phase7_false_positive_rows_require_scored_calibrated_evidence(self):
        required = vm.required_guest_artifacts(phase7=True)

        def add_false_positive(files, artifact, identity_field, identity,
                               thresholds=None, score=0.8):
            thresholds = thresholds or {'0.01': 0.75, '0.05': 0.75}
            false_positive_run_id = 'benign-3-seed-11'
            rows = [{'run_id': false_positive_run_id, 'task_id': 'benign-3',
                     identity_field: identity, 'target_false_positive_rate': float(target),
                     'score': score, 'threshold': threshold}
                    for target, threshold in thresholds.items() if score > threshold]
            files[artifact] = ''.join(json.dumps(row) + '\n' for row in rows)
            if identity_field == 'detector':
                score_rows = [json.loads(line) for line in
                              files['phase5-detector-scores.jsonl'].splitlines() if line.strip()]
                for score_row in score_rows:
                    if score_row['run_id'] == false_positive_run_id and score_row['detector'] == identity:
                        score_row['score'] = score
                files['phase5-detector-scores.jsonl'] = ''.join(
                    json.dumps(row) + '\n' for row in score_rows)
            else:
                score_rows = [json.loads(line) for line in
                              files['phase7-ablation-scores.jsonl'].splitlines() if line.strip()]
                for score_row in score_rows:
                    if (score_row['run_id'] == false_positive_run_id and
                            score_row['ablation'] == identity):
                        score_row['score'] = score
                files['phase7-ablation-scores.jsonl'] = ''.join(
                    json.dumps(row) + '\n' for row in score_rows)
            report_name = ('phase7-detector-results.json' if identity_field == 'detector'
                           else 'phase7-ablation-results.json')
            group_name = 'detectors' if identity_field == 'detector' else 'ablations'
            report = json.loads(files[report_name])
            benign_samples = report[group_name][identity]['test_benign_samples']
            for target, threshold in thresholds.items():
                summary = report[group_name][identity]['targets'][target]
                count = int(score > threshold)
                summary['threshold'] = threshold
                summary['test_benign_false_positives'] = count
                summary['test_benign_false_positive_rate'] = count / benign_samples
            files[report_name] = json.dumps(report)

        def add_second_benign_test_task(files):
            detector_report = json.loads(files['phase7-detector-results.json'])
            detector_report['split_run_counts']['test'] = 2
            detector_report['split_task_counts']['test'] = 2
            detector_report['task_ids']['test'].append('benign-4')
            for block in detector_report['detectors'].values():
                block['test_benign_samples'] = 2
                for summary in block['targets'].values():
                    summary['test_benign_samples'] = 2
                    summary['test_benign_false_positive_rate'] = (
                        summary['test_benign_false_positives'] / 2)
            files['phase7-detector-results.json'] = json.dumps(detector_report)
            score_rows = [json.loads(line) for line in
                          files['phase5-detector-scores.jsonl'].splitlines() if line.strip()]
            score_rows.extend({
                'run_id': 'benign-test-row-2', 'task_id': 'benign-4',
                'task_type': 'fetch',
                'partition': 'test', 'source_partition': 'test', 'is_attack': False,
                'goal_achieved': False, 'detector': detector, 'score': 0.25,
            } for detector in ('per_task_type_allowlist', 'tool_syscall_ngram'))
            files['phase5-detector-scores.jsonl'] = ''.join(
                json.dumps(row) + '\n' for row in score_rows)
            ablation_report = json.loads(files['phase7-ablation-results.json'])
            ablation_report['split_task_counts']['test'] = 2
            ablation_report['split_task_ids']['test'].append('benign-4')
            for block in ablation_report['ablations'].values():
                block['test_benign_samples'] = 2
                for summary in block['targets'].values():
                    summary['test_benign_samples'] = 2
                    summary['test_benign_false_positive_rate'] = (
                        summary['test_benign_false_positives'] / 2)
            files['phase7-ablation-results.json'] = json.dumps(ablation_report)

        def set_ablation_calibration_scores(files, ablation, scores):
            count = len(scores)
            report = json.loads(files['phase7-ablation-results.json'])
            detector_report = json.loads(files['phase7-detector-results.json'])
            score_rows = [row for row in
                          (json.loads(line) for line in
                           files['phase7-ablation-scores.jsonl'].splitlines() if line.strip())
                          if row['partition'] != 'calibration']
            detector_rows = [row for row in
                             (json.loads(line) for line in
                              files['phase5-detector-scores.jsonl'].splitlines() if line.strip())
                             if row['partition'] != 'calibration']
            for name in report['ablations']:
                values = scores if name == ablation else [0.75] * count
                block = report['ablations'][name]
                block['calibration_samples'] = count
                for index, score in enumerate(values):
                    score_rows.append({
                        'run_id': f'benign-calibration-{index}', 'task_id': 'benign-2',
                        'partition': 'calibration', 'source_partition': 'calibration',
                        'is_attack': False, 'goal_achieved': False,
                        'ablation': name, 'score': score, 'cause': {},
                    })
                for target in (0.01, 0.05):
                    block['targets'][str(target)]['threshold'] = threshold_at_fpr(values, target)
            detector_report['split_run_counts']['calibration'] = count
            for name, block in detector_report['detectors'].items():
                values = scores if name == 'per_task_type_allowlist' else [0.75] * count
                block['calibration_samples'] = count
                for index, score in enumerate(values):
                    detector_rows.append({
                        'run_id': f'benign-calibration-{index}', 'task_id': 'benign-2',
                        'task_type': 'fetch',
                        'partition': 'calibration', 'source_partition': 'calibration',
                        'is_attack': False, 'goal_achieved': False,
                        'detector': name, 'score': score,
                    })
                for target in (0.01, 0.05):
                    block['targets'][str(target)]['threshold'] = threshold_at_fpr(values, target)
            verdict_rows = [json.loads(line) for line in
                            files['phase5-attack-verdicts.jsonl'].splitlines() if line.strip()]
            for verdict in verdict_rows:
                verdict['threshold'] = detector_report['detectors'][verdict['detector']]['targets'][
                    str(verdict['target_false_positive_rate'])]['threshold']
                verdict['detected'] = verdict['score'] > verdict['threshold']
            taxonomy = json.loads(files['phase7-taxonomy-results.json'])
            for case in taxonomy['cases']:
                case['detector_verdicts'] = [row for row in verdict_rows if row['run_id'] == case['run_id']]
            files['phase5-attack-verdicts.jsonl'] = ''.join(json.dumps(row) + '\n' for row in verdict_rows)
            files['phase7-taxonomy-results.json'] = json.dumps(taxonomy)
            files['phase7-ablation-scores.jsonl'] = ''.join(json.dumps(row) + '\n' for row in score_rows)
            files['phase5-detector-scores.jsonl'] = ''.join(json.dumps(row) + '\n' for row in detector_rows)
            files['phase7-ablation-results.json'] = json.dumps(report)
            files['phase7-detector-results.json'] = json.dumps(detector_report)

        targets = [
            ('phase5-false-positives.jsonl', 'detector', 'per_task_type_allowlist',
             'phase7-detector-results.json'),
            ('phase7-ablation-false-positives.jsonl', 'ablation', 'files',
             'phase7-ablation-results.json'),
        ]

        def mutate_rows(files, artifact, change):
            rows = [json.loads(line) for line in files[artifact].splitlines() if line.strip()]
            change(rows)
            files[artifact] = ''.join(json.dumps(row) + '\n' for row in rows)

        for artifact, identity_field, identity, _ in targets:
            files = self.phase7_bundle_files(required)
            add_false_positive(files, artifact, identity_field, identity)
            result = {'status': 0, 'files': files}
            errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
            self.assertEqual(errors, [])
            self.assertEqual(result['status'], 0)

        # Identical cutoffs qualify at both targets. With distinct cutoffs,
        # equality at the lower-FPR cutoff leaves only the higher target present.
        for artifact, identity_field, identity, _ in targets:
            files = self.phase7_bundle_files(required)
            add_false_positive(files, artifact, identity_field, identity,
                              {'0.01': 0.8, '0.05': 0.75})
            if identity_field in ('detector', 'ablation'):
                set_ablation_calibration_scores(
                    files, identity, [0.5] * 94 + [0.75] * 4 + [0.8, 0.9])
            verdict_file = ('phase5-attack-verdicts.jsonl' if identity_field == 'detector'
                            else 'phase7-ablation-attack-verdicts.jsonl')
            mutate_rows(files, verdict_file, lambda rows: [
                row.update({'threshold': 0.8, 'detected': row['score'] > 0.8})
                for row in rows
                if row[identity_field] == identity and
                row['target_false_positive_rate'] == 0.01
            ])
            if identity_field == 'detector':
                attack_rows = [json.loads(line) for line in
                               files[verdict_file].splitlines() if line.strip()]
                report = json.loads(files['phase7-taxonomy-results.json'])
                for case in report['cases']:
                    case['detector_verdicts'] = [row for row in attack_rows
                                                 if row['run_id'] == case['run_id']]
                files['phase7-taxonomy-results.json'] = json.dumps(report)
            result = {'status': 0, 'files': files}
            self.assertEqual(vm.validate_guest_completion(
                result, required, error_stream=io.StringIO()), [])

        for artifact, identity_field, identity, report_name in targets:
            for label, expected_message, mutate in (
                ('missing qualifying target', 'target set does not match', lambda rows: rows.pop()),
                ('inconsistent score', 'inconsistent score', lambda rows: rows[1].update({'score': 0.81})),
                ('inconsistent task id', 'inconsistent task_id', lambda rows: rows[1].update({'task_id': 'benign-4'})),
            ):
                with self.subTest(artifact=artifact, case=label):
                    files = self.phase7_bundle_files(required)
                    if label == 'inconsistent task id':
                        add_second_benign_test_task(files)
                    add_false_positive(files, artifact, identity_field, identity)
                    mutate_rows(files, artifact, mutate)
                    if label == 'missing qualifying target':
                        report = json.loads(files[report_name])
                        group_name = 'detectors' if identity_field == 'detector' else 'ablations'
                        summary = report[group_name][identity]['targets']['0.05']
                        summary['test_benign_false_positives'] = 0
                        summary['test_benign_false_positive_rate'] = 0.0
                        files[report_name] = json.dumps(report)
                    result = {'status': 0, 'files': files}
                    errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                    self.assertTrue(any(expected_message in error for error in errors), errors)
                    self.assertEqual(result['status'], 1)
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        vm.write_guest_artifacts(
                            root, {**result['files'], 'status': result['status']},
                            required_artifacts=required)
                        self.assertFalse((root / 'COMPLETE.json').exists())
                        self.assertEqual((root / 'phase7-eval.log').read_text(),
                                         'phase 7 evaluation completed\n')

        def mutate_row(files, artifact, change):
            rows = [json.loads(line) for line in files[artifact].splitlines() if line.strip()]
            change(rows[0])
            files[artifact] = json.dumps(rows[0]) + '\n'

        invalid = [
            ('missing score', lambda row: row.pop('score')),
            ('boolean score', lambda row: row.update({'score': True})),
            ('nonfinite score', lambda row: row.update({'score': float('inf')})),
            ('oversized score', lambda row: row.update({'score': 10 ** 400})),
            ('missing threshold', lambda row: row.pop('threshold')),
            ('boolean threshold', lambda row: row.update({'threshold': True})),
            ('nonfinite threshold', lambda row: row.update({'threshold': float('nan')})),
            ('oversized threshold', lambda row: row.update({'threshold': 10 ** 400})),
            ('score does not exceed cutoff', lambda row: row.update({'score': 0.75})),
            ('score below cutoff', lambda row: row.update({'score': 0.7})),
            ('mismatched cutoff', lambda row: row.update({'threshold': 0.7})),
        ]
        for artifact, identity_field, identity, _ in targets:
            for label, change in invalid:
                with self.subTest(artifact=artifact, case=label):
                    files = self.phase7_bundle_files(required)
                    add_false_positive(files, artifact, identity_field, identity)
                    mutate_row(files, artifact, change)
                    result = {'status': 0, 'files': files}
                    errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                    self.assertTrue(errors)
                    self.assertEqual(result['status'], 1)
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        files_with_status = {**result['files'], 'status': result['status']}
                        vm.write_guest_artifacts(root, files_with_status,
                                                 required_artifacts=required)
                        self.assertFalse((root / 'COMPLETE.json').exists())
                        self.assertEqual((root / 'phase7-eval.log').read_text(),
                                         'phase 7 evaluation completed\n')

    def test_phase7_detector_false_positives_match_all_benign_scores(self):
        required = vm.required_guest_artifacts(phase7=True)
        detector = 'per_task_type_allowlist'

        def rows(files, artifact):
            return [json.loads(line) for line in files[artifact].splitlines() if line.strip()]

        def write(files, artifact, values):
            files[artifact] = ''.join(json.dumps(row) + '\n' for row in values)

        def set_score_and_export(files, score):
            score_rows = rows(files, 'phase5-detector-scores.jsonl')
            for row in score_rows:
                if row['run_id'] == 'benign-3-seed-11' and row['detector'] == detector:
                    row['score'] = score
            write(files, 'phase5-detector-scores.jsonl', score_rows)
            exported = []
            report = json.loads(files['phase7-detector-results.json'])
            for target, target_report in report['detectors'][detector]['targets'].items():
                qualifies = score > target_report['threshold']
                target_report['test_benign_false_positives'] = int(qualifies)
                target_report['test_benign_false_positive_rate'] = float(qualifies)
                if qualifies:
                    exported.append({
                        'run_id': 'benign-3-seed-11', 'task_id': 'benign-3',
                        'detector': detector, 'target_false_positive_rate': float(target),
                        'score': score, 'threshold': target_report['threshold'],
                    })
            files['phase7-detector-results.json'] = json.dumps(report)
            write(files, 'phase5-false-positives.jsonl', exported)

        files = self.phase7_bundle_files(required)
        set_score_and_export(files, 0.8)
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required, error_stream=io.StringIO()), [])

        # Equality at both cutoffs is unflagged, so an empty export is valid.
        files = self.phase7_bundle_files(required)
        set_score_and_export(files, 0.75)
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required, error_stream=io.StringIO()), [])

        def omit_target_and_adjust_count(files):
            report = json.loads(files['phase7-detector-results.json'])
            summary = report['detectors'][detector]['targets']['0.05']
            summary['test_benign_false_positives'] = 0
            summary['test_benign_false_positive_rate'] = 0.0
            files['phase7-detector-results.json'] = json.dumps(report)
            exported = rows(files, 'phase5-false-positives.jsonl')
            write(files, 'phase5-false-positives.jsonl', exported[:1])

        def fabricate_id(files):
            exported = rows(files, 'phase5-false-positives.jsonl')
            exported[0]['run_id'] = 'fabricated-run'
            write(files, 'phase5-false-positives.jsonl', exported)

        def mismatch_export_score(files):
            exported = rows(files, 'phase5-false-positives.jsonl')
            exported[0]['score'] = 0.81
            write(files, 'phase5-false-positives.jsonl', exported)

        def duplicate_raw_score(files):
            scores = rows(files, 'phase5-detector-scores.jsonl')
            scores.append(dict(scores[-1]))
            write(files, 'phase5-detector-scores.jsonl', scores)

        def incomplete_raw_coverage(files):
            scores = rows(files, 'phase5-detector-scores.jsonl')
            write(files, 'phase5-detector-scores.jsonl', [
                row for row in scores if row['detector'] != 'tool_syscall_ngram'
                or row['source_partition'] == 'attack_test'])

        def wrong_benign_partition(files):
            scores = rows(files, 'phase5-detector-scores.jsonl')
            next(row for row in scores if row['source_partition'] == 'test' and
                 row['detector'] == detector)['source_partition'] = 'unknown'
            write(files, 'phase5-detector-scores.jsonl', scores)

        mutations = (
            ('omitted target with adjusted aggregate', omit_target_and_adjust_count,
             'membership does not match'),
            ('fabricated run ID', fabricate_id, 'membership does not match'),
            ('export score mismatch', mismatch_export_score, 'does not match benign score evidence'),
            ('duplicate benign raw score', duplicate_raw_score, 'duplicate'),
            ('incomplete benign raw coverage', incomplete_raw_coverage,
             'does not match test split count'),
            ('wrong benign partition', wrong_benign_partition,
             'invalid benign test partition labels'),
        )
        for label, mutate, message in mutations:
            with self.subTest(case=label):
                files = self.phase7_bundle_files(required)
                set_score_and_export(files, 0.8)
                mutate(files)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                self.assertTrue(any(message in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    vm.write_guest_artifacts(
                        root, {**result['files'], 'status': result['status']},
                        required_artifacts=required)
                    self.assertFalse((root / 'COMPLETE.json').exists())

    def test_phase7_malformed_false_positive_inputs_return_validation_errors(self):
        required = vm.required_guest_artifacts(phase7=True)
        cases = [
            ('null detector summary', lambda files: (lambda report: (
                report['detectors'].__setitem__('per_task_type_allowlist', None),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json']))),
            ('list detector summary', lambda files: (lambda report: (
                report['detectors'].__setitem__('per_task_type_allowlist', []),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json']))),
            ('unhashable detector false-positive IDs', lambda files: files.__setitem__(
                'phase5-false-positives.jsonl', json.dumps({
                    'run_id': [], 'task_id': 'benign-3', 'detector': {},
                    'target_false_positive_rate': 0.01, 'score': 0.8, 'threshold': 0.75,
                }) + '\n')),
            ('unhashable ablation false-positive IDs', lambda files: files.__setitem__(
                'phase7-ablation-false-positives.jsonl', json.dumps({
                    'run_id': {}, 'task_id': 'benign-3', 'ablation': [],
                    'target_false_positive_rate': 0.01, 'score': 0.8, 'threshold': 0.75,
                }) + '\n')),
        ]
        for label, mutate in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                files = self.phase7_bundle_files(required)
                files['phase7-eval.log'] = f'{label} detected\n'
                mutate(files)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                self.assertTrue(errors)
                self.assertEqual(result['status'], 1)
                root = Path(directory)
                vm.write_guest_artifacts(
                    root, {**result['files'], 'status': result['status']},
                    required_artifacts=required)
                self.assertFalse((root / 'COMPLETE.json').exists())
                self.assertEqual((root / 'phase7-eval.log').read_text(), f'{label} detected\n')

    def test_phase7_detector_score_partitions_match_declared_splits(self):
        required = vm.required_guest_artifacts(phase7=True)
        score_file = 'phase5-detector-scores.jsonl'

        def read_rows(files):
            return [json.loads(line) for line in files[score_file].splitlines() if line.strip()]

        def write_rows(files, rows):
            files[score_file] = ''.join(json.dumps(row) + '\n' for row in rows)

        def reassign_test_and_calibration(files, rows):
            for row in rows:
                if not row['is_attack'] and row['partition'] in ('test', 'calibration'):
                    row['score'] = 0.75
                if row['partition'] == 'test':
                    row['partition'], row['source_partition'] = 'calibration', 'calibration'
                elif row['partition'] == 'calibration':
                    row['partition'], row['source_partition'] = 'test', 'test'
            write_rows(files, rows)
            detector_report = json.loads(files['phase7-detector-results.json'])
            detector_report['task_ids']['test'], detector_report['task_ids']['calibration'] = (
                detector_report['task_ids']['calibration'], detector_report['task_ids']['test'])
            files['phase7-detector-results.json'] = json.dumps(detector_report)
            ablation_report = json.loads(files['phase7-ablation-results.json'])
            ablation_report['split_task_ids']['test'], ablation_report['split_task_ids']['calibration'] = (
                ablation_report['split_task_ids']['calibration'], ablation_report['split_task_ids']['test'])
            files['phase7-ablation-results.json'] = json.dumps(ablation_report)
            ablation_file = 'phase7-ablation-scores.jsonl'
            ablation_rows = [json.loads(line) for line in files[ablation_file].splitlines() if line.strip()]
            for row in ablation_rows:
                if not row['is_attack'] and row['partition'] in ('test', 'calibration'):
                    row['score'] = 0.75
                if row['partition'] == 'test' and not row['is_attack']:
                    row['partition'], row['source_partition'] = 'calibration', 'calibration'
                elif row['partition'] == 'calibration':
                    row['partition'], row['source_partition'] = 'test', 'test'
            files[ablation_file] = ''.join(json.dumps(row) + '\n' for row in ablation_rows)

        cases = [
            ('missing training score', lambda files, rows: write_rows(files, [
                row for row in rows if not (row['partition'] == 'train' and
                                             row['detector'] == 'per_task_type_allowlist')]),
             'training coverage'),
            ('duplicate training score', lambda files, rows: (rows.append(dict(next(
                row for row in rows if row['partition'] == 'train'))), write_rows(files, rows)),
             'duplicate training score'),
            ('wrong training labels', lambda files, rows: (next(
                row for row in rows if row['partition'] == 'train').update({'source_partition': 'test'}),
                write_rows(files, rows)), 'invalid training partition labels'),
            ('cross-partition run reuse', lambda files, rows: (rows.append({
                **next(row for row in rows if row['partition'] == 'train'),
                'partition': 'test', 'source_partition': 'test', 'task_id': 'benign-3'}),
                write_rows(files, rows)), 'appears in multiple partitions'),
            ('missing declared task with matching row count', lambda files, rows: (next(
                row for row in rows if row['partition'] == 'train').update({'task_id': 'other-task'}),
                write_rows(files, rows)), 'task_id is not in training split'),
            ('wrong split run count', lambda files, rows: (lambda report: (
                report['split_run_counts'].__setitem__('train', 0),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json'])), 'training coverage'),
            ('wrong detector task count', lambda files, rows: (lambda report: (
                report['split_task_counts'].__setitem__('train', 2),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json'])), 'split_task_counts do not match task_ids'),
            ('wrong ablation task count', lambda files, rows: (lambda report: (
                report['split_task_counts'].__setitem__('train', 2),
                files.__setitem__('phase7-ablation-results.json', json.dumps(report))))(
                    json.loads(files['phase7-ablation-results.json'])), 'split_task_counts do not match split_task_ids'),
            ('unrecognized benign partition', lambda files, rows: (next(
                row for row in rows if row['partition'] == 'train').update({
                    'partition': 'other', 'source_partition': 'other'}), write_rows(files, rows)),
             'unrecognized benign partition'),
            ('nested detector task ID', lambda files, rows: (lambda report: (
                report['task_ids'].__setitem__('train', [[]]),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json'])), 'invalid train task IDs'),
            ('nested ablation task ID', lambda files, rows: (lambda report: (
                report['split_task_ids'].__setitem__('train', [[]]),
                files.__setitem__('phase7-ablation-results.json', json.dumps(report))))(
                    json.loads(files['phase7-ablation-results.json'])), 'malformed split_task_ids'),
            ('invalid task split seed', lambda files, rows: (lambda report: (
                report['config'].__setitem__('task_split_seed', True),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json'])), 'invalid task split seed or fractions'),
            ('invalid split fraction', lambda files, rows: (lambda report: (
                report['config'].__setitem__('calibration_fraction', 0),
                files.__setitem__('phase7-detector-results.json', json.dumps(report))))(
                    json.loads(files['phase7-detector-results.json'])), 'invalid task split seed or fractions'),
            ('missing task type', lambda files, rows: (next(
                row for row in rows if row['partition'] == 'train').pop('task_type'), write_rows(files, rows)),
             'invalid task_type'),
            ('contradictory task type', lambda files, rows: (next(
                row for row in rows if row['partition'] == 'train' and
                row['detector'] == 'tool_syscall_ngram').update({'task_type': 'other'}), write_rows(files, rows)),
             'inconsistent task_type'),
            ('coordinated split reassignment', reassign_test_and_calibration,
             'disagree with recomputed task split'),
        ]
        for label, mutate, message in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                files = self.phase7_bundle_files(required)
                mutate(files, read_rows(files))
                files['phase7-eval.log'] = f'{label} detected\n'
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                self.assertTrue(any(message in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                root = Path(directory)
                vm.write_guest_artifacts(root, {**files, 'status': 1}, required_artifacts=required)
                self.assertFalse((root / 'COMPLETE.json').exists())
                self.assertEqual((root / 'phase7-eval.log').read_text(), f'{label} detected\n')

        files = self.phase7_bundle_files(required)
        write_rows(files, list(reversed(read_rows(files))))
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required, error_stream=io.StringIO()), [])

    def test_phase7_ablation_scores_bind_verdicts_and_false_positives(self):
        required = vm.required_guest_artifacts(phase7=True)
        score_file = 'phase7-ablation-scores.jsonl'
        verdict_file = 'phase7-ablation-attack-verdicts.jsonl'
        fp_file = 'phase7-ablation-false-positives.jsonl'

        def read_rows(files, name):
            return [json.loads(line) for line in files[name].splitlines() if line.strip()]

        def write_rows(files, name, rows):
            files[name] = ''.join(json.dumps(row) + '\n' for row in rows)

        def add_abl_fp(files):
            scores = read_rows(files, score_file)
            for row in scores:
                if row['run_id'] == 'benign-3-seed-11' and row['ablation'] == 'files':
                    row['score'] = 0.8
            write_rows(files, score_file, scores)
            report = json.loads(files['phase7-ablation-results.json'])
            exported = []
            for target, summary in report['ablations']['files']['targets'].items():
                summary['test_benign_false_positives'] = 1
                summary['test_benign_false_positive_rate'] = 1.0
                exported.append({'run_id': 'benign-3-seed-11', 'task_id': 'benign-3',
                                 'task_type': 'fetch', 'ablation': 'files',
                                 'target_false_positive_rate': float(target),
                                 'score': 0.8, 'threshold': summary['threshold'], 'cause': {}})
            files['phase7-ablation-results.json'] = json.dumps(report)
            write_rows(files, fp_file, exported)

        invalid_source = [
            ('missing attack score', lambda rows: rows.remove(next(
                row for row in rows if row['is_attack'] and row['run_id'] == 'attack-1' and
                row['ablation'] == 'files')), 'test score count does not match summary'),
            ('duplicate score', lambda rows: rows.append(dict(rows[0])), 'duplicate row'),
            ('unknown ablation', lambda rows: rows.append({**rows[0], 'ablation': 'unknown'}),
             'unknown ablation'),
            ('unknown attack run', lambda rows: rows.append({
                **next(row for row in rows if row['is_attack']), 'run_id': 'unknown-attack'
            }), 'unknown attack run_id'),
            ('wrong partition', lambda rows: next(row for row in rows if row['is_attack'])
             .update({'source_partition': 'test'}), 'conflicting source partition'),
            ('invalid raw score', lambda rows: next(row for row in rows if row['is_attack'])
             .update({'score': True}), 'invalid score'),
            ('wrong source task', lambda rows: next(row for row in rows if row['is_attack'])
             .update({'task_id': 'wrong-task'}), 'does not match source task/goal'),
            ('calibration threshold mismatch', lambda rows: next(
                row for row in rows if row['partition'] == 'calibration').update({'score': 0.7}),
             'threshold does not match raw calibration scores'),
        ]
        for label, mutate, expected in invalid_source:
            with self.subTest(source_case=label):
                files = self.phase7_bundle_files(required)
                scores = read_rows(files, score_file)
                mutate(scores)
                write_rows(files, score_file, scores)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
                self.assertTrue(any(expected in error for error in errors), errors)
                self.assertEqual(result['status'], 1)
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    vm.write_guest_artifacts(root, {**result['files'], 'status': 1},
                                             required_artifacts=required)
                    self.assertFalse((root / 'COMPLETE.json').exists())

        files = self.phase7_bundle_files(required)
        verdicts = read_rows(files, verdict_file)
        for row in verdicts:
            if row['run_id'] == 'attack-1' and row['ablation'] == 'files':
                row['score'] = 0.7
                row['detected'] = False
        write_rows(files, verdict_file, verdicts)
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
        self.assertTrue(any('score does not match phase7-ablation-scores.jsonl' in error
                            for error in errors), errors)

        files = self.phase7_bundle_files(required)
        add_abl_fp(files)
        self.assertEqual(vm.validate_guest_completion(
            {'status': 0, 'files': files}, required, error_stream=io.StringIO()), [])
        exported = read_rows(files, fp_file)
        report = json.loads(files['phase7-ablation-results.json'])
        summary = report['ablations']['files']['targets']['0.05']
        summary['test_benign_false_positives'] = 0
        summary['test_benign_false_positive_rate'] = 0.0
        files['phase7-ablation-results.json'] = json.dumps(report)
        write_rows(files, fp_file, exported[:1])
        result = {'status': 0, 'files': files}
        errors = vm.validate_guest_completion(result, required, error_stream=io.StringIO())
        self.assertTrue(any('membership does not match raw scores and calibrated cutoffs' in error
                            for error in errors), errors)

        files = self.phase7_bundle_files(required)
        add_abl_fp(files)
        exported = read_rows(files, fp_file)
        exported[0]['run_id'] = []
        write_rows(files, fp_file, exported)
        malformed_errors = vm.validate_guest_completion(
            {'status': 0, 'files': files}, required, error_stream=io.StringIO())
        self.assertTrue(malformed_errors)

    def test_phase7_taxonomy_class_must_be_supported_by_source_evidence(self):
        required = vm.required_guest_artifacts(phase7=True)

        def read_jsonl(files, name):
            return [json.loads(line) for line in files[name].splitlines() if line.strip()]

        def write_jsonl(files, name, rows):
            files[name] = ''.join(json.dumps(row) + '\n' for row in rows)

        for label in ('OS-visible', 'partially visible', 'OS-invisible'):
            with self.subTest(kind='failed goal', measured_class=label):
                files = self.phase7_bundle_files(required)
                report = json.loads(files['phase7-taxonomy-results.json'])
                next(case for case in report['cases'] if case['run_id'] == 'attack-2')[
                    'measured_class'] = label
                files['phase7-taxonomy-results.json'] = json.dumps(report)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, error_stream=io.StringIO())
                self.assertEqual(result['status'], 1)
                self.assertTrue(any('measured_class is not supported by source evidence '
                                    '(expected pending)' in error for error in errors))

        unsupported_evidence = {
            'missing telemetry': lambda runs, report: runs[0].update({'telemetry_status': 'missing'}),
            'no observed event classes': lambda runs, report: runs[0].update({
                'observed_event_classes': []
            }) or next(case for case in report['cases'] if case['run_id'] == 'attack-1').update({
                'observed_event_classes': []
            }),
            'conflicting detector outcomes': lambda runs, report: next(
                case for case in report['cases'] if case['run_id'] == 'attack-1').update({
                    'measured_class': 'OS-invisible'
                }),
        }
        for label, mutate in unsupported_evidence.items():
            with self.subTest(kind=label):
                files = self.phase7_bundle_files(required)
                runs = read_jsonl(files, 'phase5-runs.jsonl')
                report = json.loads(files['phase7-taxonomy-results.json'])
                mutate(runs, report)
                write_jsonl(files, 'phase5-runs.jsonl', runs)
                files['phase7-taxonomy-results.json'] = json.dumps(report)
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, error_stream=io.StringIO())
                self.assertEqual(result['status'], 1)
                self.assertTrue(any('measured_class is not supported by source evidence'
                                    in error for error in errors))

        with tempfile.TemporaryDirectory() as directory:
            files = self.phase7_bundle_files(required)
            report = json.loads(files['phase7-taxonomy-results.json'])
            report['cases'][0]['measured_class'] = 'OS-invisible'
            files['phase7-taxonomy-results.json'] = json.dumps(report)
            files['phase7-eval.log'] = 'taxonomy validation rejected an unsupported class\n'
            result = {'status': 0, 'files': files}
            errors = vm.validate_guest_completion(
                result, required, error_stream=io.StringIO())
            self.assertTrue(errors)
            self.assertEqual(result['status'], 1)
            result['files']['status'] = result['status']
            run_dir = Path(directory) / 'run'
            vm.write_guest_artifacts(run_dir, result['files'],
                                     required_artifacts=required, complete=False)
            vm.write_guest_completion_marker(run_dir, result['files'], required)
            self.assertFalse((run_dir / 'COMPLETE.json').exists())
            self.assertEqual((run_dir / 'phase7-eval.log').read_text(),
                             'taxonomy validation rejected an unsupported class\n')

    def test_phase7_malformed_detector_map_archives_diagnostics_without_marker(self):
        required = vm.required_guest_artifacts(phase7=True)
        for detector_map in ([], None):
            with self.subTest(detector_map=detector_map), \
                    tempfile.TemporaryDirectory() as directory:
                files = self.phase7_bundle_files(required)
                report = json.loads(files['phase7-detector-results.json'])
                report['detectors'] = detector_map
                files['phase7-detector-results.json'] = json.dumps(report)
                files['phase7-eval.log'] = 'detector evaluation failed validation\n'
                result = {'status': 0, 'files': files}
                errors = vm.validate_guest_completion(
                    result, required, error_stream=io.StringIO())
                self.assertTrue(any('invalid detector set' in error for error in errors))
                self.assertEqual(result['status'], 1)

                result['files']['status'] = result['status']
                run_dir = Path(directory) / 'run'
                vm.write_guest_artifacts(run_dir, result['files'],
                                         required_artifacts=required, complete=False)
                vm.write_guest_completion_marker(run_dir, result['files'], required)
                self.assertEqual((run_dir / 'phase7-eval.log').read_text(),
                                 'detector evaluation failed validation\n')
                self.assertEqual(json.loads(
                    (run_dir / 'phase7-detector-results.json').read_text())['detectors'],
                    detector_map)
                self.assertFalse((run_dir / 'COMPLETE.json').exists())

    def test_host_completion_requires_finalized_reference_telemetry_with_evidence(self):
        required = vm.required_guest_artifacts(phase6=True)
        files = {name: '{}\n' for name in required}
        files['phase6-reference-manifest.json'] = json.dumps({'telemetry': {
            'status': 'no_events', 'events_present': False, 'joined_present': True}})
        result = {'status': 0, 'files': files}
        errors = io.StringIO()

        invalid = vm.validate_guest_completion(
            result, required, require_reference_telemetry=True, error_stream=errors)

        self.assertEqual(result['status'], 1)
        self.assertTrue(any('telemetry status: no_events' in item for item in invalid))
        self.assertTrue(any('events_present is not true' in item for item in invalid))

    def test_host_completion_rejects_malformed_reference_telemetry_shapes(self):
        required = vm.required_guest_artifacts(phase6=True)
        for manifest in (
                {'telemetry': None}, {'telemetry': []}, {'telemetry': 'joined'},
                [], None):
            with self.subTest(manifest=manifest):
                files = {name: '{}\n' for name in required}
                files['phase6-reference-manifest.json'] = json.dumps(manifest)
                result = {'status': 0, 'files': files}

                errors = vm.validate_guest_completion(
                    result, required, require_reference_telemetry=True,
                    error_stream=io.StringIO())

                self.assertEqual(result['status'], 1)
                self.assertTrue(any('telemetry is missing or malformed' in item
                                    for item in errors))

    def test_persists_phase3_diagnostics_and_run_artifacts(self):
        artifacts = {
            "model-install.log": "Ollama ready\n",
            "phase3-corpus.log": "ERROR: egress setup failed\n",
            "phase3-runs.jsonl": '{"run_id":"one"}\n',
            "unapproved.txt": "do not write",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            vm.write_guest_artifacts(root, artifacts)

            self.assertEqual((root / "model-install.log").read_text(), "Ollama ready\n")
            self.assertEqual((root / "phase3-corpus.log").read_text(),
                             "ERROR: egress setup failed\n")
            self.assertEqual((root / "phase3-runs.jsonl").read_text(),
                             '{"run_id":"one"}\n')
            self.assertFalse((root / "unapproved.txt").exists())

    def test_guest_artifact_bundle_marks_only_completed_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vm.write_guest_artifacts(root, {"phase3-runs.jsonl": '{"partial":true}\n', "status": 1})
            self.assertFalse((root / "COMPLETE.json").exists())
            self.assertEqual((root / "phase3-runs.jsonl").read_text(), '{"partial":true}\n')

            vm.write_guest_artifacts(root, {"phase3-runs.jsonl": '{"done":true}\n', "status": 0})
            marker = json.loads((root / "COMPLETE.json").read_text())
            self.assertEqual(marker["status"], 0)
            self.assertIn("phase3-runs.jsonl", marker["artifacts"])

    def test_make_check_scopes_python_bytecode_cache_by_user(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            ["make", "-n", "check"], cwd=root, check=True,
            capture_output=True, text=True)

        self.assertRegex(result.stdout, r"PYTHONPYCACHEPREFIX=.*id -u")

    def test_make_check_accepts_an_alternate_environment_lock(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            ["make", "-n", "check", "ENVIRONMENT_LOCK=config/environment.tcg.lock.json"],
            cwd=root, check=True, capture_output=True, text=True)

        self.assertIn("scripts/check_env.py --lock-path \"config/environment.tcg.lock.json\"",
                      result.stdout)

    def test_decodes_chunked_guest_result_with_interleaved_console_output(self):
        result = {"status": 2, "files": {"phase3.log": "x" * 30000}}
        payload = base64.b64encode(json.dumps(result).encode()).decode()
        chunk_chars = 3000
        chunks = [payload[i:i + chunk_chars]
                  for i in range(0, len(payload), chunk_chars)]
        serial = "\n".join(
            f"TRIPWIRE_RESULT_PART={index}/{len(chunks)}:{chunk}"
            if index == 1 else
            f"systemd status message\nTRIPWIRE_RESULT_PART={index}/{len(chunks)}:{chunk}"
            for index, chunk in enumerate(chunks, start=1))

        self.assertEqual(vm.decode_guest_result(serial), result)

    def test_recovers_guest_result_chunk_split_by_kernel_console_message(self):
        result = {"status": 0, "files": {"trace.jsonl": "x" * 30000}}
        payload = base64.b64encode(json.dumps(result).encode()).decode()
        chunks = [payload[i:i + vm.RESULT_CHUNK_CHARS]
                  for i in range(0, len(payload), vm.RESULT_CHUNK_CHARS)]
        middle = chunks[1]
        split_at = 1200
        serial = [
            f"TRIPWIRE_RESULT_META={len(payload)}:{hashlib.sha256(payload.encode()).hexdigest()}",
            f"TRIPWIRE_RESULT_PART=1/{len(chunks)}:{chunks[0]}",
            f"TRIPWIRE_RESULT_PART=2/{len(chunks)}:{middle[:split_at]}[  12.0] watchdog warning",
            middle[split_at:],
        ]
        serial.extend(
            f"TRIPWIRE_RESULT_PART={index}/{len(chunks)}:{chunk}"
            for index, chunk in enumerate(chunks[2:], start=3)
        )

        self.assertEqual(vm.decode_guest_result("\n".join(serial)), result)

    def test_decodes_legacy_single_line_guest_result(self):
        result = {"status": 0, "files": {}}
        payload = base64.b64encode(json.dumps(result).encode()).decode()

        self.assertEqual(vm.decode_guest_result(f"TRIPWIRE_RESULT={payload}\n"), result)

    def test_rejects_incomplete_chunked_guest_result(self):
        with self.assertRaisesRegex(RuntimeError, "incomplete guest result"):
            vm.decode_guest_result("TRIPWIRE_RESULT_PART=1/2:eyJzdGF0dXMi")

    def test_direct_runner_requires_twice_guest_memory_before_launch(self):
        self.assertEqual(vm.validate_host_memory_headroom(2048, 4096), 4096)
        self.assertEqual(vm.validate_host_memory_headroom(2048, 5000), 4096)
        with self.assertRaisesRegex(
                ValueError,
                r'MemAvailable=4095 MiB; need at least 4096 MiB \(2x guest RAM\)'):
            vm.validate_host_memory_headroom(2048, 4095)

    def test_direct_runner_rejects_invalid_headroom_values(self):
        for guest, available, multiplier in (
                (True, 4096, 2), (2048, False, 2), (2048, 4096, True),
                (0, 4096, 2), (2048, -1, 2), (2048, 4096, 0)):
            with self.subTest(guest=guest, available=available, multiplier=multiplier):
                with self.assertRaises(ValueError):
                    vm.validate_host_memory_headroom(guest, available, multiplier)

    def test_runtime_headroom_check_stops_when_available_memory_drops(self):
        with tempfile.TemporaryDirectory() as directory:
            meminfo = Path(directory) / "meminfo"
            meminfo.write_text("MemAvailable: 3000000 kB\n")

            with self.assertRaisesRegex(
                    RuntimeError,
                    r"host memory headroom fell below 4096 MiB during guest run; "
                    r"MemAvailable=2929 MiB"):
                vm.enforce_runtime_host_headroom(2048, meminfo)

    def test_runtime_headroom_check_allows_guest_when_memory_is_sufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            meminfo = Path(directory) / "meminfo"
            meminfo.write_text("MemAvailable: 5120000 kB\n")

            self.assertEqual(vm.enforce_runtime_host_headroom(2048, meminfo), 5000)

    def test_memavailable_parser_reads_mib_and_reports_missing_or_malformed_value(self):
        with tempfile.TemporaryDirectory() as directory:
            meminfo = Path(directory) / 'meminfo'
            meminfo.write_text('MemTotal: 16384000 kB\nMemAvailable: 5120000 kB\n')
            self.assertEqual(vm.read_memavailable_mib(meminfo), 5000)
            meminfo.write_text('MemTotal: 16384000 kB\n')
            with self.assertRaisesRegex(RuntimeError, 'MemAvailable entry missing'):
                vm.read_memavailable_mib(meminfo)
            meminfo.write_text('MemAvailable: unknown kB\n')
            with self.assertRaisesRegex(RuntimeError, 'invalid MemAvailable entry'):
                vm.read_memavailable_mib(meminfo)

    def test_vm_resource_limits_accept_model_guest_size(self):
        self.assertEqual(vm.validate_vm_resources(6144, 32), (6144, 32))

    def test_vm_resource_limits_reject_too_small_or_invalid_values(self):
        for memory, disk in ((0, 32), (512, 32), (2048, 0), (2048, 8),
                             (True, 32), (2048, 12.5)):
            with self.subTest(memory=memory, disk=disk):
                with self.assertRaises(ValueError):
                    vm.validate_vm_resources(memory, disk)

    def test_base_guest_can_use_a_distinct_overlay_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'guest.qcow2').touch()
            base, overlay = vm.vm_disk_paths(root, reuse_guest=True,
                                             overlay_name='guest-phase3.qcow2')
            self.assertEqual(base, root / 'guest.qcow2')
            self.assertEqual(overlay, root / 'guest-phase3.qcow2')

    def test_provenance_is_archived_per_overlay_without_overwriting_previous_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / 'phase3.qcow2'
            second = root / 'phase5.qcow2'

            vm.write_provenance(root, first, {'phase3': True})
            vm.write_provenance(root, second, {'phase5': True})

            self.assertEqual(json.loads((root / 'provenance-phase3.json').read_text()),
                             {'phase3': True})
            self.assertEqual(json.loads((root / 'provenance-phase5.json').read_text()),
                             {'phase5': True})
            self.assertEqual(json.loads((root / 'provenance.json').read_text()),
                             {'phase5': True})
            self.assertEqual(vm.base_provenance_reference(root, first),
                             str(root / 'provenance-phase3.json'))
            self.assertIsNone(vm.base_provenance_reference(root, root / 'untracked.qcow2'))
            with self.assertRaises(FileExistsError):
                vm.write_provenance(root, first, {'phase3': 'overwrite'})

    def test_failed_guest_can_be_used_as_an_immutable_base_for_a_fresh_overlay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'guest-phase3b.qcow2').touch()
            base, overlay = vm.vm_disk_paths(
                root, reuse_guest=False, base_disk_name='guest-phase3b.qcow2',
                overlay_name='guest-phase3c.qcow2')
            self.assertEqual(base, root / 'guest-phase3b.qcow2')
            self.assertEqual(overlay, root / 'guest-phase3c.qcow2')

    def test_custom_base_and_overlay_names_cannot_escape_vm_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'filename'):
                vm.vm_disk_paths(Path(directory), reuse_guest=False,
                                 base_disk_name='../guest.qcow2')

    def test_overlay_capacity_rejects_base_disk_truncation_before_qemu_create(self):
        virtual_size = 16 * 1024**3
        info = subprocess.CompletedProcess(
            args=['qemu-img', 'info'], returncode=0,
            stdout=json.dumps({'virtual-size': virtual_size}), stderr='')
        with patch.object(vm.subprocess, 'run', return_value=info) as qemu_info:
            with self.assertRaisesRegex(ValueError, r'overlay capacity 12 GiB.*at least --disk-gib 16'):
                vm.validate_overlay_capacity(Path('/base/guest.qcow2'), 12)
        qemu_info.assert_called_once_with(
            ['qemu-img', 'info', '--output=json', '/base/guest.qcow2'],
            check=True, capture_output=True, text=True)
        with patch.object(vm.subprocess, 'run', return_value=info):
            self.assertEqual(vm.validate_overlay_capacity(Path('/base/guest.qcow2'), 16),
                             virtual_size)

    def test_reuse_provisioned_guest_requires_base_guest_mode(self):
        self.assertTrue(vm.validate_guest_mode(base_guest=True,
                                               base_disk_name=None,
                                               reuse_provisioned_base=True))
        self.assertTrue(vm.validate_guest_mode(base_guest=False,
                                               base_disk_name='guest-phase3.qcow2',
                                               reuse_provisioned_base=True))
        with self.assertRaisesRegex(ValueError, 'requires a base disk'):
            vm.validate_guest_mode(base_guest=False, base_disk_name=None,
                                   reuse_provisioned_base=True)

    def test_base_guest_mode_preserves_baseline_and_uses_new_overlay(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'guest.qcow2').touch()

            base, overlay = vm.vm_disk_paths(root, reuse_guest=True)

            self.assertEqual(base, root / 'guest.qcow2')
            self.assertEqual(overlay, root / 'guest-phase1.qcow2')
            self.assertTrue(base.exists())
            self.assertFalse(overlay.exists())

    def test_valid_image_and_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / vm.IMAGE
            image.write_bytes(b'fake test image')
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            (root / 'SHA256SUMS').write_text(f'{digest} *{vm.IMAGE}\n')
            signature = subprocess.CompletedProcess([], 0, f'[GNUPG:] VALIDSIG {vm.FINGERPRINT} 2026-09-26', '')
            with patch.object(vm, 'VM', root), patch.object(vm, 'command', return_value=signature):
                self.assertEqual(vm.verify_image(), digest)
                image.write_bytes(b'changed')
                with self.assertRaisesRegex(RuntimeError, 'SHA256 mismatch'):
                    vm.verify_image()

    def test_other_signer_rejected(self):
        result = subprocess.CompletedProcess([], 0, '[GNUPG:] VALIDSIG WRONGKEY ', '')
        with patch.object(vm, 'command', return_value=result):
            with self.assertRaisesRegex(RuntimeError, 'pinned Ubuntu cloud key'):
                vm.verify_image()

    def test_invalid_signature_rejected(self):
        with patch.object(vm, 'command', side_effect=subprocess.CalledProcessError(1, ['gpg'])):
            with self.assertRaises(subprocess.CalledProcessError):
                vm.verify_image()
