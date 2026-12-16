"""Offline-only harness tests; no BPF, root, guest or binary is required."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

import measure


class MeasurementTests(unittest.TestCase):
    def test_committed_cold_summary(self):
        result = measure.cold_summary(json.loads(
            Path(__file__).with_name('find-guest-cold.results.json').read_text()))
        self.assertEqual([r['produced_proxy'] for r in result['trials']],
                         [337166, 337170, 337170, 337168, 337169, 337171])
        self.assertEqual([round(r['loss_percent'], 1) for r in result['trials']],
                         [32.6, 30.1, 44.6, 40.6, 43.7, 46.4])
        self.assertEqual([round(v, 1) for v in result['paired_loss_percentage_points']],
                         [-2.5, 4.1, 2.6])

    def test_balanced_order_and_workloads(self):
        self.assertEqual(measure.ORDER, ('disabled', 'enabled', 'enabled',
                                        'disabled', 'disabled', 'enabled'))
        for command in measure.COMMANDS:
            plan = measure.plan(command, 16000, Path('/home/poc/tree'))
            self.assertEqual(len(plan), 6)
            self.assertEqual([p['repetition'] for p in plan], [1, 1, 2, 2, 3, 3])
        argv = measure.workload('exec', 16000, Path('/unused'))
        self.assertIn('1000', argv)
        self.assertIn('/bin/true', argv[2])

    def trials(self):
        return [dict(command=cmd, rung=n, arm=arm, repetition=rep,
                     drop_count_total=0, produced_total=100,
                     collection_failures={})
                for cmd in measure.COMMANDS for n in measure.RUNGS
                for arm in ('disabled', 'enabled') for rep in range(1, 4)]

    def test_knees_and_regression_are_derived_per_rung(self):
        trials = self.trials()
        for t in trials:
            if t['command'] == 'find' and t['rung'] == 4000 and t['arm'] == 'enabled':
                t['drop_count_total'] = 1
        result = measure.ladder_summary(trials)
        self.assertFalse(result['a2_no_new_loss'])
        self.assertEqual(result['knees']['find']['enabled'], 4000)
        self.assertIsNone(result['knees']['find']['disabled'])
        self.assertEqual(result['pinned_rungs']['find'], 4000)
        self.assertFalse(result['pinned_complete'])

    def test_incomplete_or_duplicate_repetitions_fail_closed(self):
        for trials in [self.trials()[:-1], self.trials() + [self.trials()[0]]]:
            with self.assertRaises(ValueError):
                measure.ladder_summary(trials)

    def test_produced_variation_is_reported_not_hidden(self):
        trials = self.trials()
        trials[0]['produced_total'] += 1
        result = measure.ladder_summary(trials)
        self.assertFalse(result['produced_totals_stable'])
        self.assertTrue(result['produced_ranges'])

    def test_readiness_controls_both_arms_and_legacy_pin(self):
        ready = dict(auid=1000, ring_buffer_size=4194304,
                     fs_anchor={'mount_id_kind': 'unique'},
                     attached={'context.fs_anchor': True,
                               **{key: True for key in measure.STAT_KEYS}})
        measure.check_readiness(ready, 'enabled')
        with self.assertRaises(ValueError):
            measure.check_readiness(ready, 'disabled')
        ready['attached'] = {'context.fs_anchor': False}
        with self.assertRaises(ValueError):
            measure.check_readiness(ready, 'disabled')
        ready.pop('fs_anchor')
        ready['attached'] = {}
        measure.check_readiness(ready, 'disabled')
        measure.check_readiness(ready, 'pinned')
        with self.assertRaises(ValueError):
            measure.check_readiness(ready, 'enabled')

    def test_arm_flags_are_explicit_and_not_passed_to_pinned_release(self):
        config = {'candidate': {'path': '/candidate'}, 'pinned': {'path': '/pinned'}}
        self.assertEqual(measure.daemon_args('enabled', config),
                         ['/candidate', '--uid', '1000', '--ring-buffer-size', '4194304',
                          '--enable-fs-context'])
        self.assertEqual(measure.daemon_args('disabled', config)[-1], '--disable-fs-context')
        self.assertEqual(measure.daemon_args('pinned', config),
                         ['/pinned', '--uid', '1000', '--ring-buffer-size', '4194304'])

    def test_warmup_uses_principal_home_and_preserves_stderr(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(measure.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir='/home/poc')), \
                mock.patch.object(measure.subprocess, 'Popen') as spawn, \
                mock.patch.object(measure, 'wait_child', return_value={'return_code': 0}), \
                mock.patch.object(measure, 'stop'):
            errors = Path(tmp) / 'warm.stderr'
            measure.warm(['/usr/bin/find', '/home/poc/tree'], errors)
            self.assertEqual(spawn.call_args.kwargs['cwd'], '/home/poc')
            self.assertIsNot(spawn.call_args.kwargs['stderr'], measure.subprocess.DEVNULL)
            self.assertTrue(errors.exists())

    def test_stream_requires_ready_and_final_heartbeat_and_sums_emitted(self):
        events = [dict(event={'name': 'bloodhound_ready'}, args={}),
                  dict(event={'name': 'heartbeat'}, args={
                      'events_emitted_delta': 1, 'drop_count_total': 0}),
                  dict(event={'name': 'openat'}, args={}),
                  dict(event={'name': 'heartbeat'}, args={
                      'events_emitted_delta': 2, 'drop_count_total': 3})]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'capture.ndjson'
            path.write_text(''.join(json.dumps(e) + '\n' for e in events))
            result = measure.summarize(path)
            self.assertEqual(result['events_emitted'], 3)
            self.assertEqual(result['produced_total'], 6)
            path.write_text(json.dumps(events[0]) + '\n')
            with self.assertRaises(ValueError):
                measure.summarize(path)

    def test_committed_warm_ladder_replays_all_81_effective_arms(self):
        fixture = Path(__file__).parent
        data = json.loads((fixture / 'warm-ladder.results.json').read_text())
        manifest = json.loads((fixture / 'warm-ladder.manifest.json').read_text())
        for key in ('results', 'summary', 'stderr_inventory'):
            self.assertEqual(measure.sha256(fixture / manifest['artifacts'][key]),
                             manifest['artifacts'][key + '_sha256'])
        self.assertEqual(measure.sha256(fixture / manifest['guest']['user_data_file']),
                         manifest['guest']['user_data_sha256'])
        self.assertEqual(data['metadata']['harness_sha256'],
                         manifest['measurement']['harness_sha256'])
        expected = json.loads((fixture / 'warm-ladder.summary.json').read_text())
        errors = json.loads((fixture / 'warm-ladder.stderr-inventory.json').read_text())
        self.assertEqual(len(data['trials']), 81)
        self.assertEqual(measure.ladder_summary(data['trials']), expected)
        self.assertEqual(data['metadata']['config']['candidate']['source_commit'],
                         '6e30258b6d2978270d0ebe55be850cf071e458fa')
        self.assertEqual(data['metadata']['config']['pinned']['source_commit'], measure.PINNED_COMMIT)
        for trial in data['trials']:
            measure.check_readiness(trial['readiness'], trial['arm'])
            self.assertEqual(trial['tracer_argv'],
                             measure.daemon_args(trial['arm'], data['metadata']['config']))
            self.assertEqual(trial['command_usage']['return_code'], 0)
            self.assertEqual(trial['tracer']['return_code'], 0)
            self.assertEqual(trial['command_stderr'], '')
            self.assertEqual(trial['collection_failures'], {})
            self.assertEqual(trial['produced_total'],
                             trial['events_emitted'] + trial['drop_count_total'])
            self.assertEqual(trial['events_emitted'], trial['records'] - 1)
            self.assertEqual(errors[trial['label'] + '.command.stderr']['bytes'], 0)
            self.assertEqual(errors[trial['label'] + '.warm.stderr']['bytes'], 0)

    def test_pinned_results_are_required_and_compared(self):
        trials = self.trials()
        for cmd in measure.COMMANDS:
            trials += [dict(command=cmd, rung=64000, arm='pinned', repetition=rep,
                            produced_total=100, drop_count_total=0,
                            collection_failures={}) for rep in range(1, 4)]
        result = measure.ladder_summary(trials)
        self.assertTrue(result['pinned_complete'])
        self.assertTrue(result['pinned_zero_loss_matches_disabled'])
        trials[-1]['drop_count_total'] = 1
        self.assertFalse(measure.ladder_summary(trials)['pinned_zero_loss_matches_disabled'])


if __name__ == '__main__':
    unittest.main()
