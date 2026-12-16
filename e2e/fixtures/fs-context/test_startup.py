"""Offline replay and mutation tests for S2; never loads BPF."""
import copy
import json
from pathlib import Path
import unittest
import startup
import measure
import startup_trace_summary


class StartupTests(unittest.TestCase):
    def config(self):
        build = dict(method='clean-checkout-docker', rust_toolchain='nightly-2026-07-29',
                     bpf_linker='0.10.2', dockerfile_sha256='a' * 64,
                     builder_image_id='sha256:' + 'b' * 64,
                     base_image_digest='sha256:' + 'c' * 64, docker_version='test')
        return dict(candidate=dict(path='/candidate', source_commit=startup.CANDIDATE, build=build),
                    pinned=dict(path='/pinned', source_commit=measure.PINNED_COMMIT, build=build))

    def data(self):
        config = self.config()
        trials = []
        for item in startup.plan():
            trials.append(dict(**item, tracer_argv=measure.daemon_args(item['arm'], config),
                               readiness=dict(auid=1000, ring_buffer_size=4194304,
                                              attached={'context.fs_anchor': True,
                                                        **{k: True for k in measure.STAT_KEYS}},
                                              fs_anchor={'mount_id_kind': 'unique'})
                               if item['arm'] == 'enabled' else
                               dict(auid=1000, ring_buffer_size=4194304, attached={}),
                               ready_sample=dict(start_ticks=100, user_ticks=10, system_ticks=20,
                                                 before_ns=2000000000, after_ns=2001000000),
                               term_sample=dict(start_ticks=100, user_ticks=11, system_ticks=22,
                                                before_ns=7001000000, after_ns=7002000000),
                               tracer=dict(user_s=.12, system_s=.24, return_code=0, max_rss_kib=123),
                               stream=dict(drop_count_total=0),
                               shutdown_complete=True, signal_before_ns=7003000000,
                               exit_observed_ns=7103000000, ready_timestamp_ns=1900000000,
                               clock_before=dict(boot_minus_mono_ns=0, uncertainty_ns=10),
                               clock_after=dict(boot_minus_mono_ns=0, uncertainty_ns=10)))
        return dict(metadata=dict(config=config, clk_tck=100), trials=trials)

    def test_order_is_three_pd_e_edp_cycles(self):
        self.assertEqual(tuple(t['arm'] for t in startup.plan()), startup.ORDER)
        self.assertEqual([t['repetition'] for t in startup.plan() if t['arm'] == 'pinned'],
                         list(range(1, 7)))

    def test_proc_stat_handles_spaces_and_parentheses(self):
        fields = ['S'] + ['0'] * 10 + ['12', '34'] + ['0'] * 6 + ['56']
        self.assertEqual(startup.proc_stat('5 (a tricky ) name) ' + ' '.join(fields)),
                         dict(user_ticks=12, system_ticks=34, start_ticks=56))

    def test_phase_arithmetic(self):
        result = startup.summary(self.data())
        row = result['trials'][0]
        self.assertAlmostEqual(row['startup_system_s'], .2)
        self.assertAlmostEqual(row['idle_system_s'], .02)
        self.assertAlmostEqual(row['drain_system_s'], .02)
        self.assertEqual(row['ready_ms'], 900)
        self.assertEqual(row['drain_ms'], 100)
        self.assertEqual(result['deadline_exceedances'], [])
        self.assertFalse(result['activation_authorized'])

    def test_missing_duplicate_reorder_bad_counters_and_clocks_fail_closed(self):
        base = self.data()
        mutations = []
        for key, value in [('shutdown_complete', False), ('ready_timestamp_ns', 0),
                           ('tracer_argv', ['wrong'])]:
            data = copy.deepcopy(base)
            data['trials'][0][key] = value
            mutations.append(data)
        for key, value in [('system_ticks', 1), ('start_ticks', 999), ('before_ns', 2e9)]:
            data = copy.deepcopy(base)
            data['trials'][0]['term_sample'][key] = value
            mutations.append(data)
        data = copy.deepcopy(base)
        data['trials'][0]['clock_after']['boot_minus_mono_ns'] = 1e9
        mutations.append(data)
        for trials in [base['trials'][:-1], base['trials'] + [base['trials'][0]],
                       list(reversed(base['trials']))]:
            mutations.append(dict(metadata=base['metadata'], trials=trials))
        for data in mutations:
            with self.subTest(data=data), self.assertRaises(ValueError):
                startup.summary(data)

    def test_provenance_and_deadlines(self):
        data = self.data()
        data['metadata']['config']['candidate']['build']['rust_toolchain'] = 'nightly'
        with self.assertRaises(ValueError):
            startup.summary(data)
        data = self.data()
        data['trials'][0]['exit_observed_ns'] += 3e9
        self.assertTrue(startup.summary(data)['deadline_exceedances'][0]['drain'])

    def test_strace_decoded_bpf_and_btf(self):
        result = startup.trace_counts('bpf(BPF_PROG_LOAD, x) = 3\nbpf(BPF_MAP_CREATE, x) = 4\n'
                                      'openat(AT_FDCWD, "/sys/kernel/btf/vmlinux", O_RDONLY) = 4\n'
                                      'read(4</sys/kernel/btf/vmlinux>, "", 20) = 20\n')
        self.assertEqual(result['bpf_prog_load'], 1)
        self.assertEqual(result['bpf_map_create'], 1)
        self.assertEqual(result['btf_read_count'], 1)

    def test_committed_results_replay(self):
        fixture = Path(__file__).parent
        data_path = fixture / 'startup.results.json'
        expected = json.loads((fixture / 'startup.summary.json').read_text())
        data = json.loads(data_path.read_text())
        self.assertEqual(startup.summary(data), expected)
        self.assertEqual(len(data['trials']), 18)
        self.assertEqual(data['metadata']['startup_harness_sha256'], measure.sha256(fixture / 'startup.py'))
        self.assertEqual(data['metadata']['harness_sha256'], measure.sha256(fixture / 'measure.py'))
        self.assertEqual(data['metadata']['config']['pinned']['source_commit'], measure.PINNED_COMMIT)
        self.assertEqual(data['metadata']['btf_sha256'],
                         '34946fb571d40ed0ac0d793074ed8b2045cbab35c72667f1ebf2958ad4d2e709')
        for trial in data['trials']:
            self.assertEqual(trial['stream']['drop_count_total'], 0)
            self.assertEqual(trial['stream']['collection_failures'], {})
        provenance = json.loads((fixture / 'startup.provenance.json').read_text())
        for name, digest in provenance['committed_artifacts'].items():
            self.assertEqual(measure.sha256(fixture / name), digest)

    def test_trace_detail_parser_aggregates_only_named_loads(self):
        result = startup_trace_summary.summarize(
            '12 bpf(BPF_PROG_LOAD, {insn_cnt=778, prog_name="example"}, 1) = 4 <0.002>\n'
            '12 bpf(BPF_PROG_LOAD, {insn_cnt=3954, prog_name="example"}, 1) = 5 <0.004>\n'
            '12 bpf(BPF_MAP_CREATE, {}, 1) = 6 <0.001>\n'
            '12 read(4, "private", 7) = 7 <0.001>\n')
        self.assertEqual(result['programs']['example']['insn_cnt'], [778, 3954])
        self.assertAlmostEqual(result['programs']['example']['elapsed_s'], .006)
        self.assertEqual(result['bpf_commands']['BPF_MAP_CREATE']['calls'], 1)
        self.assertNotIn('private', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
