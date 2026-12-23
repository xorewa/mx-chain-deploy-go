import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('u_timing',Path(__file__).with_name('sp218-u-timing-check.py'))
timing=importlib.util.module_from_spec(spec);spec.loader.exec_module(timing)


class CohortTimingTest(unittest.TestCase):
    def test_separate_enabled_and_disabled_cohorts_from_selected_runner(self):
        rows=timing.census()
        self.assertEqual(len(rows),40)
        sequence=(timing.HERE/'SP218_U_RUN_SEQUENCE.md').read_text()
        self.assertIn('All 80 pairs execute their selected ordinary segment.',sequence)
        with patch.object(timing.Path,'read_text',return_value=sequence.replace('Selected pairs: 80.',
                                                                                 'Selected pairs: 78.')):
            with self.assertRaises(AssertionError):
                timing.census()
        self.assertEqual((min(r['disabled_latest_start_G_plus_at600'] for r in rows),
                          max(r['disabled_latest_start_G_plus_at600'] for r in rows)),(155,399))
        self.assertEqual((min(r['enabled_candidate_min_lifetime'] for r in rows),
                          max(r['enabled_candidate_min_lifetime'] for r in rows)),(4845,5079))
        self.assertEqual((min(r['enabled_reference_min_lifetime'] for r in rows),
                          max(r['enabled_reference_min_lifetime'] for r in rows)),(4361,4595))
        self.assertGreater(min(r['enabled_candidate_min_lifetime'] for r in rows),600)
        self.assertGreater(min(r['enabled_reference_min_lifetime'] for r in rows),600)
        self.assertEqual(timing.u.U_ENABLED_LIFETIME_SECONDS,6000)
        self.assertEqual(timing.u.UOpsIO.poll_attempts,60)

    def test_exact_u_frames_and_worst_pair_margins(self):
        u=timing.u; G=1797595200
        self.assertEqual(u.U_FRAME_OFFSETS_SECONDS,
                         {'01A':(1074,1670),'01B':(1698,2294),
                          '01C':(2217,2813),'01D':(2761,3357)})
        self.assertTrue(all(end-start==596 for start,end in u.U_FRAME_OFFSETS_SECONDS.values()))
        self.assertEqual(u.U_INTENT_EXPIRY_OFFSET_SECONDS,3358)
        class IO:
            genesis_start=G
            poll_attempts=60
            poll_interval_seconds=1
        selected=max(timing.observations.segments().values(),
                     key=lambda row: next(r['enabled_candidate_min_lifetime'] for r in timing.census()
                                          if r['segment']==row['name']))
        after=u.after_setup_seconds(IO(),selected)
        reserve=16 if selected['op05_part'] else 0
        with patch.object(u.time,'time',return_value=G+280),\
             patch.object(u.time,'monotonic',return_value=1000):
            budget=u.enabled_schedule_budget(IO(),1000+5879-reserve-280,after)
        self.assertEqual([budget['per_step'][ident]['margin_seconds']
                          for ident in ('01A','01B','01C','01D')],[182,182,122,72])
        self.assertEqual(budget['final_margin_seconds'],921)
        self.assertTrue(budget['sufficient'])
        for segment in timing.observations.segments().values():
            after=u.after_setup_seconds(IO(),segment)
            reserve=16 if segment['op05_part'] else 0
            with patch.object(u.time,'time',return_value=G+280),\
                 patch.object(u.time,'monotonic',return_value=1000):
                budget=u.enabled_schedule_budget(IO(),1000+5879-reserve-280,after)
            self.assertTrue(budget['sufficient'],segment['name'])
            self.assertGreaterEqual(budget['final_margin_seconds'],921,segment['name'])
            self.assertEqual([budget['per_step'][ident]['margin_seconds']
                              for ident in ('01A','01B','01C','01D')],[182,182,122,72])
        with patch.object(u.time,'time',return_value=G+280):
            self.assertEqual(u.remaining_setup_seconds(IO(),1122),
                             (G+4942)-(G+280))


if __name__=='__main__': unittest.main()
