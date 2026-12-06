import json
import math
import re
import statistics
import sys
from pathlib import Path

folder = Path(sys.argv[1])
report = json.loads((folder / 'results.json').read_text(encoding='utf-8'))
windows = report['windows']


def distribution(values):
    values = sorted(values)
    if not values:
        return {'count': 0}
    return {'count': len(values), 'min': values[0], 'median': statistics.median(values),
            'p95': values[math.ceil(.95 * len(values)) - 1],
            'p99': values[math.ceil(.99 * len(values)) - 1], 'max': values[-1]}


def live(label):
    return ('released' not in label and
            (label.startswith(('passive-', 'transient-')) or
             label in ('lifecycle-foreground', 'lifecycle-background', 'lifecycle-resumed')))


def extended_live(label):
    return label in ('multiple', 'large', 'budget')


enabled = [w for w in windows if w['enabled']]
rows = [r for w in enabled for r in w['rounds']]
positives = [r for w in enabled if live(w['label']) for r in w['rounds']]
negatives = [r for w in enabled if not live(w['label']) and not extended_live(w['label'])
             for r in w['rounds']]
base_rows = [r for w in enabled if not w['label'].startswith(('multiple', 'large', 'budget'))
             for r in w['rounds']]
omitted = {}
for window in enabled:
    for row in window['rounds']:
        key = (window['pid'], row['sweep_id'])
        omitted[key] = max(omitted.get(key, 0), row['omitted_bytes'])
groups = {}
for prefix in ('no-kpm', 'kpm-only', 'passive'):
    for state in (False, True):
        selected = [w for w in windows if bool(w['enabled']) == state and
                    re.fullmatch(prefix + r'-\d+', w['label'])]
        if not selected:
            continue
        key = prefix + ('-on' if state else '-off')
        samples = [r for w in selected for r in w['rounds']] if state else []
        groups[key] = {
            'processes': len(set(w['pid'] for w in selected)),
            'frames_ms': distribution([v / 1e6 for w in selected for v in w['ui_window']['frame_total_ns']]),
            'over_deadline': sum(w['ui_window']['over_deadline_frames'] for w in selected),
            'scanner_thread_cpu_percent': distribution([100 * w['cpu_ns'] / (w['end_ns'] - w['start_ns']) for w in selected]),
            'high_cycles': sum(w.get('high_cycles', 0) for w in selected),
            'high_collisions': sum(w.get('high_collisions', 0) for w in selected),
        }
        for field in ('cpu_us', 'wall_us', 'query_us', 'maps_us', 'queries', 'max_mapped_us', 'max_query_us'):
            groups[key][field] = distribution([r[field] for r in samples])
        groups[key]['cached_wall_us'] = distribution([r['wall_us'] for r in samples if r['maps_reads'] == 0])
        groups[key]['cached_cpu_us'] = distribution([r['cpu_us'] for r in samples if r['maps_reads'] == 0])
        groups[key]['fresh_wall_us'] = distribution([r['wall_us'] for r in samples if r['maps_reads']])
        groups[key]['fresh_cpu_us'] = distribution([r['cpu_us'] for r in samples if r['maps_reads']])
        groups[key]['maps_reads'] = distribution([r['maps_reads'] for r in samples])

paired = []
for label in sorted(set(w['label'] for w in windows)):
    selected = [w for w in windows if w['label'] == label]
    if len(selected) != 2 or set(w['enabled'] for w in selected) != {0, 1}:
        continue
    by_state = {w['enabled']: w for w in selected}
    assert by_state[0]['pid'] == by_state[1]['pid']
    paired.append({'label': label, 'delta_ms': (
        by_state[1]['ui_window']['frame_total']['p99_ns'] -
        by_state[0]['ui_window']['frame_total']['p99_ns']) / 1e6})

summary = {
    'run': report['run'], 'high_churn': report.get('high_churn', False),
    'experiment_completed': report['experiment_completed'],
    'processes': len(set(w['pid'] for w in windows)),
    'real_loads': len(report['trials']) + ('lifecycle' in report) +
                  sum(len(c['loads']) for c in report.get('extended', [])),
    'enabled_rounds': len(rows), 'complete_rounds': sum(r['complete'] for r in rows),
    'base_matrix': {'steps': len(base_rows), 'complete': sum(r['complete'] for r in base_rows)},
    'expected_live_rounds': len(positives), 'positive_live_rounds': sum(bool(r['candidate_pages']) for r in positives),
    'expected_negative_rounds': len(negatives), 'positive_negative_rounds': sum(bool(r['candidate_pages']) for r in negatives),
    'fresh_candidate_verifications': sum(r['fresh_verification'] for r in rows),
    'unknown': sum(r['unknown'] for r in rows),
    'ordinary_exclusions': sum(r['ordinary_exclusions'] for r in rows),
    'unreadable_redirect_pages': sum(r['unreadable_redirect_pages'] for r in rows),
    'unstable': sum(r['unstable'] for r in rows),
    'queries': sum(r['queries'] for r in rows),
    'refused_ranges': sum(r['refused_ranges'] for r in rows),
    'control_queries': sum(r['control_queries'] for r in rows),
    'redirected_queries': sum(r['redirected_queries'] for r in rows),
    'successful_mappings': sum(r['successful_mappings'] for r in rows),
    'budget_hit_steps': sum(r['budget_hit'] for r in rows),
    'capacity_hit_steps': sum(r['capacity_hit'] for r in rows),
    'omitted_sweep_bytes': sum(omitted.values()),
    'image_comparisons': [dict(label=w['label'], **w['truth_comparison']) for w in windows if 'truth_comparison' in w],
    'planned_gib': distribution([r['planned_bytes'] / 2**30 for r in rows]),
    'full_sweep_coverage_gib': distribution([r['covered_bytes'] / 2**30 for r in rows if r['complete']]),
    'step_timing': {key: distribution([r[key] for r in rows]) for key in
                    ('cpu_us', 'wall_us', 'queries', 'maps_reads', 'maps_us', 'max_mapped_us', 'max_query_us')},
    'base_matrix_timing': {key: distribution([r[key] for r in base_rows]) for key in
                           ('cpu_us', 'wall_us', 'queries', 'maps_reads', 'maps_us')},
    'window_bounds': sorted(set((r['window_start'], r['window_end']) for r in rows)),
    'groups': groups, 'paired_frame_p99': paired,
    'total_frames': sum(w['ui_window']['frame_total']['count'] for w in windows),
    'over_deadline_frames': sum(w['ui_window']['over_deadline_frames'] for w in windows),
    'lost_frame_reports': sum(w['ui_window']['dropped_metric_reports'] for w in windows),
    'enabled_frames': sum(w['ui_window']['frame_total']['count'] for w in enabled),
    'enabled_over_deadline_frames': sum(w['ui_window']['over_deadline_frames'] for w in enabled),
    'kernel_alerts': report.get('kernel_alerts'),
    'cleanup': report['cleanup'],
    'app_crash_or_anr_events': [s for s in (folder / 'events-after.txt').read_text(encoding='utf-8').splitlines()
                              if 'org.codex.vmaremaplive' in s],
    'workload': {field: sum(w.get(field, 0) for w in windows) for field in
                 ('business_calls', 'business_errors', 'plugin_cycles', 'plugin_errors', 'churn_cycles',
                  'churn_errors', 'high_cycles', 'high_collisions', 'high_errors')},
    'short_lifetimes': [{k: trial[k] for k in ('label', 'fully_within_lifetime', 'positive_within_lifetime')}
                        for trial in report['trials'] if 'fully_within_lifetime' in trial],
    'extended': [{k: case[k] for k in ('label', 'completed_sweeps', 'sample_ids')}
                 | {'cross_request_resume': case.get('cross_request_resume', False)}
                 for case in report.get('extended', [])],
    'operation_retries': [attempt for attempt in
                          report.get('load_attempts', []) + report.get('operation_attempts', [])
                          if attempt.get('error')],
}
(folder / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
print(json.dumps({k: v for k, v in summary.items() if k not in ('groups', 'cleanup', 'image_comparisons')}, indent=2))
for key, value in groups.items():
    print(key, 'frame_p99_ms', value['frames_ms'].get('p99'), 'scanner_thread_cpu%', value['scanner_thread_cpu_percent'].get('median'),
          'cached_wall_us', value['cached_wall_us'], 'fresh_wall_us', value['fresh_wall_us'])
