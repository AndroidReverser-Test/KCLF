import json
import hashlib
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
            (label.startswith('passive-') or
             label in ('lifecycle-foreground', 'lifecycle-background', 'lifecycle-resumed')))


def extended_live(label):
    return label in ('multiple', 'large', 'budget')


enabled = [w for w in windows if w['enabled']]
rows = [r for w in enabled for r in w['rounds']]
positives = [r for w in enabled if live(w['label']) for r in w['rounds']]
negatives = [r for w in enabled if (w['label'].startswith(('no-kpm-', 'kpm-only-')) or
                                   'released' in w['label'] or 'restart' in w['label'])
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
    'enabled_rounds': len(rows), 'scope_complete_steps': sum(r['scope_complete'] for r in rows),
    'base_matrix': {'steps': len(base_rows), 'scope_complete': sum(r['scope_complete'] for r in base_rows)},
    'stable_live_rounds': len(positives), 'positive_stable_live_rounds': sum(bool(r['candidate_pages']) for r in positives),
    'expected_negative_rounds': len(negatives), 'positive_negative_rounds': sum(bool(r['candidate_pages']) for r in negatives),
    'fresh_candidate_verifications': sum(r['fresh_verification'] for r in rows),
    'unknown': sum(r['unknown'] for r in rows),
    'ordinary_exclusions': sum(r['ordinary_exclusions'] for r in rows),
    'unreadable_leaf_pages': sum(r['unreadable_leaf_pages'] for r in rows),
    'unstable': sum(r['unstable'] for r in rows),
    'queries': sum(r['queries'] for r in rows),
    'refused_ranges': sum(r['refused_ranges'] for r in rows),
    'control_queries': sum(r['control_queries'] for r in rows),
    'successful_mappings': sum(r['successful_mappings'] for r in rows),
    'budget_hit_steps': sum(r['budget_hit'] for r in rows),
    'capacity_hit_steps': sum(r['capacity_hit'] for r in rows),
    'omitted_sweep_bytes': sum(omitted.values()),
    'image_comparisons': [dict(label=w['label'], **w['truth_comparison']) for w in windows if 'truth_comparison' in w],
    'planned_gib': distribution([r['planned_bytes'] / 2**30 for r in rows]),
    'coverage': {key: distribution([r[key] for r in rows]) for key in
                 ('visible_vma_bytes', 'excluded_low_gap_bytes', 'excluded_growth_gap_bytes', 'pending_bytes')},
    'snapshot_gaps_complete_steps': sum(r['snapshot_gaps_complete'] for r in rows),
    'completed_scope_gib': distribution([r['processed_bytes'] / 2**30 for r in rows if r['scope_complete']]),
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
                              if 'org.codex.vmaexpandlive' in s and
                              (not (folder / 'events-before.txt').exists() or s not in
                               (folder / 'events-before.txt').read_text(encoding='utf-8').splitlines())],
    'events_baseline_available': (folder / 'events-before.txt').exists(),
    'growth_control': report.get('growth_control', False),
    'growth_vmas_at_start': [w['growth_vmas'] for w in windows if 'growth_vmas' in w],
    'workload': {field: sum(w.get(field, 0) for w in windows) for field in
                 ('business_calls', 'business_errors', 'plugin_cycles', 'plugin_errors', 'churn_cycles',
                  'churn_errors', 'high_cycles', 'high_collisions', 'high_errors')},
    'short_lifetimes': [{k: trial[k] for k in ('label', 'fully_within_lifetime', 'positive_within_lifetime')}
                        for trial in report['trials'] if 'fully_within_lifetime' in trial],
    'extended': [{k: case.get(k) for k in ('label', 'completed_sweeps', 'sample_ids')}
                 | {'cross_request_resume': case.get('cross_request_resume', False)}
                 for case in report.get('extended', [])],
    'operation_retries': [attempt for attempt in
                          report.get('load_attempts', []) + report.get('operation_attempts', [])
                          if attempt.get('error')],
}
summary['error'] = report.get('error')
assert all(r['visible_vma_bytes'] + r['excluded_low_gap_bytes'] + r['excluded_growth_gap_bytes'] +
           r['planned_bytes'] == int(r['window_end'], 16) for r in rows)
assert all(r['processed_bytes'] <= r['planned_bytes'] and
           r['pending_bytes'] == r['planned_bytes'] - r['processed_bytes'] for r in rows)
assert all(not r['scope_complete'] or (not r['pending_bytes'] and not r['omitted_bytes'] and
           not r['sweep_unknown']) for r in rows)
summary['source_hashes_verified'] = all(
    hashlib.sha256(p.read_bytes()).hexdigest() == report['sha256'][p.name]
    for p in (folder / 'sources').iterdir())
assert summary['source_hashes_verified']


def matching_layout(addresses, images):
    """Recompute from raw addresses and independent image truth, not saved verdicts."""
    matched = 0
    for image in images:
        inside = sorted(a for a in addresses if image['base'] <= a < image['base'] + image['length'])
        offsets = image['expected_page_offsets']
        if inside and len(inside) == len(offsets):
            matched += [a - inside[0] for a in inside] == [a - offsets[0] for a in offsets]
    outside = sum(not any(im['base'] <= a < im['base'] + im['length'] for im in images)
                  for a in addresses)
    return matched, outside


rechecked = []
for window in enabled:
    if 'truth_comparison' not in window:
        continue
    label = window['label']
    if label.startswith('lifecycle-'):
        image = report['lifecycle']['image']
    elif label == 'passive-low-rate':
        image = [t['image'] for t in report['trials'] if t['label'].startswith('passive-')][-1]
    else:
        image = next(t['image'] for t in report['trials'] if t['label'] == label)
    checks = [matching_layout({int(a, 16) for a in row['addresses']}, [image]) for row in window['rounds']]
    observed = dict(label=label, rounds=len(checks), matched=sum(m == 1 for m, _ in checks),
                    outside=sum(o for _, o in checks))
    assert observed['matched'] == window['truth_comparison']['matching_elf_layout']
    assert observed['outside'] == window['truth_comparison']['pages_outside_reservation']
    rechecked.append(observed)
summary['independent_layout_recheck'] = rechecked
for case in report.get('extended', []):
    by_sweep = {}
    for w in enabled:
        if w['label'] != case['label']:
            continue
        for row in w['rounds']:
            by_sweep.setdefault(row['sweep_id'], set()).update(int(a, 16) for a in row['addresses'])
    for sweep in case.get('completed_sweeps', []):
        addresses = by_sweep[sweep['sweep_id']]
        assert matching_layout(addresses, case['truth']['images']) == (len(case['truth']['images']), 0)
        assert len(addresses) == sweep['pages']
for trial in report['trials']:
    if 'fully_within_lifetime' not in trial:
        continue
    window = next(w for w in enabled if w['id'] == trial['sample_id'])
    within = [r for r in window['rounds'] if trial['entered']['monotonic_ns'] <= r['start_ns'] <
              r['end_ns'] <= trial['destroyed']['monotonic_ns']]
    assert len(within) == trial['fully_within_lifetime']
    assert sum(bool(r['candidate_pages']) for r in within) == trial['positive_within_lifetime']
summary['raw_verdict_recheck_passed'] = True
(folder / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
print(json.dumps({k: v for k, v in summary.items() if k not in ('groups', 'cleanup', 'image_comparisons')}, indent=2))
for key, value in groups.items():
    print(key, 'frame_p99_ms', value['frames_ms'].get('p99'), 'scanner_thread_cpu%', value['scanner_thread_cpu_percent'].get('median'),
          'cached_wall_us', value['cached_wall_us'], 'fresh_wall_us', value['fresh_wall_us'])
