"""Robustness checks for Section 6.5: threshold sensitivity, cluster bootstrap and feature importance.

Run from the project root: .venv/bin/python scripts/robustness_checks.py
"""
import numpy as np, pandas as pd, joblib
from sklearn.metrics import f1_score, precision_score, recall_score

p = pd.read_csv('results/predictions_app_level.csv')
ps = pd.read_csv('results/predictions_stratified.csv')
y = p.label.values

print('== threshold sensitivity (pooled leave-one-app-out)')
for m in ['random_forest', 'logistic_regression']:
    for t in [0.3, 0.4, 0.5, 0.6, 0.7]:
        yh = (p[m].values >= t).astype(int)
        fp = ((yh == 1) & (y == 0)).sum()
        print(m, t, 'P=%.3f R=%.3f F1=%.3f FPR=%.3f flagged=%d' % (precision_score(y, yh), recall_score(y, yh), f1_score(y, yh), fp / (y == 0).sum(), yh.sum()))

print('== cluster bootstrap (clusters = app/page/param/check)')
p['cluster'] = p.app + '|' + p.page + '|' + p.param.astype(str) + '|' + p.check
groups = {k: v.index.values for k, v in p.groupby('cluster')}
keys = list(groups)
print('clusters', len(keys))
rng = np.random.default_rng(42)
rf = (p.random_forest >= 0.5).astype(int).values
sr = (p.strict_rule >= 0.5).astype(int).values
fs = (p.fixed_severity >= 0.5).astype(int).values
res = {'rf': [], 'strict': [], 'fixed': [], 'rf-strict': [], 'rf-fixed': []}
for _ in range(2000):
    idx = np.concatenate([groups[keys[i]] for i in rng.integers(0, len(keys), len(keys))])
    a, b, c = f1_score(y[idx], rf[idx]), f1_score(y[idx], sr[idx]), f1_score(y[idx], fs[idx])
    res['rf'].append(a); res['strict'].append(b); res['fixed'].append(c)
    res['rf-strict'].append(a - b); res['rf-fixed'].append(a - c)
for k, v in res.items():
    v = np.array(v)
    print(k, 'CI95 %.3f to %.3f' % tuple(np.percentile(v, [2.5, 97.5])), 'share>0 %.3f' % (v > 0).mean())

print('== check fixed-severity column values', sorted(p.fixed_severity.unique())[:10])
print('== practical workload: findings to review')
for name, yh in [('report_all', np.ones_like(y)), ('strict', sr), ('rf', rf)]:
    print(name, 'flagged', yh.sum(), 'real among flagged', (yh & y).sum(), 'false among flagged', (yh & (1 - y)).sum(), 'real missed', ((1 - yh) & y).sum())

print('== per check type, RF pooled')
for c, g in p.groupby('check'):
    yy = g.label.values; hh = (g.random_forest >= 0.5).astype(int).values
    print(c, len(g), 'real', yy.sum(), 'P=%.3f R=%.3f' % (precision_score(yy, hh, zero_division=0), recall_score(yy, hh, zero_division=0)))

print('== feature importance (final RF trained on all findings)')
saved = joblib.load('results/model_random_forest.joblib')
imp = saved['model'].feature_importances_
for i in np.argsort(imp)[::-1][:10]:
    print(saved['columns'][i], round(imp[i], 3))
