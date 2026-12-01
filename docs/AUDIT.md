# Project audit — findings and fixes

Scope: full review of `network-analysis-ids` (code, model artifacts, packaging,
git hygiene) before the v2 reorganisation. Every item below was verified against
the repository contents; "Fixed" points at the code that now handles it.

## Summary

| # | Severity | Area | Finding | Status |
|---|----------|------|---------|--------|
| 1 | Critical | Correctness | Live features in **seconds**, model trained on **microseconds** (10⁶× off) | Fixed |
| 2 | Critical | Correctness | `BENIGN` vs `Benign` — benign flows counted as attacks | Fixed |
| 3 | High | Correctness | Packet/header lengths measured on the whole frame, not the payload | Fixed |
| 4 | High | Correctness | "Forward" direction decided by IP sort order, not by the flow initiator | Fixed |
| 5 | High | Reliability | Flows only closed when a later packet arrived — most flows never scored; caches unbounded | Fixed |
| 6 | High | Reliability | Stop Capture hangs while the interface is idle | Fixed |
| 7 | High | Reliability | Sniffer exceptions killed the thread silently; UI stayed "running" forever | Fixed |
| 8 | High | Security | `joblib.load` / `.h5` deserialisation with no integrity check (RCE if swapped) | Mitigated (opt-in SHA-256 pinning) |
| 9 | High | Security | `unsafe_allow_html` with unescaped interpolated data (HTML injection) | Fixed |
| 10 | Medium | Security | No interface/BPF scoping; promiscuous capture of all traffic | Fixed (interface + BPF filter) |
| 11 | Medium | Security | App can bind 0.0.0.0 with no authentication | Fixed (localhost default + warn) |
| 12 | Medium | Security | Export via base64 data-URI (truncates large reports, no CSP friendliness) | Fixed (`st.download_button`) |
| 13 | Medium | Reproducibility | Unpinned deps; artifacts built with scikit-learn 1.2.2 | Bounded; documented |
| 14 | Medium | Packaging | Model binaries + pickles committed to git | Documented (LFS/release) |
| 15 | Medium | Correctness | Zero-duration flows raised `ZeroDivisionError`; empty payload lists produced NaN | Fixed |
| 16 | Medium | Correctness | Feature column order not validated against the scaler | Fixed + test |
| 17 | Medium | UX | Sidebar controls (`capture_duration`, `auto_detect`, `detection_interval`) did nothing | Wired or removed |
| 18 | Medium | UX | Detection results never invalidated when a new capture started | Fixed |
| 19 | Low | Structure | 750-line `single.py` duplicated the modular code with different model paths | Moved to `legacy/` |
| 20 | Low | Structure | Duplicated constants (paths, feature list, `30` flow minimum) | Single source in `ids/config.py` |
| 21 | Low | Structure | `./models/...` relative paths broke when launched from another directory | `Path(__file__)`-based |
| 22 | Low | Structure | `main.py` did not actually launch Streamlit | Real launcher |
| 23 | Low | Quality | TensorFlow imported at module import time (no TF ⇒ no app) | Lazy import |
| 24 | Low | Quality | No tests, no linter config, `print` instead of logging | `tests/`, `pyproject.toml`, logging |
| 25 | Low | Quality | `np.argmax` assumed a softmax head | Softmax + sigmoid handled |
| 26 | Low | Hygiene | `.gitignore` missed `.env`, keys, caches | Fixed |

## Critical details

### 1. Unit mismatch — seconds vs microseconds

`config.IDS_FEATURES` came straight from CICFlowMeter CSVs (CIC-IDS2017/2018),
whose `Flow Duration` and `Flow IAT *` columns are in **microseconds**. The live
extractor emitted **seconds**:

```python
'Flow Duration': float(duration),        # seconds
'Flow IAT Mean': float(np.mean(iats)),   # seconds
```

Verified against the shipped scaler:

```
scaler.mean_["Flow Duration"]  ≈ 1.51e7   # µs  (≈15 s)
scaler.mean_["Flow IAT Mean"]  ≈ 3.14e6   # µs
```

A 15-second flow was therefore fed to the scaler as `15.0` instead of
`15_000_000.0` — z-scores off by ~10⁶, so every prediction was effectively
noise. The dashboard still looked plausible, which is what makes this class of
bug dangerous.

Fix: `FLOW_SETTINGS["duration_scale"]` (default `1e6`, `IDS_DURATION_UNIT`
override), applied to `Flow Duration`, `Flow IAT Mean`, `Flow IAT Max` while
rates stay per-second. Guarded by `tests/test_processor.py` and
`tests/test_model_parity.py::test_feature_magnitudes_are_in_microseconds`.

### 2. Benign label casing

```python
benign_count = attack_summary.get('Benign', 0)          # ← title case
for attack_type, count in attack_summary.items():
    if attack_type != 'BENIGN' and count > total * 0.5:  # ← upper case
```

`encoder.classes_` is `['Benign', 'Botnet', 'Bruteforce', 'DDoS', 'DoS',
'infiltration', 'Portscan', 'Webattack']`, so `'Benign' != 'BENIGN'` is always
true: any non-benign-majority run could raise *"BENIGN ATTACKS DETECTED"*.
Fixed in `ids/detection/alerts.py` with a case-insensitive `is_benign()` and
regression test `test_benign_is_never_reported_as_an_attack`.

### 5 & 6. Capture lifecycle and memory

`add_to_flow` only called `compute_flow_features` when a *new packet for the
same 5-tuple* arrived after the timeout. Flows that ended (the normal case) were
never scored, `flow_cache` grew without bound, and `flow_features` grew forever —
a slow memory leak on long captures. Additionally `stop_filter` was only
evaluated when a packet arrived, so *Stop Capture* did nothing on an idle link.

Now: a periodic sweep closes idle flows (`sweep_interval`), both histories are
bounded (`max_packets`, `max_flows`), the active cache is evicted above
`max_active_flows`, `sniff()` runs in 1-second slices so stop is immediate, and
`stop()` force-publishes open flows so the last traffic can still be scored.

### 8. Artifact deserialisation

`joblib.load(scaler.pkl)` and `load_model(*.h5)` execute code from the artifacts.
Anyone who can write to `models/` (or a compromised download) gets code
execution in an app that usually runs **as Administrator** for packet capture.
`ids/model_integrity.py` adds opt-in SHA-256 pinning:

```powershell
python -m ids.tools.hash_models     # prints MODEL_SHA256 = {...}
# paste into ids/config.py MODEL_SHA256
```

Empty pins warn instead of failing, so the default flow still works. Treat the
artifacts as code: only load your own, or re-export to a non-pickle format.

## Verified-but-unfixed (recommendations)

These need product decisions or model retraining, not a refactor:

1. **Feature parity is approximate.** `Flow Duration`, `Flow IAT *` and rates now
   match units and semantics, but CICFlowMeter's exact definitions differ for
   `Fwd Act Data Packets`, `Subflow Fwd Bytes`, `Fwd Seg Size Min` and TCP
   header accounting. Expect degraded accuracy versus the training distribution;
   the honest fix is to run the real CICFlowMeter/`cicflowmeter` extractor and
   validate against a labelled pcap.
2. **Flow timeout.** 10 s idle timeout (CICFlowMeter default is ~120 s) splits
   long flows into many short ones, shifting the distribution. CIC's 5-tuple
   reuse/`FIN` handling is also not implemented.
3. **No IPv6 / tunnels / fragmented flows**; ICMP flows collapse to `(0, 0)` ports.
4. **Model drift.** Training data is CIC-IDS2017/2018-era; modern traffic
   (QUIC/HTTP3, TLS 1.3) is under-represented. There is no feedback loop or
   per-prediction audit log — worth adding before any real deployment.
5. **No authentication or multi-user isolation.** One process-wide capture state
   is shared by every Streamlit session; bind to localhost, or put it behind a
   reverse proxy with auth if it must be remote.
6. **Capture is promiscuous and unfiltered by default.** On a corporate/shared
   network this can capture third-party traffic — a policy/compliance issue as
   much as a technical one. Prefer an explicit BPF filter.
7. **Artifacts in git.** 227 KB `.h5` + pickles: move to Git LFS or a release
   asset plus checksum, so the repo stays reviewable and binary changes are
   explicit.
8. **scikit-learn version skew.** Artifacts were pickled with 1.2.2 and load with
   `InconsistentVersionWarning` on 1.9.x. Pin the training version in a
   `model-requirements.txt` or re-export the artifacts.
9. **Notebook outputs** are committed (214 KB) including absolute Windows paths
   and TensorFlow logs. Add `nbstripout` if that is not intentional.
