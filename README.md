# Network Intrusion Detection System

Streamlit dashboard for live packet capture, CICFlowMeter-style flow feature
extraction and intrusion detection with a pre-trained TensorFlow model
(CIC-IDS2017/2018/2019 classes: Benign, Botnet, Bruteforce, DDoS, DoS,
infiltration, Portscan, Webattack).

## Requirements

| Item | Notes |
| --- | --- |
| Python 3.10–3.11 | TensorFlow 2.13–2.19 does not support 3.12+ reliably |
| Npcap | https://nmap.org/npcap/ — enable *"Install Npcap in WinPcap API-compatible Mode"* |
| Administrator | Required for packet capture |
| `models/` artifacts | `ids_model1.1.h5`, `scaler.pkl`, `encoder.pkl` |

## Quickstart

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

streamlit run ids_app.py       # or: python main.py  |  python -m ids
```

Using `uv` instead (a lockfile is committed as `uv.lock`): `uv sync` then
`uv run ids-dashboard`.

Open http://localhost:8501. Both entry points bind to `127.0.0.1`; pass
`--server.address` yourself if you really need remote access (do not — the app
has no authentication).

### Install as a package (optional)

Dependencies are declared in `pyproject.toml` (`[project.dependencies]`);
`requirements.txt` mirrors that list for plain pip workflows. Installing the
project also gives you a console script:

```powershell
pip install .                 # or: pip install -e ".[dev]" for development
ids-dashboard                 # same as `streamlit run ids_app.py`
```

Model artifacts are **not** packaged (they stay in `models/` beside the repo, or
wherever `IDS_MODELS_DIR` points); an installed copy looks in
`<package>/models` first and then `./models`.

## Project layout

```
network-analysis-ids/
├── ids_app.py              # Streamlit entry point (thin)
├── main.py                 # `python main.py` launcher (delegates to ids/cli.py)
├── requirements.txt        # mirrors pyproject dependencies (pip -r workflow)
├── requirements-dev.txt    # + pytest / ruff
├── pyproject.toml          # deps, console script, pytest + ruff config
├── ids/                    # application package
│   ├── cli.py              # `ids-dashboard` / `python -m ids` entry point
│   ├── config.py           # paths, feature list, tunables (env-overridable)
│   ├── logging_setup.py
│   ├── model_integrity.py  # optional SHA-256 pinning of model artifacts
│   ├── capture/
│   │   ├── processor.py    # thread-safe packet → flow feature extraction
│   │   └── sniffer.py      # capture thread + CaptureState singleton
│   ├── detection/
│   │   ├── model.py        # artifact loading, feature parity, prediction
│   │   └── alerts.py       # pure alert classification (testable)
│   ├── export/exporters.py # CSV / JSON / Excel payloads
│   ├── tools/hash_models.py
│   └── ui/                 # dashboard, charts, components, theme, compat
├── models/                 # trained artifacts
├── notebooks/              # training experiments
├── tests/                  # pytest suite (40 tests)
├── docs/AUDIT.md           # review findings: bugs, security, fixes
└── legacy/                 # pre-refactor modules, kept for reference
```

## Using the app

1. Pick a **capture interface** (or *Auto*) and optionally a **BPF filter**
   (e.g. `tcp or udp`) to limit what is captured.
2. **Start Capture** — packets are aggregated into bidirectional flows.
3. Flow features appear once a flow goes idle for `flow_timeout` seconds (or
   immediately when you press *Stop Capture*, which publishes open flows).
4. **Run Detection** once at least `min_flows_required` (default 30) flows exist,
   or enable **Auto-detect** to score new flows every N seconds.
5. Download results as CSV / JSON / Excel; **Reset Session** clears everything.

## Configuration

All settings live in `ids/config.py` and can be overridden by environment
variables — no code edits needed:

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDS_MODELS_DIR` / `IDS_MODEL_PATH` / `IDS_SCALER_PATH` / `IDS_ENCODER_PATH` | `models/…` | artifact locations |
| `IDS_INTERFACE` | auto | capture interface |
| `IDS_BPF_FILTER` | none | BPF capture filter |
| `IDS_SOCKET_LAYER` | `auto` | `auto` / `l2` (Npcap only) / `l3` (scapy raw socket only) |
| `IDS_FLOW_TIMEOUT` | `10` s | idle timeout before a flow is closed |
| `IDS_MAX_PACKETS` / `IDS_MAX_FLOWS` / `IDS_MAX_ACTIVE_FLOWS` | `10000` / `10000` / `5000` | memory bounds |
| `IDS_DURATION_UNIT` | `us` | unit the model expects for durations (`us`/`ms`/`s`) |
| `IDS_MIN_FLOWS` | `30` | minimum flows for detection |
| `IDS_DETECTION_INTERVAL` | `30` s | auto-detect cadence |
| `IDS_LOG_LEVEL` | `INFO` | logging verbosity |

`IDS_DURATION_UNIT` must match the training data. The shipped scaler was fitted
on CICFlowMeter CSVs, which use **microseconds** — changing this to `s` will
silently degrade accuracy.

## Model integrity (recommended)

`.pkl` and `.h5` files are executable content. Pin them before deploying:

```powershell
python -m ids.tools.hash_models     # prints MODEL_SHA256 = {...}
```

Paste the dict into `ids/config.py::MODEL_SHA256`; mismatches then abort model
loading instead of deserialising an unknown file.

## Tests

```powershell
pip install -r requirements-dev.txt   # or: pip install -e ".[dev]"
pytest            # 40 tests: features, units, alerts, exports, model parity, UI smoke
ruff check ids tests
```

The UI smoke test uses `streamlit.testing` and needs no Npcap, no privileges and
no TensorFlow.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `winpcap is not installed` / 0 packets | Install Npcap (WinPcap-compatible mode) and restart the terminal **as Administrator** |
| "Administrator rights are required to open a raw capture socket" | The terminal is not elevated — right-click the terminal → *Run as administrator*. Npcap does not remove this requirement |
| "Detection disabled — missing model artifacts" | Check `models/` and `IDS_MODELS_DIR` |
| `InconsistentVersionWarning` on load | Artifacts were pickled with scikit-learn 1.2.2; pin that version or re-export |
| Detection says "need at least 30 flows" | Generate traffic; UDP/DNS churn produces flows fastest |
| Everything looks benign | Read `docs/AUDIT.md` §1 — the duration-unit mismatch used to make this meaningless |

### Capture backends (Npcap vs scapy raw socket)

`IDS_SOCKET_LAYER=auto` (default) uses libpcap/Npcap when present and otherwise
falls back to scapy's native raw socket, so capture is attempted even without
Npcap installed. The fallback is **not** equivalent:

| | libpcap/Npcap (`l2`) | scapy raw socket (`l3`) |
| --- | --- | --- |
| Administrator required | yes | yes |
| BPF filter | supported | silently ignored |
| Inbound TCP payloads | yes | **no** — scapy documents this limit |
| `Bwd Packets/s`, `Bwd Header Length`, `Total Backward Packets` | complete | under-counted |

Either way Windows will not open a raw socket without elevation, so `l3` mode
still needs an Administrator terminal. Install Npcap for trustworthy features.

## Known limitations

See `docs/AUDIT.md` for the full list. Highlights: flow-feature parity with
CICFlowMeter is approximate, the 10 s flow timeout differs from CIC's 120 s,
IPv6 is unsupported, there is no authentication, and the model predates modern
QUIC/TLS 1.3 traffic. Treat this as an educational/competition dashboard, not a
production IDS.
