# Legacy modules (superseded, kept for reference)

Nothing here is imported by the application. The code was split into the `ids/`
package; these files are the pre-refactor originals, preserved so the old logic
(and the reasoning behind it) stays available.

| File | Superseded by |
| --- | --- |
| `single.py` | `ids/ui/dashboard.py` + `ids/capture/*` + `ids/detection/*` (was a 750-line monolith) |
| `config.py` | `ids/config.py` |
| `packet_processor.py` | `ids/capture/processor.py` |
| `ids_model.py` | `ids/detection/model.py` |
| `utils.py` | `ids/export/exporters.py` + `ids/capture/sniffer.py` |
| `visualizations.py` | `ids/ui/charts.py` |
| `ui_components.py` | `ids/ui/components.py` |
| `styles.py` | `ids/ui/theme.py` |

Known problems in these files are listed in `docs/AUDIT.md`. Do not run
`single.py`: it looks for `ids_model1.1.h5`, `scaler.pkl` and `label_encoder.pkl`
in the current directory, none of which match the shipped `models/` layout.
