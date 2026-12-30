# Ars Nexus — LotL Memory–Disk Correlator Website

## Run locally (Windows)
1. Install Python 3.10 or newer.
2. Extract this ZIP.
3. Open the extracted folder in VS Code.
4. Open Terminal in VS Code and run:

```powershell
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
streamlit run app.py
```

If `py` is not available, use `python` instead. Streamlit prints a local URL, usually http://localhost:8501.

## Included
- `app.py`: Streamlit website/dashboard
- `engine.py`: five explainable correlation rules and score calculation
- `data/attack.json`: synthetic LotL example (expected score 95 / HIGH)
- `data/normal.json`: synthetic normal administrator example
- `tests/test_engine.py`: basic automated tests

## Test
```powershell
python -m unittest discover -s tests -v
```

## Evidence JSON
The uploaded file must contain top-level `memory` and `disk` objects and the lists shown in the Input format tab of the website. All records are treated as untrusted data. This prototype reads JSON only; it does not parse raw memory images, execute commands, or collect live endpoint data.

## Important scope note
Volatility 3, raw Windows memory image parsing, native Prefetch/Amcache/Registry parsing, and EVTX ingestion are not implemented in this starter website. The architecture leaves those as future evidence-ingestion adapters. Do not present synthetic JSON results as results from a real memory image.
