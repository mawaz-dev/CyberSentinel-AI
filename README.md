# CyberSentinel AI

FYP-scale defensive security analytics platform. Patch 01 establishes a typed API foundation. No trained AI, persistence, authentication or production monitoring is implemented yet.

## Quick start
Python 3.11+ recommended.

```sh
cd backend
python -m venv .venv
# Activate the virtual environment for your OS
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1
python -m pytest
```

Open http://127.0.0.1:8000/docs for the interactive API. Use synthetic or authorized data only. The validation endpoint does not store events.

See [architecture](docs/architecture.md) and [roadmap](docs/roadmap.md).
