# Installation

## Requirements

- Python 3.14 (the environment verified here; other versions are unverified)
- Local CPU only; no cloud services required

## Setup (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Run the gateway

```powershell
.venv\Scripts\python.exe -m uvicorn gateway.api.main:app --host 127.0.0.1 --port 8000
```

Swagger UI: `http://127.0.0.1:8000/docs`

## Train the model (optional; prebuilt artifact included)

```powershell
.venv\Scripts\python.exe -m ml.datasets.generate_dataset
.venv\Scripts\python.exe -m ml.training.baseline
```

## Run tests

```powershell
.venv\Scripts\python.exe -m pytest tests -v
```
