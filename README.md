# SentinelX

SOC alert correlation platform. Current features: Linux SSH log parsing, brute-force (T1110), password spraying (T1110.003) and root login detection,
correlation with a later successful login (T1078), incident status and notes, React dashboard.

## Setup (Windows PowerShell)

    python -m venv venv
    .\venv\Scripts\python.exe -m pip install -r requirements.txt

## Run

API (window 1, from the project folder):

    .\venv\Scripts\python.exe -m uvicorn backend.api:app --reload

Dashboard (window 2):

    cd frontend
    npm.cmd install
    npm.cmd run dev

Open http://localhost:5173 and upload `sample-logs/attack.log` and `sample-logs/spray.log`.

## Test

    .\venv\Scripts\python.exe -m unittest discover -s tests -t .

## Limitations

No authentication (run locally only), SSH logs only.
