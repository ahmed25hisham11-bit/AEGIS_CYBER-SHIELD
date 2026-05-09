# AEGIS-cybershield Platform

A cybersecurity dashboard platform with Flask backend API and interactive web dashboard.

## Quick Start

### Option 1: Using XAMPP (Recommended for Windows)

1. **Copy files to XAMPP:**
   - Copy entire project folder to `C:\xampp\htdocs\platform\`

2. **Start XAMPP:**
   - Open XAMPP Control Panel
   - Start **Apache** server

3. **Access Dashboard:**
   - Open browser: http://localhost/platform/dashboard.html
   - API: http://localhost/platform/api.php?entity=networks

See `XAMPP_SETUP.md` for detailed instructions.

### Option 2: Using Flask

1. **Install Dependencies:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

2. **Run the Server:**

```powershell
python app.py
```

3. **View the Dashboard:**

- **Dashboard**: http://localhost:5000
- **API Base**: http://localhost:5000/api

The server will run on `http://localhost:5000` with the dashboard automatically served.

## What You Can See

### Dashboard Features:
- **Dashboard Overview**: Real-time system security status
- **Malware Detection**: View detected threats and suspicious processes
- **Evidence Analysis**: AI-powered forensic artifact analysis
- **System Scan**: Comprehensive security scanning interface
- **Real-time Updates**: Live counters, timeline events, and alerts

### Test Data:
The `data/` folder contains pre-populated fake data:
- `networks.json` - 10 network connections
- `logs.json` - 15 security log entries
- `process.json` - 10 processes (malicious and normal)
- `events.json` - 15 security events

## API Endpoints

### Collections (GET/POST):
- `GET /api/networks` — list all network connections
- `POST /api/networks` — add new network connection (JSON body)
- `GET /api/logs` — list all security logs
- `POST /api/logs` — add new log entry
- `GET /api/process` — list all processes
- `POST /api/process` — add new process
- `GET /api/events` — list all events
- `POST /api/events` — add new event

### Individual Items (GET/PUT/DELETE):
- `GET /api/<entity>/<id>` — get specific item
- `PUT /api/<entity>/<id>` — update item
- `DELETE /api/<entity>/<id>` — delete item

## Testing the API

You can test the API using:
- Browser: Visit `http://localhost:5000/api/networks` to see JSON data
- PowerShell: `Invoke-RestMethod http://localhost:5000/api/networks`
- curl: `curl http://localhost:5000/api/networks`

## Data Storage

Data files live in the `data/` folder as JSON arrays. This is intended for local development; switch to a real database for production.
