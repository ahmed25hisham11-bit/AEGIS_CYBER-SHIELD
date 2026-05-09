# XAMPP Setup Instructions

## Quick Setup for XAMPP

### Step 1: Copy Files to XAMPP

1. Copy your entire project folder to XAMPP's `htdocs` directory:
   ```
   C:\xampp\htdocs\platform\
   ```

   Your folder structure should be:
   ```
   C:\xampp\htdocs\platform\
   ├── dashboard.html
   ├── styles.css
   ├── api.php
   ├── data/
   │   ├── networks.json
   │   ├── logs.json
   │   ├── process.json
   │   └── events.json
   └── (other files)
   ```

### Step 2: Start XAMPP

1. Open XAMPP Control Panel
2. Start **Apache** server
3. Make sure Apache is running (green indicator)

### Step 3: Access Your Dashboard

Open your web browser and go to:
- **Dashboard**: http://localhost/platform/dashboard.html
- **API Test**: http://localhost/platform/api.php?entity=networks

## How It Works

### Option 1: Using PHP API (Recommended)
- The `api.php` file serves JSON data from the `data/` folder
- Dashboard automatically loads data via `api.php`
- Supports GET, POST, PUT, DELETE operations

### Option 2: Direct JSON Files
- Dashboard can also load JSON files directly from `data/` folder
- Works if PHP is not available

### Option 3: Flask API (Separate)
- Keep Flask running on port 5000: `python app.py`
- Dashboard will try to connect to Flask API as fallback
- Useful for development/testing

## Testing the API

### Using Browser:
- http://localhost/platform/api.php?entity=networks
- http://localhost/platform/api.php?entity=logs
- http://localhost/platform/api.php?entity=process
- http://localhost/platform/api.php?entity=events

### Using PowerShell:
```powershell
# GET request
Invoke-RestMethod "http://localhost/platform/api.php?entity=networks"

# POST request
$body = @{name="test"; severity="low"} | ConvertTo-Json
Invoke-RestMethod -Uri "http://localhost/platform/api.php?entity=networks" -Method POST -Body $body -ContentType "application/json"
```

## Troubleshooting

### Apache Not Starting
- Check if port 80 is already in use
- Change Apache port in XAMPP Control Panel → Config → httpd.conf
- Look for `Listen 80` and change to `Listen 8080`

### PHP Errors
- Make sure PHP is enabled in XAMPP
- Check `php.ini` file in XAMPP
- Enable JSON extension (usually enabled by default)

### CORS Issues
- The `api.php` file includes CORS headers
- If you still have issues, check browser console for errors

### Data Not Loading
- Check that `data/` folder exists and has JSON files
- Check file permissions (make sure Apache can read files)
- Open browser console (F12) to see error messages

## File Permissions

Make sure the `data/` folder is writable if you want to use POST/PUT/DELETE:
- Right-click `data/` folder → Properties → Security
- Give "Users" or "Everyone" write permissions

## Alternative: Use Flask API

If you prefer to use Flask API instead of PHP:

1. Keep Flask running: `python app.py` (on port 5000)
2. The dashboard will automatically detect and use Flask API
3. Access dashboard via XAMPP: http://localhost/platform/dashboard.html
4. API calls will go to: http://localhost:5000/api/...

This way you can use XAMPP for serving the HTML/CSS/JS files and Flask for the API.
