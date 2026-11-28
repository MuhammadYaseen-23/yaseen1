# CyberShield

VirusTotal ka web version (URL, File, Image, Document scan).

## Setup
1. `pip install -r requirements.txt`
2. API key set karein (ya `.env.example` ko `.env` bana kar key likhein):
   - Windows CMD:  `set VT_API_KEY=your_key`
   - PowerShell:   `$env:VT_API_KEY="your_key"`
   - Linux/macOS:  `export VT_API_KEY=your_key`
3. `python app.py`
4. Browser mein kholein: http://127.0.0.1:5000

## Notes
- API key sirf server par rehti hai, browser tak nahi jati.
- Free VirusTotal key: 4 requests/minute. Is liye result har 15 second baad check hota hai.
- Upload limit 32 MB hai.
- "No threats detected" ka matlab safe hone ki guarantee nahi hai.
