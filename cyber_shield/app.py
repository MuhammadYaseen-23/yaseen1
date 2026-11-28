"""CyberShield - web front end for VirusTotal scans.

Run:
    set VT_API_KEY=your_key        (Windows CMD)
    $env:VT_API_KEY="your_key"     (PowerShell)
    export VT_API_KEY=your_key     (Linux / macOS)
    python app.py
Then open http://127.0.0.1:5000
"""
import os
import re
import time
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, render_template, request

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

VT_BASE = "https://www.virustotal.com/api/v3"
MAX_UPLOAD_MB = 32  # VirusTotal's limit for the standard upload endpoint

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".ico", ".tiff"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".odt", ".csv"}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


def vt_headers():
    key = os.getenv("VT_API_KEY")
    if not key:
        return None
    return {"x-apikey": key}


def vt_error(response):
    """Turn a VirusTotal error response into a message a person can act on."""
    if response.status_code == 429:
        return "VirusTotal rate limit reached. Wait a minute and try again."
    if response.status_code in (401, 403):
        return "VirusTotal rejected the API key. Check VT_API_KEY."
    try:
        return response.json()["error"]["message"]
    except Exception:
        return f"VirusTotal returned an error (HTTP {response.status_code})."


def vt_get(path, headers, attempts=3):
    """GET with a few retries, because the connection can drop briefly."""
    last = None
    for i in range(attempts):
        try:
            return requests.get(f"{VT_BASE}{path}", headers=headers, timeout=(10, 30))
        except requests.RequestException as e:
            last = e
            app.logger.warning("VirusTotal request failed (try %d/%d): %s", i + 1, attempts, e)
            time.sleep(1.5)
    raise last


@app.get("/")
def index():
    return render_template("index.html", has_key=bool(os.getenv("VT_API_KEY")))


@app.post("/api/scan/url")
def scan_url():
    headers = vt_headers()
    if not headers:
        return jsonify(error="Server has no VT_API_KEY set."), 500

    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return jsonify(error="Enter a full URL starting with http:// or https://"), 400

    try:
        r = requests.post(f"{VT_BASE}/urls", headers=headers, data={"url": url}, timeout=30)
    except requests.RequestException:
        return jsonify(error="Could not reach VirusTotal."), 502

    if r.status_code != 200:
        return jsonify(error=vt_error(r)), 502
    return jsonify(analysis_id=r.json()["data"]["id"])


@app.post("/api/scan/file")
def scan_file():
    headers = vt_headers()
    if not headers:
        return jsonify(error="Server has no VT_API_KEY set."), 500

    kind = request.form.get("kind", "file")
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return jsonify(error="Choose a file first."), 400

    ext = os.path.splitext(upload.filename)[1].lower()
    if kind == "image" and ext not in IMAGE_EXT:
        return jsonify(error="That is not an image file (jpg, png, gif, webp, svg...)."), 400
    if kind == "document" and ext not in DOC_EXT:
        return jsonify(error="That is not a supported document (pdf, docx, xlsx, pptx, txt...)."), 400

    try:
        r = requests.post(
            f"{VT_BASE}/files",
            headers=headers,
            files={"file": (upload.filename, upload.stream, upload.mimetype)},
            timeout=120,
        )
    except requests.RequestException:
        return jsonify(error="Could not upload the file to VirusTotal."), 502

    if r.status_code != 200:
        return jsonify(error=vt_error(r)), 502
    return jsonify(analysis_id=r.json()["data"]["id"])


@app.get("/api/analysis/<analysis_id>")
def analysis(analysis_id):
    headers = vt_headers()
    if not headers:
        return jsonify(error="Server has no VT_API_KEY set."), 500
    if not re.fullmatch(r"[A-Za-z0-9_=\-]+", analysis_id):
        return jsonify(error="Invalid analysis id."), 400

    try:
        r = vt_get(f"/analyses/{analysis_id}", headers)
    except requests.RequestException:
        return jsonify(error="Could not reach VirusTotal."), 502
    if r.status_code == 404:
        return jsonify(status="queued")  # analysis is still being registered
    if r.status_code != 200:
        return jsonify(error=vt_error(r)), 502

    body = r.json()
    attrs = body["data"]["attributes"]
    status = attrs["status"]
    if status != "completed":
        return jsonify(status=status)

    stats = attrs.get("stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    verdict = "malicious" if malicious else "suspicious" if suspicious else "clean"

    flagged = [
        {"engine": engine, "result": res.get("result") or res.get("category")}
        for engine, res in attrs.get("results", {}).items()
        if res.get("category") in ("malicious", "suspicious")
    ]

    meta = body.get("meta", {})
    link = None
    if meta.get("file_info", {}).get("sha256"):
        link = f"https://www.virustotal.com/gui/file/{meta['file_info']['sha256']}"
    elif meta.get("url_info", {}).get("id"):
        link = f"https://www.virustotal.com/gui/url/{meta['url_info']['id']}"

    return jsonify(
        status="completed",
        verdict=verdict,
        stats={
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        },
        flagged=flagged[:30],
        link=link,
    )


@app.errorhandler(413)
def too_large(_):
    return jsonify(error=f"File is too large. Limit is {MAX_UPLOAD_MB} MB."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)