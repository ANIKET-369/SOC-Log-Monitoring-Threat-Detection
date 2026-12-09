"""
app.py - Flask web application for the SOC Log Monitoring & Threat Detection System.

Run with:  python app.py   then open http://127.0.0.1:5000
"""

import csv
import io
import os
import secrets
from datetime import datetime

from flask import (
    Flask, Response, abort, flash, jsonify, redirect, render_template,
    request, session, url_for,
)
from werkzeug.utils import secure_filename

import database as db
from detector import run_detection
from parser import parse_log_text

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
SAMPLE_DIR = os.path.join(BASE_DIR, "sample_logs")
ALLOWED_EXTENSIONS = {".log", ".txt"}
MAX_UPLOAD_MB = 5

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(SAMPLE_DIR, exist_ok=True)
db.init_db()  # creates soc_monitor.db and its tables automatically


# --------------------------------------------------------------------------- #
# Security helpers: simple CSRF protection for every POST form
# --------------------------------------------------------------------------- #
def _csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


@app.before_request
def _check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf_token", "")):
            flash("Your session expired. Please try the action again.", "warning")
            return redirect(request.referrer or url_for("dashboard"))


@app.context_processor
def _inject_globals():
    return {"csrf_token": _csrf_token, "now": datetime.now()}


@app.after_request
def _security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


# --------------------------------------------------------------------------- #
# Core: analyze a log text and store the results
# --------------------------------------------------------------------------- #
def analyze_and_store(filename, text):
    events, total_lines, skipped = parse_log_text(text)
    if total_lines == 0:
        raise ValueError("The file is empty.")
    if not events:
        raise ValueError(
            "No SSH login events were found in %d line(s). Is this a Linux auth.log / "
            "secure file?" % total_lines
        )
    alerts = run_detection(events)
    return db.save_analysis(filename, total_lines, skipped, events, alerts), len(events)


def _flash_result(filename, upload_id, alert_count, event_count):
    if alert_count:
        flash("%s analyzed: %d events parsed, %d alert(s) raised." % (filename, event_count, alert_count), "success")
    else:
        flash("%s analyzed: %d events parsed, no suspicious activity detected." % (filename, event_count), "info")


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #
@app.route("/")
def dashboard():
    return render_template(
        "dashboard.html",
        stats=db.get_stats(),
        recent_alerts=db.get_alerts(limit=8),
        suspicious_ips=db.get_suspicious_ips(),
    )


@app.route("/api/charts")
def api_charts():
    return jsonify(db.get_chart_data())


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "POST":
        file = request.files.get("logfile")
        if not file or not file.filename:
            flash("Choose a log file first.", "warning")
            return redirect(url_for("upload"))

        safe_name = secure_filename(file.filename)
        ext = os.path.splitext(safe_name)[1].lower()
        if not safe_name or ext not in ALLOWED_EXTENSIONS:
            flash("Only .log and .txt files are accepted.", "danger")
            return redirect(url_for("upload"))

        try:
            raw = file.read()
            text = raw.decode("utf-8", errors="replace")
            (upload_id, alert_count), event_count = analyze_and_store(safe_name, text)
            # Keep a copy of the evidence on disk
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            with open(os.path.join(UPLOAD_DIR, "%s_%s" % (stamp, safe_name)), "wb") as fh:
                fh.write(raw)
            _flash_result(safe_name, upload_id, alert_count, event_count)
            return redirect(url_for("alerts"))
        except ValueError as exc:
            flash(str(exc), "warning")
        except Exception as exc:  # noqa: BLE001 - show a friendly message, never a stack trace
            app.logger.exception("Upload failed")
            flash("Could not analyze the file: %s" % exc, "danger")
        return redirect(url_for("upload"))

    samples = sorted(f for f in os.listdir(SAMPLE_DIR) if f.lower().endswith((".log", ".txt")))
    return render_template("upload.html", uploads=db.get_uploads(), samples=samples,
                           max_mb=MAX_UPLOAD_MB)


@app.route("/sample/<name>", methods=["POST"])
def load_sample(name):
    """Analyze one of the bundled simulated logs (whitelisted file names only)."""
    available = {f for f in os.listdir(SAMPLE_DIR) if f.lower().endswith((".log", ".txt"))}
    if name not in available:
        abort(404)
    try:
        with open(os.path.join(SAMPLE_DIR, name), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        (upload_id, alert_count), event_count = analyze_and_store(name, text)
        _flash_result(name, upload_id, alert_count, event_count)
        return redirect(url_for("alerts"))
    except ValueError as exc:
        flash(str(exc), "warning")
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("Sample load failed")
        flash("Could not analyze the sample: %s" % exc, "danger")
    return redirect(url_for("upload"))


@app.route("/upload/<int:upload_id>/delete", methods=["POST"])
def delete_upload(upload_id):
    if db.delete_upload(upload_id):
        flash("Upload and all of its events, alerts and notes were deleted.", "info")
    else:
        flash("That upload no longer exists.", "warning")
    return redirect(url_for("upload"))


@app.route("/reset", methods=["POST"])
def reset():
    db.reset_all()
    flash("All data cleared. The dashboard is empty again.", "info")
    return redirect(url_for("dashboard"))


def _filters():
    return {
        "severity": request.args.get("severity", "").upper() or None,
        "status": request.args.get("status", "").title() or None,
        "search": request.args.get("q", "").strip() or None,
    }


@app.route("/alerts")
def alerts():
    f = _filters()
    return render_template(
        "alerts.html",
        alerts=db.get_alerts(**f),
        filters=f,
        stats=db.get_stats(),
    )


@app.route("/alerts/<int:alert_id>")
def alert_detail(alert_id):
    alert = db.get_alert(alert_id)
    if not alert:
        abort(404)
    return render_template(
        "alert_detail.html",
        alert=alert,
        notes=db.get_notes(alert_id),
        events=db.get_related_events(alert),
        statuses=db.VALID_STATUSES,
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def change_status(alert_id):
    status = request.form.get("status", "")
    try:
        if db.update_alert_status(alert_id, status):
            flash("Incident #%d marked as %s." % (alert_id, status), "success")
        else:
            flash("Incident not found.", "warning")
    except ValueError:
        flash("Invalid status.", "danger")
    nxt = request.form.get("next", "")
    # only follow local paths (prevents open-redirect abuse)
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = url_for("alert_detail", alert_id=alert_id)
    return redirect(nxt)


@app.route("/alerts/<int:alert_id>/notes", methods=["POST"])
def add_note(alert_id):
    analyst = request.form.get("analyst", "").strip()[:60] or "Analyst"
    note = request.form.get("note", "").strip()
    if not note:
        flash("Write a note before saving.", "warning")
    elif len(note) > 2000:
        flash("Notes are limited to 2000 characters.", "warning")
    elif db.add_note(alert_id, analyst, note):
        flash("Investigation note saved.", "success")
    else:
        abort(404)
    return redirect(url_for("alert_detail", alert_id=alert_id) + "#notes")


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
@app.route("/export/csv")
def export_csv():
    rows = db.get_alerts(**_filters())
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "Severity", "Status", "IP Address", "Username",
                     "Rule", "Reason", "Recommended Action", "MITRE ATT&CK", "Analyst Notes"])
    for a in rows:
        notes = " | ".join("[%s] %s" % (n["analyst"], n["note"]) for n in reversed(db.get_notes(a["id"])))
        writer.writerow([a["id"], a["timestamp"], a["severity"], a["status"], a["ip_address"],
                         a["username"], a["rule_name"], a["reason"], a["recommended_action"],
                         a["mitre_technique"], notes])
    filename = "soc_alert_report_%s.csv" % datetime.now().strftime("%Y%m%d_%H%M%S")
    # utf-8-sig so Excel on Windows opens it correctly
    return Response(buf.getvalue().encode("utf-8-sig"), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=%s" % filename})


@app.route("/export/pdf")
def export_pdf():
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        flash("PDF export needs ReportLab. Run: pip install -r requirements.txt", "danger")
        return redirect(url_for("alerts"))

    from xml.sax.saxutils import escape

    rows = db.get_alerts(**_filters())
    stats = db.get_stats()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=12 * mm, bottomMargin=12 * mm,
                            title="SOC Security Alert Report", author="SOC Log Monitor")
    styles = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=styles["BodyText"], fontSize=7.5, leading=9.5)
    head = ParagraphStyle("head", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")

    story = [
        Paragraph("SOC Log Monitoring &amp; Threat Detection - Alert Report", styles["Title"]),
        Paragraph("Generated %s | Simulated data for training purposes"
                  % datetime.now().strftime("%Y-%m-%d %H:%M:%S"), styles["Normal"]),
        Spacer(1, 6 * mm),
    ]

    summary = [
        ["Total events", "Failed logins", "Successful logins", "Suspicious IPs", "Critical (HIGH) alerts"],
        [stats["total_events"], stats["failed_logins"], stats["successful_logins"],
         stats["suspicious_ips"], stats["critical_alerts"]],
    ]
    t = Table(summary, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2d3d")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story += [t, Spacer(1, 6 * mm), Paragraph("Alerts (%d)" % len(rows), styles["Heading2"])]

    if not rows:
        story.append(Paragraph("No alerts match the current filters.", styles["Normal"]))
    else:
        P = lambda text, st=cell: Paragraph(escape(str(text if text is not None else "")), st)  # noqa: E731
        data = [[P(h, head) for h in ("ID", "Time", "Severity", "Status", "IP", "User",
                                       "Reason", "Recommended action")]]
        sev_colors = {"HIGH": "#c0392b", "MEDIUM": "#d68910", "LOW": "#1e8449"}
        for a in rows:
            data.append([P(a["id"]), P(a["timestamp"]), P(a["severity"]), P(a["status"]),
                         P(a["ip_address"]), P(a["username"]), P(a["reason"]),
                         P(a["recommended_action"])])
        widths = [10 * mm, 27 * mm, 18 * mm, 21 * mm, 28 * mm, 22 * mm, 75 * mm, 62 * mm]
        table = Table(data, colWidths=widths, repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2d3d")),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f6f8")]),
        ]
        for i, a in enumerate(rows, start=1):
            style.append(("TEXTCOLOR", (2, i), (2, i), colors.HexColor(sev_colors[a["severity"]])))
            style.append(("BACKGROUND", (2, i), (2, i), colors.HexColor("#fdf2f0") if a["severity"] == "HIGH" else colors.white))
        table.setStyle(TableStyle(style))
        story.append(table)

    try:
        doc.build(story)
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("PDF build failed")
        flash("Could not build the PDF: %s" % exc, "danger")
        return redirect(url_for("alerts"))

    filename = "soc_alert_report_%s.pdf" % datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(buf.getvalue(), mimetype="application/pdf",
                    headers={"Content-Disposition": "attachment; filename=%s" % filename})


# --------------------------------------------------------------------------- #
# Error pages
# --------------------------------------------------------------------------- #
@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, message="That page or incident does not exist."), 404


@app.errorhandler(413)
def too_large(_e):
    flash("That file is larger than %d MB. Upload a smaller log file." % MAX_UPLOAD_MB, "danger")
    return redirect(url_for("upload"))


@app.errorhandler(500)
def server_error(_e):
    return render_template("error.html", code=500, message="Something went wrong on our side."), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
