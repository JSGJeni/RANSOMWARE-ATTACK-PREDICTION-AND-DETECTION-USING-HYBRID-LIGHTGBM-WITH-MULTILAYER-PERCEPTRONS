from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from datetime import datetime
import os
import re


def clean_filename(name):
    # 🔥 remove unsafe characters
    name = re.sub(r'[^a-zA-Z0-9_.-]', '_', name)
    return name


def generate_report(name, result, risk, file_hash="N/A", extra=None):

    os.makedirs("reports", exist_ok=True)

    safe_name = clean_filename(name)
    path = f"reports/{safe_name}.pdf"

    doc = SimpleDocTemplate(path)
    styles = getSampleStyleSheet()

    content = []

    # ===============================
    # 🔥 TITLE
    # ===============================
    content.append(Paragraph("<b>CYBER SHIELD AI SECURITY REPORT</b>", styles["Title"]))
    content.append(Spacer(1, 15))

    # ===============================
    # 📁 BASIC INFO
    # ===============================
    file_data = [
        ["Target", name],
        ["Hash", file_hash],
        ["Scan Time", str(datetime.now())]
    ]

    table = Table(file_data, colWidths=[150, 300])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightblue),
        ("GRID", (0, 0), (-1, -1), 1, colors.grey)
    ]))

    content.append(Paragraph("<b>Target Information</b>", styles["Heading2"]))
    content.append(Spacer(1, 10))
    content.append(table)
    content.append(Spacer(1, 20))

    # ===============================
    # 🔍 RESULT
    # ===============================
    result_data = [
        ["Detection", result],
        ["Risk Score", f"{risk}%"]
    ]

    table2 = Table(result_data, colWidths=[150, 300])
    table2.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.whitesmoke),
        ("GRID", (0, 0), (-1, -1), 1, colors.grey)
    ]))

    content.append(Paragraph("<b>Scan Result</b>", styles["Heading2"]))
    content.append(Spacer(1, 10))
    content.append(table2)
    content.append(Spacer(1, 20))

    # ===============================
    # ⚠ THREAT LEVEL
    # ===============================
    if risk >= 90:
        threat = "HIGH RISK (Critical)"
        color = colors.red
    elif risk >= 60:
        threat = "MEDIUM RISK (Suspicious)"
        color = colors.orange
    else:
        threat = "LOW RISK (Safe)"
        color = colors.green

    threat_table = Table([[threat]], colWidths=[450])
    threat_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), color),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 1, colors.black)
    ]))

    content.append(Paragraph("<b>Threat Analysis</b>", styles["Heading2"]))
    content.append(Spacer(1, 10))
    content.append(threat_table)
    content.append(Spacer(1, 20))

    # ===============================
    # 🌐 EXTRA DETAILS
    # ===============================
    if extra:
        extra_data = []

        for key, value in extra.items():
            extra_data.append([key, Paragraph(str(value), styles["Normal"])])

        extra_table = Table(extra_data, colWidths=[150, 300])
        extra_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.lightgrey),
            ("GRID", (0, 0), (-1, -1), 1, colors.black)
        ]))

        content.append(Paragraph("<b>Additional Details</b>", styles["Heading2"]))
        content.append(Spacer(1, 10))
        content.append(extra_table)
        content.append(Spacer(1, 20))

    # ===============================
    # 📖 DESCRIPTION
    # ===============================
    if "Ransomware" in result:
        desc = "Critical ransomware detected. Immediate removal required."
    elif "Suspicious" in result or "Malicious" in result:
        desc = "Suspicious or malicious behavior detected. Avoid interaction."
    else:
        desc = "No threats detected. System safe."

    content.append(Paragraph("<b>Analysis</b>", styles["Heading2"]))
    content.append(Spacer(1, 10))
    content.append(Paragraph(desc, styles["Normal"]))
    content.append(Spacer(1, 20))

    # ===============================
    # 🛠 RECOMMENDATION
    # ===============================
    if "Ransomware" in result:
        action = "Delete immediately | Quarantine | Full system scan"
    elif "Suspicious" in result or "Malicious" in result:
        action = "Do not open | Verify source | Scan again"
    else:
        action = "No action needed"

    content.append(Paragraph("<b>Recommended Action</b>", styles["Heading2"]))
    content.append(Spacer(1, 10))
    content.append(Paragraph(action, styles["Normal"]))
    content.append(Spacer(1, 20))

    # ===============================
    # 📊 SUMMARY
    # ===============================
    summary = Table([
        ["Final Verdict", result],
        ["Risk Level", threat]
    ], colWidths=[150, 300])

    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.lightgrey),
        ("GRID", (0, 0), (-1, -1), 1, colors.black)
    ]))

    content.append(Paragraph("<b>Summary</b>", styles["Heading2"]))
    content.append(Spacer(1, 10))
    content.append(summary)
    content.append(Spacer(1, 20))

    content.append(Paragraph("Generated by Cyber Shield AI", styles["Normal"]))

    doc.build(content)

    print(f"📄 Report generated: {path}")

    return safe_name + ".pdf"