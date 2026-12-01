from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql.connector

app = Flask(__name__)
CORS(app)

def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",  
        database="cybershield_db"
    )

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email")
    password = data.get("password")

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(
        "SELECT user_id, name, email, role FROM users WHERE email = %s AND password = %s",
        (email, password)
    )
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    if user:
        return jsonify({"success": True, "user": user}), 200
    return jsonify({"success": False, "message": "Invalid email or password"}), 401

@app.route("/api/incidents", methods=["GET"])
def get_incidents():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM incidents ORDER BY created_at DESC")
    incidents = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(incidents), 200

@app.route("/api/incidents", methods=["POST"])
def add_incident():
    data = request.get_json() or {}
    title = data.get("title")
    description = data.get("description", "")
    severity = data.get("severity", "Medium")
    reported_by = data.get("reported_by")

    if not title:
        return jsonify({"success": False, "message": "Title is required"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO incidents (title, description, severity, reported_by) VALUES (%s, %s, %s, %s)",
        (title, description, severity, reported_by)
    )
    conn.commit()
    new_id = cursor.lastrowid
    cursor.close()
    conn.close()
    return jsonify({"success": True, "incident_id": new_id}), 201

@app.route("/api/incidents/<int:incident_id>", methods=["PATCH"])
def update_incident_status(incident_id):
    data = request.get_json() or {}
    status = data.get("status")

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE incidents SET status = %s WHERE incident_id = %s",
        (status, incident_id)
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 200

@app.route("/api/vulnerabilities", methods=["GET"])
def get_vulnerabilities():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM vulnerabilities ORDER BY created_at DESC")
    vulns = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(vulns), 200


@app.route("/api/vulnerabilities", methods=["POST"])
def add_vulnerability():
    data = request.get_json() or {}
    system_name = data.get("system_name") or data.get("title")
    cve_id = data.get("cve_id", "")
    risk_level = data.get("risk_level") or data.get("severity") or "Medium"
    if risk_level not in ("Low", "Medium", "High"):
        risk_level = "Medium"

    if not system_name:
        return jsonify({"success": False, "message": "System name is required"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO vulnerabilities (system_name, cve_id, risk_level) VALUES (%s, %s, %s)",
        (system_name, cve_id, risk_level)
    )
    conn.commit()
    new_id = cursor.lastrowid
    cursor.close()
    conn.close()
    return jsonify({"success": True, "vuln_id": new_id}), 201


@app.route("/api/vulnerabilities/<int:vuln_id>", methods=["PATCH"])
def update_vulnerability_status(vuln_id):
    data = request.get_json() or {}
    status = data.get("status")
    if status not in ("Open", "Patched"):
        return jsonify({"success": False, "message": "Invalid status"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE vulnerabilities SET status = %s WHERE vuln_id = %s",
        (status, vuln_id)
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 200

@app.route("/api/incidents/<int:incident_id>", methods=["DELETE"])
def delete_incident(incident_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM incidents WHERE incident_id = %s", (incident_id,))
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("INCIDENT_DELETED", f"Deleted Incident ID #{incident_id}")
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 200


@app.route("/api/vulnerabilities/<int:vuln_id>", methods=["DELETE"])
def delete_vulnerability(vuln_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM vulnerabilities WHERE vuln_id = %s", (vuln_id,))
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("VULN_DELETED", f"Deleted Vulnerability ID #{vuln_id}")
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 200


@app.route("/api/logs", methods=["GET"])
def get_audit_logs():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 20")
    logs = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(logs), 200


@app.route("/api/logs", methods=["POST"])
def add_audit_log():
    data = request.get_json() or {}
    action_type = data.get("action_type", "SYSTEM_EVENT")
    details = data.get("details", "")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        (action_type, details)
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 201

@app.route("/api/checklist", methods=["GET"])
def get_checklist():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM audit_checklist ORDER BY check_id ASC")
    items = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(items), 200


@app.route("/api/checklist", methods=["POST"])
def add_checklist_item():
    data = request.get_json() or {}
    control_item = data.get("control_item", "").strip()
    category = data.get("category", "General").strip() or "General"
    if not control_item:
        return jsonify({"success": False, "message": "Control item required"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO audit_checklist (control_item, category, is_checked) VALUES (%s, %s, 0)",
        (control_item, category)
    )
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("CHECKLIST_ADDED", f"Added audit control: {control_item}")
    )
    conn.commit()
    new_id = cursor.lastrowid
    cursor.close()
    conn.close()
    return jsonify({"success": True, "check_id": new_id}), 201


@app.route("/api/checklist/<int:check_id>", methods=["PATCH"])
def toggle_checklist_item(check_id):
    data = request.get_json() or {}
    is_checked = 1 if data.get("is_checked") else 0

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE audit_checklist SET is_checked = %s WHERE check_id = %s",
        (is_checked, check_id)
    )
    state_label = "Completed" if is_checked else "Pending"
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("CHECKLIST_UPDATED", f"Control #{check_id} marked as {state_label}")
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 200

@app.route("/api/users", methods=["GET"])
def get_users():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT user_id, name, email, role FROM users ORDER BY user_id ASC")
    users_list = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(users_list), 200


@app.route("/api/users", methods=["POST"])
def create_user():
    data = request.get_json() or {}
    name = data.get("name", "").strip()
    email = data.get("email", "").strip()
    password = data.get("password", "").strip()
    role = data.get("role", "Analyst").strip() or "Analyst"

    if not name or not email or not password:
        return jsonify({"success": False, "message": "Name, email, and password required"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, email, password, role) VALUES (%s, %s, %s, %s)",
        (name, email, password, role)
    )
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("USER_CREATED", f"Added user {email} with role {role}")
    )
    conn.commit()
    new_id = cursor.lastrowid
    cursor.close()
    conn.close()
    return jsonify({"success": True, "user_id": new_id}), 201


@app.route("/api/users/<int:user_id>/role", methods=["PATCH"])
def update_user_role(user_id):
    data = request.get_json() or {}
    role = data.get("role", "Analyst").strip()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET role = %s WHERE user_id = %s", (role, user_id))
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("ROLE_UPDATED", f"User #{user_id} role changed to {role}")
    )
    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 200

@app.route("/api/ai/analyze", methods=["GET"])
def ai_security_analysis():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("SELECT * FROM incidents ORDER BY incident_id DESC")
    incidents_rows = cursor.fetchall()

    cursor.execute("SELECT * FROM vulnerabilities ORDER BY vuln_id DESC")
    vulns_rows = cursor.fetchall()

    cursor.execute("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT 30")
    logs_rows = cursor.fetchall()

    cursor.close()
    conn.close()

    high_risk_keywords = ("brute", "sql", "injection", "ransomware", "exploit", "critical", "breach", "unauthorized", "xss", "ddos")
    critical_systems = ("auth", "database", "db", "payment", "gateway", "prod", "production", "admin", "iam", "firewall")

    suspicious_alerts = []
    log_findings = []

    for lg in logs_rows:
        action = str(lg.get("action_type", ""))
        details = str(lg.get("details", ""))
        combined = f"{action} {details}".lower()

        if any(k in combined for k in high_risk_keywords):
            log_findings.append({
                "log_id": lg.get("log_id"),
                "severity": "High",
                "pattern": "High-Risk Security Pattern",
                "summary": f"{action}: {details}",
                "recommendation": "Inspect source IP/actor immediately, block suspicious traffic, and verify credentials."
            })
        elif action in ("INCIDENT_DELETED", "VULN_DELETED", "ROLE_UPDATED"):
            suspicious_alerts.append({
                "log_id": lg.get("log_id"),
                "severity": "Medium",
                "pattern": "Privileged / Destructive Action",
                "summary": f"{action}: {details}",
                "recommendation": "Confirm this administrative change was authorized by an approved operator."
            })

    if len(logs_rows) >= 8:
        recent_deletes = sum(1 for lg in logs_rows[:10] if "DELETED" in str(lg.get("action_type", "")))
        if recent_deletes >= 2:
            suspicious_alerts.append({
                "log_id": 0,
                "severity": "High",
                "pattern": "Anomalous Deletion Burst",
                "summary": f"Detected {recent_deletes} deletion events in recent audit trail.",
                "recommendation": "Check audit trail integrity and audit user session activity."
            })

    prioritized_vulns = []
    for v in vulns_rows:
        sys_name = str(v.get("system_name", ""))
        cve = str(v.get("cve_id", ""))
        current_risk = str(v.get("risk_level", "Medium"))
        status = str(v.get("status", "Open"))

        is_critical_asset = any(cs in sys_name.lower() for cs in critical_systems)
        if status == "Open" and is_critical_asset and current_risk != "High":
            suggested_risk = "High"
        elif status == "Open" and current_risk == "High":
            suggested_risk = "High"
        elif status == "Patched":
            suggested_risk = "Low"
        else:
            suggested_risk = current_risk

        prioritized_vulns.append({
            "vuln_id": v.get("vuln_id"),
            "system_name": sys_name,
            "cve_id": cve,
            "current_risk": current_risk,
            "suggested_risk": suggested_risk,
            "status": status,
            "action": (
                "Patch immediately — critical asset with open exposure"
                if status == "Open" and suggested_risk == "High"
                else "Schedule remediation in upcoming maintenance window"
                if status == "Open"
                else "Verified patched — keep monitoring"
            )
        })

    open_incidents = [i for i in incidents_rows if str(i.get("status", "")) != "Resolved"]
    open_high_vulns = [v for v in vulns_rows if str(v.get("status", "")) == "Open" and str(v.get("risk_level", "")) == "High"]

    risk_score = min(100, len(open_incidents) * 18 + len(open_high_vulns) * 25 + len(suspicious_alerts) * 15)
    if risk_score >= 70:
        posture = "Elevated Risk"
    elif risk_score >= 35:
        posture = "Moderate Risk"
    else:
        posture = "Healthy / Controlled"

    return jsonify({
        "ai_risk_score": risk_score,
        "posture": posture,
        "suspicious_alerts": suspicious_alerts,
        "log_findings": log_findings,
        "prioritized_vulns": prioritized_vulns,
    }), 200

@app.route("/api/demo/seed-threat", methods=["POST"])
def seed_demo_threat():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO incidents (title, description, severity, status, reported_by) VALUES (%s, %s, %s, %s, %s)",
        (
            "SQL Injection & Brute-Force Probe",
            "Repeated failed login attempts and suspicious SQL payload detected on /api/login",
            "High",
            "Open",
            1,
        ),
    )
    cursor.execute(
        "INSERT INTO vulnerabilities (cve_id, system_name, risk_level, status) VALUES (%s, %s, %s, %s)",
        ("CVE-2026-4099", "Core Auth & Payment Gateway", "High", "Open"),
    )
    cursor.execute(
        "INSERT INTO audit_logs (action_type, details) VALUES (%s, %s)",
        ("DEMO_THREAT_SIMULATION", "Simulated high-risk SQL injection & brute-force alert for live demo"),
    )

    conn.commit()
    cursor.close()
    conn.close()
    return jsonify({"success": True}), 201

if __name__ == "__main__":
    app.run(debug=True, port=5000)