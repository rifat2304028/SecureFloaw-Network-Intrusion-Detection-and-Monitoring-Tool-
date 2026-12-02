"""SecureFlow - Flask web app. Run:  python app.py   (live capture needs admin/root)."""
import os, io, time
import pandas as pd
from flask import Flask, jsonify, render_template, request, Response
from werkzeug.utils import secure_filename
import database, config, logger
from capture import Engine, list_interfaces

log = logger.setup()
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024
app.config["UPLOAD_DIR"] = os.path.join(config.BASE_DIR, "uploads")   # kept inside project folder (not C: temp)
os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)
database.init()
engine = Engine()

def _filters():
    rid = request.args.get("run_id")
    return dict(severity=request.args.get("severity") or None, status=request.args.get("status") or None,
                run_id=int(rid) if rid and rid.isdigit() else None)

@app.errorhandler(Exception)
def on_error(e):
    if hasattr(e, "code") and isinstance(e.code, int) and e.code < 500:
        return jsonify(ok=False, message=getattr(e, "description", str(e))), e.code
    log.exception("Unhandled error on %s", request.path)
    return jsonify(ok=False, message="Internal server error"), 500

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/interfaces")
def interfaces():
    return jsonify(list_interfaces())

@app.route("/api/stats")
def stats():
    return jsonify(engine.snapshot())

@app.route("/api/packets")
def packets():
    return jsonify(engine.recent_packets())

@app.route("/api/alerts")
def alerts():
    return jsonify(database.get_alerts(int(request.args.get("limit", 100)), **_filters()))

@app.route("/api/alerts/<int:aid>", methods=["PATCH", "DELETE"])
def alert_item(aid):
    if request.method == "DELETE":
        ok = database.delete_alert(aid)
    else:
        try:
            ok = database.update_status(aid, (request.get_json(silent=True) or {}).get("status"))
        except ValueError:
            return jsonify(ok=False, message="Status must be New, Acknowledged or Resolved"), 400
    return (jsonify(ok=True) if ok else (jsonify(ok=False, message="Alert not found"), 404))

@app.route("/api/capture/start", methods=["POST"])
def start():
    ok, msg = engine.start_live((request.get_json(silent=True) or {}).get("iface", "").strip())
    return jsonify(ok=ok, message=msg)

@app.route("/api/capture/stop", methods=["POST"])
def stop():
    engine.stop(); return jsonify(ok=True)

@app.route("/api/pcap", methods=["POST"])
def pcap():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        return jsonify(ok=False, message="Upload a .pcap / .pcapng file"), 400
    name = secure_filename(f.filename) or "upload.pcap"
    path = os.path.join(app.config["UPLOAD_DIR"], f"{int(time.time())}_{name}")
    f.save(path)
    ok, msg = engine.analyze_pcap(path, name)
    return jsonify(ok=ok, message=msg, run_id=engine.run_id if ok else None), (200 if ok else 409)

@app.route("/api/runs")
def runs():
    return jsonify(database.get_runs())

@app.route("/api/runs/<int:rid>", methods=["DELETE"])
def run_delete(rid):
    return jsonify(ok=database.delete_run(rid))

@app.route("/api/export.csv")
def export():
    cols = ["id", "timestamp", "src_ip", "dst_ip", "protocol", "severity", "alert_type", "reason", "status", "run_id", "source"]
    df = pd.DataFrame(database.get_alerts(**_filters()), columns=cols)
    buf = io.StringIO(); df.to_csv(buf, index=False)
    log.info("CSV report exported (%d rows)", len(df))
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=secureflow_report.csv"})

@app.route("/api/config", methods=["GET", "POST"])
def cfg():
    if request.method == "GET":
        return jsonify(config.load())
    clean, errors = config.validate(request.get_json(silent=True) or {})
    if errors or not clean:
        return jsonify(ok=False, message="; ".join(errors) or "No valid settings supplied"), 400
    new = config.save(clean); engine.set_config(new)
    log.info("Rule configuration updated: %s", clean)
    return jsonify(ok=True, config=new)

@app.route("/api/config/reset", methods=["POST"])
def cfg_reset():
    new = config.reset(); engine.set_config(new)
    log.info("Rule configuration reset to defaults")
    return jsonify(ok=True, config=new)

@app.route("/api/logs")
def logs():
    return jsonify(lines=logger.tail(request.args.get("file", "secureflow.log")))

@app.route("/api/clear", methods=["POST"])
def clear():
    database.clear(); log.info("All alerts cleared"); return jsonify(ok=True)

if __name__ == "__main__":
    log.info("SecureFlow started")
    app.run(host="127.0.0.1", port=5000, debug=False)
