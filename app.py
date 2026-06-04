from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os
import datetime

app = Flask(__name__, static_folder="Dashboard")
CORS(app)

# ---- DB (MySQL) configuration ----
# Default uses environment variables. Provide these in your system env:
#   MYSQL_HOST, MYSQL_PORT, MYSQL_USER, MYSQL_PASSWORD, MYSQL_DB
# If not set, app falls back to a local SQLite DB for development.

MYSQL_HOST = os.getenv("MYSQL_HOST")
MYSQL_PORT = os.getenv("MYSQL_PORT", "3306")
MYSQL_USER = os.getenv("MYSQL_USER")
MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD")
MYSQL_DB = os.getenv("MYSQL_DB")

if MYSQL_HOST and MYSQL_USER and MYSQL_DB is not None:
    app.config["SQLALCHEMY_DATABASE_URI"] = (
        f"mysql+pymysql://{MYSQL_USER}:{MYSQL_PASSWORD}@{MYSQL_HOST}:{MYSQL_PORT}/{MYSQL_DB}"
    )
else:
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///smart_banking.db"

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)

    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)

    fname = db.Column(db.String(100), nullable=False)
    lname = db.Column(db.String(100), nullable=False)
    full_name = db.Column(db.String(220), nullable=False)

    initials = db.Column(db.String(10), nullable=False)
    cnic = db.Column(db.String(32), nullable=True)
    phone = db.Column(db.String(40), nullable=True)

    account_type = db.Column(db.String(80), nullable=False)

    acc_id = db.Column(db.String(20), unique=True, nullable=False)
    joined = db.Column(db.String(50), nullable=True)


def next_acc_id():
    # Simple monotonic counter derived from row count.
    # In production you should use a DB sequence/auto counter.
    count = db.session.query(db.func.count(User.id)).scalar() or 0
    return "ACC-" + str(1000 + count + 1).zfill(4)


@app.before_request
def ensure_json_content_type():
    # Accept form-encoded and JSON; no hard checks.
    pass


@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.get_json(force=True, silent=True) or {}
    fname = (data.get("fname") or "").strip()
    lname = (data.get("lname") or "").strip()
    cnic = (data.get("cnic") or "").strip()
    email = (data.get("email") or "").strip().lower()
    phone = (data.get("phone") or "").strip()
    account_type = (data.get("type") or "").strip()
    password = data.get("password") or ""

    if not fname or not lname:
        return jsonify({"ok": False, "error": "Please enter your full name."}), 400
    if not email or "@" not in email:
        return jsonify({"ok": False, "error": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"ok": False, "error": "Password must be at least 6 characters."}), 400
    if not account_type:
        return jsonify({"ok": False, "error": "Account type is required."}), 400

    if User.query.filter_by(email=email).first() is not None:
        return jsonify({"ok": False, "error": "An account with this email already exists. Please sign in."}), 409

    acc_id = next_acc_id()
    initials = (fname[0] + lname[0]).upper()
    full_name = f"{fname} {lname}"
    joined = datetime.datetime.now().strftime("%d %b %Y")

    user = User(
        email=email,
        password_hash=generate_password_hash(password),
        fname=fname,
        lname=lname,
        full_name=full_name,
        initials=initials,
        cnic=cnic,
        phone=phone,
        account_type=account_type,
        acc_id=acc_id,
        joined=joined,
    )
    db.session.add(user)
    db.session.commit()

    # Return a payload compatible with the frontend fields it expects.
    return jsonify({
        "ok": True,
        "user": {
            "fname": user.fname,
            "fullName": user.full_name,
            "initials": user.initials,
            "type": user.account_type,
            "accId": user.acc_id,
            "joined": user.joined,
            "email": user.email,
            "phone": user.phone,
        }
    })


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True, silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email:
        return jsonify({"ok": False, "error": "Please enter your email address."}), 400
    if not password:
        return jsonify({"ok": False, "error": "Please enter your password."}), 400

    user = User.query.filter_by(email=email).first()
    if user is None:
        return jsonify({"ok": False, "error": "No account found with this email. Please create an account first."}), 404

    if not check_password_hash(user.password_hash, password):
        return jsonify({"ok": False, "error": "Incorrect password. Please try again."}), 401

    return jsonify({
        "ok": True,
        "user": {
            "fname": user.fname,
            "fullName": user.full_name,
            "initials": user.initials,
            "type": user.account_type,
            "accId": user.acc_id,
            "joined": user.joined,
            "email": user.email,
            "phone": user.phone,
        }
    })


# Queue token issuing will be persisted.
class QueueToken(db.Model):
    __tablename__ = "queue_tokens"
    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    token_type = db.Column(db.String(16), nullable=False)  # senior/utility/general/loan

    prefix = db.Column(db.String(4), nullable=False)
    token_no = db.Column(db.Integer, nullable=False)
    token_value = db.Column(db.String(24), unique=True, nullable=False, index=True)

    customer_name = db.Column(db.String(200), nullable=False)
    created_at = db.Column(db.String(50), nullable=False)

    algo_label = db.Column(db.String(200), nullable=True)

    user = db.relationship("User")


def next_token_number(token_type: str):
    # Derive counters per token_type from existing rows.
    count = db.session.query(db.func.count(QueueToken.id)).filter_by(token_type=token_type).scalar() or 0
    # Base values match original frontend:
    base = {"senior": 99, "utility": 225, "general": 315, "loan": 35}.get(token_type, 0)
    return base + count + 1


TOKEN_PREFIX = {"senior": "S", "utility": "U", "general": "G", "loan": "L"}
ALGO_LABELS = {
    "senior": "Priority Queue — sorted P1→P4",
    "utility": "SJF Queue — sorted by burst time",
    "general": "Round Robin — time quantum 5 min",
    "loan": "LJF Queue — sorted by longest burst",
}


@app.route("/api/queue/<token_type>", methods=["POST"])
def issue_queue_token(token_type):
    if token_type not in TOKEN_PREFIX:
        return jsonify({"ok": False, "error": "Invalid queue type."}), 400

    data = request.get_json(force=True, silent=True) or {}
    customer_name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower() if data.get("email") else None

    if not customer_name:
        return jsonify({"ok": False, "error": "Please fill in customer details"}), 400

    user = None
    if email:
        user = User.query.filter_by(email=email).first()

    token_no = next_token_number(token_type)
    token_value = f"{TOKEN_PREFIX[token_type]}-{str(token_no).zfill(4)}"

    now = datetime.datetime.now().strftime("%I:%M %p").lstrip('0')

    qt = QueueToken(
        user_id=user.id if user else None,
        token_type=token_type,
        prefix=TOKEN_PREFIX[token_type],
        token_no=token_no,
        token_value=token_value,
        customer_name=customer_name,
        created_at=now,
        algo_label=ALGO_LABELS.get(token_type),
    )
    db.session.add(qt)
    db.session.commit()

    return jsonify({
        "ok": True,
        "token": {
            "token": token_value,
            "time": now,
            "algoLabel": ALGO_LABELS.get(token_type),
            "customerName": customer_name,
        }
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"ok": True, "db": db.engine.url.render_as_string(hide_password=False)})


@app.route("/", methods=["GET"])
def index():
    # Serve the frontend so http://127.0.0.1:5000/ works.
    # Uses Flask's static file serving from the Dashboard directory.
    return app.send_static_file("index.html")


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    # Runs on http://127.0.0.1:5000
    app.run(debug=True)

