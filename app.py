import os
import uuid
import json
import hashlib
import shutil
import tempfile
import mimetypes
from datetime import datetime, timezone, timedelta
from functools import wraps

from flask import (
    Flask, jsonify, render_template, request, redirect,
    url_for, flash, session, send_file, abort
)
from werkzeug.utils import secure_filename
import bcrypt

from config import Config
from models import (
    db, User, Investigation, Evidence, ChainOfCustody,
    IntegrityCheck, AuditLog, Tag, EvidenceTag, CaseNote,
    ForensicTool, EvidenceToolUsage, EvidenceDisposition,
    CaseAssignment, UserPermission
)

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


# ==============================================================================
# Helper Utilities
# ==============================================================================

def current_time():
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def compute_stream_sha256(file_storage):
    """Compute SHA-256 and byte count by streaming an uploaded file."""
    sha256 = hashlib.sha256()
    file_size = 0
    file_storage.seek(0)
    while True:
        chunk = file_storage.read(65536)
        if not chunk:
            break
        sha256.update(chunk)
        file_size += len(chunk)
    file_storage.seek(0)
    return sha256.hexdigest(), file_size


def compute_file_path_sha256(filepath):
    """Read a file from disk in 64 KB blocks and return its SHA-256 hex digest."""
    if not os.path.exists(filepath):
        return None
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


# ==============================================================================
# RBAC — Decorators & Authorization Helpers
# ==============================================================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Authentication required to access forensic systems.", "warning")
            return redirect(url_for("login", next=request.url))
        return f(*args, **kwargs)
    return decorated


def roles_required(*allowed_roles):
    """Restrict a route to one or more named roles."""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "user_id" not in session:
                flash("Authentication required.", "warning")
                return redirect(url_for("login"))
            if session.get("role") not in allowed_roles:
                flash("Access denied: insufficient clearance for this operation.", "danger")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return decorated
    return decorator


def _set_audit_user():
    """Set a transaction-local PostgreSQL config key so the audit trigger
    can attribute the action to the correct session user.

    Uses transaction scope (third argument TRUE) so the value is automatically
    cleared at transaction end, preventing stale IDs leaking across pooled
    connections to other users.
    """
    uid = str(session.get("user_id", ""))
    db.session.execute(
        db.text("SELECT set_config('app.current_user_id', :uid, TRUE)"),
        {"uid": uid}
    )


def get_authorized_case_ids(user_id, role):
    """Return the investigation IDs accessible to this user.

    Admin and Auditor have unrestricted visibility — returns None (meaning 'all').
    All other roles are limited to their active case_assignments.
    """
    if role in ("Admin", "Auditor"):
        return None
    rows = db.session.execute(
        db.text(
            "SELECT investigation_id FROM case_assignments "
            "WHERE user_id = :uid AND is_active = TRUE"
        ),
        {"uid": user_id}
    ).scalars().all()
    return list(rows)


def assert_case_access(user_id, role, investigation_id):
    """Abort 403 if the user is not authorized to access this investigation."""
    ids = get_authorized_case_ids(user_id, role)
    if ids is not None and investigation_id not in ids:
        abort(403)


def check_permission(user_id, role, key):
    """Evaluate a named permission, checking per-user overrides first.

    Per-user override rows in user_permissions take precedence over the
    role-level defaults below.  This lets Admin grant forensic tool
    registration to a specific Forensic Analyst without changing their role.
    """
    override = UserPermission.query.filter_by(
        user_id=user_id, permission_key=key
    ).first()
    if override is not None:
        return override.is_granted

    defaults = {
        "Admin":             {"register_tools": True,  "approve_disposition": True,  "access_audit": True},
        "Auditor":           {"register_tools": False, "approve_disposition": False, "access_audit": True},
        "Lead Investigator": {"register_tools": False, "approve_disposition": False, "access_audit": False},
        "Investigator":      {"register_tools": False, "approve_disposition": False, "access_audit": False},
        "Forensic Analyst":  {"register_tools": False, "approve_disposition": False, "access_audit": False},
    }
    return defaults.get(role, {}).get(key, False)


@app.context_processor
def inject_globals():
    """Inject current_user, timestamp, and permission helper into all templates."""
    user = None
    if "user_id" in session:
        user = db.session.get(User, session["user_id"])
    return dict(
        current_user=user,
        now_utc=current_time(),
        check_permission=check_permission
    )


# IST display filters for templates
IST = timezone(timedelta(hours=5, minutes=30))

@app.template_filter("ist")
def format_ist(dt):
    if dt is None:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(IST).strftime("%d %b %Y, %H:%M IST")

@app.template_filter("ist_date")
def format_ist_date(dt):
    if dt is None:
        return "—"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(IST).strftime("%d %b %Y")


PERSONNEL_TITLES = {
    "Srinivas Desikar": "Dr. Srinivas Desikar",
    "Manoj Kumar": "Dr. Manoj Kumar",
    "Ansa Nishad": "Ms. Ansa Nishad",
    "Keerthana": "Ms. Keerthana",
    "Deva Harshini": "Ms. Deva Harshini",
    "Arjun Menon": "Mr. Arjun Menon",
    "Priya Nair": "Ms. Priya Nair",
    "Aditya Rao": "Mr. Aditya Rao",
    "Meera Krishnan": "Ms. Meera Krishnan",
    "Rahul Sharma": "Mr. Rahul Sharma",
}


@app.template_filter("display_name")
def format_display_name(name):
    if not name:
        return "—"
    return PERSONNEL_TITLES.get(name, name)


@app.template_filter("display_role")
def format_display_role(role):
    if not role:
        return "—"
    return "Chief Director" if role == "Admin" else role


# ==============================================================================
# Health Endpoint
# ==============================================================================

@app.route("/health")
def health():
    try:
        ver = db.session.execute(db.text("SELECT version();")).scalar()
        tables = db.session.execute(
            db.text("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
        ).scalar()
        return jsonify({"status": "healthy", "database": "PostgreSQL",
                        "version": ver, "public_tables_count": tables})
    except Exception as e:
        app.logger.exception("Health check failed")
        return jsonify({"status": "error", "message": str(e)}), 500


# ==============================================================================
# Authentication
# ==============================================================================

@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and user.is_active and verify_password(password, user.password_hash):
            session.clear()
            session["user_id"]   = user.user_id
            session["role"]      = user.role
            session["user_name"] = user.full_name
            session["email"]     = user.email

            # Record last login timestamp
            user.last_login = current_time()

            # Set audit attribution before the commit so the trigger picks it up
            _set_audit_user()
            log = AuditLog(
                user_id=user.user_id,
                action="LOGIN",
                table_name="users",
                record_id=user.user_id,
                details=f"Successful authentication for {user.full_name} ({user.role})"
            )
            db.session.add(log)
            db.session.commit()

            flash(f"Welcome back, {user.full_name}.", "success")
            next_page = request.args.get("next")
            return redirect(next_page or url_for("dashboard"))

        # Failed attempt — log if the user account exists
        if user:
            _set_audit_user()
            log = AuditLog(
                user_id=user.user_id,
                action="AUTH_FAIL",
                table_name="users",
                record_id=user.user_id,
                details=f"Invalid password attempt for {email}"
            )
            db.session.add(log)
            db.session.commit()

        flash("Invalid email or password.", "danger")

    demo_accounts = []
    if app.config.get("DEMO_MODE"):
        raw_demo = os.getenv("DEMO_ACCOUNTS_JSON", "")
        if raw_demo:
            try:
                parsed = json.loads(raw_demo)
                if isinstance(parsed, list):
                    demo_accounts = parsed[:5]
            except Exception:
                demo_accounts = []

    return render_template("login.html", demo_mode=app.config.get("DEMO_MODE", False), demo_accounts=demo_accounts)


@app.route("/register", methods=["GET", "POST"])
def register():
    """Public self-registration is disabled. Personnel accounts are created by Admin."""
    flash("Self-registration is disabled. Contact the Chief Director to request access.", "warning")
    return redirect(url_for("login"))


@app.route("/logout")
def logout():
    uid = session.get("user_id")
    if uid:
        try:
            _set_audit_user()
            log = AuditLog(
                user_id=uid,
                action="LOGOUT",
                table_name="users",
                record_id=uid,
                details=f"User {session.get('user_name')} signed out"
            )
            db.session.add(log)
            db.session.commit()
        except Exception:
            db.session.rollback()

    session.clear()
    flash("Session terminated successfully.", "success")
    return redirect(url_for("login"))


# ==============================================================================
# Personnel Management (Admin only)
# ==============================================================================

@app.route("/users")
@login_required
@roles_required("Admin")
def users_management():
    users = User.query.order_by(User.user_id).all()

    # Count active case assignments per user
    case_counts = {
        row.user_id: row.cnt
        for row in db.session.execute(
            db.text(
                "SELECT user_id, COUNT(*) AS cnt FROM case_assignments "
                "WHERE is_active = TRUE GROUP BY user_id"
            )
        ).fetchall()
    }

    return render_template("users.html", users=users, case_counts=case_counts)


@app.route("/users/create", methods=["GET", "POST"])
@login_required
@roles_required("Admin")
def create_user():
    """Admin-only personnel account creation (replaces the disabled /register)."""
    if request.method == "POST":
        full_name   = request.form.get("full_name", "").strip()
        email       = request.form.get("email", "").strip().lower()
        password    = request.form.get("password", "")
        role        = request.form.get("role", "Investigator")
        badge       = request.form.get("badge_number", "").strip()
        department  = request.form.get("department", "").strip()

        if not full_name or not email or not password:
            flash("Full name, email, and password are required.", "danger")
            return redirect(url_for("create_user"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return redirect(url_for("create_user"))

        if User.query.filter_by(email=email).first():
            flash("Email address already registered.", "danger")
            return redirect(url_for("create_user"))

        new_user = User(
            full_name=full_name,
            email=email,
            password_hash=hash_password(password),
            role=role,
            badge_number=badge or None,
            department=department or None,
            is_active=True,
            duty_status="Available"
        )
        db.session.add(new_user)
        db.session.flush()

        _set_audit_user()
        log = AuditLog(
            user_id=session["user_id"],
            action="CREATE_USER",
            table_name="users",
            record_id=new_user.user_id,
            details=f"Created account for {full_name} with role {role}"
        )
        db.session.add(log)
        db.session.commit()

        flash(f"Account created for {full_name} ({role}).", "success")
        return redirect(url_for("users_management"))

    return render_template("user_create.html")


@app.route("/users/<int:user_id>/role", methods=["POST"])
@login_required
@roles_required("Admin")
def update_user_role(user_id):
    user = db.get_or_404(User, user_id)
    new_role = request.form.get("role")
    valid_roles = ["Admin", "Lead Investigator", "Forensic Analyst", "Investigator", "Auditor"]
    if new_role not in valid_roles:
        flash("Invalid role.", "danger")
        return redirect(url_for("users_management"))

    old_role = user.role
    user.role = new_role

    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="UPDATE_ROLE",
        table_name="users",
        record_id=user_id,
        details=f"Role changed from {old_role} to {new_role} for {user.full_name}"
    )
    db.session.add(log)
    db.session.commit()

    flash(f"Role updated: {user.full_name} → {new_role}.", "success")
    return redirect(url_for("users_management"))


@app.route("/users/<int:user_id>/status", methods=["POST"])
@login_required
@roles_required("Admin")
def update_user_status(user_id):
    """Activate, suspend, or deactivate a personnel account."""
    user = db.get_or_404(User, user_id)
    action = request.form.get("action")

    if action == "activate":
        user.is_active = True
        user.duty_status = "Available"
        label = "activated"
    elif action == "suspend":
        user.is_active = False
        user.duty_status = "Suspended"
        label = "suspended"
    elif action == "deactivate":
        user.is_active = False
        user.duty_status = "Deactivated"
        label = "deactivated"
    else:
        flash("Invalid action.", "danger")
        return redirect(url_for("users_management"))

    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="UPDATE_USER_STATUS",
        table_name="users",
        record_id=user_id,
        details=f"Account {label} for {user.full_name}"
    )
    db.session.add(log)
    db.session.commit()

    flash(f"Account {label}: {user.full_name}.", "success")
    return redirect(url_for("users_management"))


@app.route("/users/<int:user_id>/permissions", methods=["GET", "POST"])
@login_required
@roles_required("Admin")
def manage_user_permissions(user_id):
    user = db.get_or_404(User, user_id)

    if request.method == "POST":
        key       = request.form.get("permission_key", "").strip()
        is_granted = request.form.get("is_granted") == "1"
        notes     = request.form.get("notes", "").strip()

        valid_keys = ["register_tools", "approve_disposition", "access_audit"]
        if key not in valid_keys:
            flash("Invalid permission key.", "danger")
            return redirect(url_for("manage_user_permissions", user_id=user_id))

        existing = UserPermission.query.filter_by(user_id=user_id, permission_key=key).first()
        if existing:
            existing.is_granted = is_granted
            existing.granted_by = session["user_id"]
            existing.granted_at = current_time()
            existing.notes = notes or None
        else:
            perm = UserPermission(
                user_id=user_id,
                permission_key=key,
                is_granted=is_granted,
                granted_by=session["user_id"],
                notes=notes or None
            )
            db.session.add(perm)

        _set_audit_user()
        db.session.commit()
        flash(f"Permission '{key}' {'granted' if is_granted else 'revoked'} for {user.full_name}.", "success")
        return redirect(url_for("manage_user_permissions", user_id=user_id))

    permissions = UserPermission.query.filter_by(user_id=user_id).all()
    return render_template("user_permissions.html", target_user=user, permissions=permissions)


# ==============================================================================
# Dashboard — role-specific views
# ==============================================================================

@app.route("/dashboard")
@login_required
def dashboard():
    role    = session.get("role")
    user_id = session["user_id"]

    if role == "Admin":
        return _dashboard_admin()
    elif role == "Auditor":
        return _dashboard_auditor()
    elif role == "Lead Investigator":
        return _dashboard_lead(user_id)
    elif role == "Investigator":
        return _dashboard_investigator(user_id)
    elif role == "Forensic Analyst":
        return _dashboard_analyst(user_id)
    else:
        abort(403)


def _dashboard_admin():
    total_cases        = Investigation.query.count()
    open_cases         = Investigation.query.filter(
        Investigation.status.in_(["Open", "In Progress"])
    ).count()
    total_evidence     = Evidence.query.count()
    compromised_count  = Evidence.query.filter_by(status="Compromised").count()
    pending_disp       = EvidenceDisposition.query.filter_by(status="Pending").count()
    pending_tools      = ForensicTool.query.filter_by(is_validated=False).count()

    personnel          = User.query.order_by(User.full_name).all()
    case_counts        = {
        row.user_id: row.cnt
        for row in db.session.execute(
            db.text(
                "SELECT user_id, COUNT(*) AS cnt FROM case_assignments "
                "WHERE is_active = TRUE GROUP BY user_id"
            )
        ).fetchall()
    }
    recent_audits      = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(10).all()
    compromised_items  = Evidence.query.filter_by(status="Compromised").all()
    recent_cases       = Investigation.query.order_by(Investigation.created_at.desc()).limit(5).all()
    pending_disps_list = EvidenceDisposition.query.filter_by(status="Pending").all()

    return render_template(
        "dashboard_admin.html",
        total_cases=total_cases,
        open_cases=open_cases,
        total_evidence=total_evidence,
        compromised_count=compromised_count,
        pending_dispositions=pending_disp,
        pending_tools=pending_tools,
        personnel=personnel,
        case_counts=case_counts,
        recent_audits=recent_audits,
        compromised_evidence=compromised_items,
        recent_cases=recent_cases,
        pending_disps_list=pending_disps_list,
    )


def _dashboard_auditor():
    recent_audits = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(15).all()

    # Genuine (non-simulation) integrity incidents only
    integrity_incidents = IntegrityCheck.query.filter_by(
        result="TAMPERED", is_simulation=False
    ).order_by(IntegrityCheck.checked_at.desc()).limit(10).all()

    disposition_history = EvidenceDisposition.query.order_by(
        EvidenceDisposition.created_at.desc()
    ).limit(10).all()

    recent_transfers = ChainOfCustody.query.order_by(
        ChainOfCustody.transfer_date.desc()
    ).limit(10).all()

    return render_template(
        "dashboard_auditor.html",
        recent_audits=recent_audits,
        integrity_incidents=integrity_incidents,
        disposition_history=disposition_history,
        recent_transfers=recent_transfers,
    )


def _dashboard_lead(user_id):
    ids = get_authorized_case_ids(user_id, "Lead Investigator")
    if ids is None:
        my_cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    else:
        my_cases = Investigation.query.filter(
            Investigation.investigation_id.in_(ids)
        ).order_by(Investigation.created_at.desc()).all()

    case_ids = [c.investigation_id for c in my_cases]

    # Team members assigned to the same cases
    team_rows = db.session.execute(
        db.text(
            "SELECT DISTINCT ca.user_id, u.full_name, u.role, u.duty_status "
            "FROM case_assignments ca "
            "JOIN users u ON u.user_id = ca.user_id "
            "WHERE ca.investigation_id = ANY(:ids) AND ca.user_id != :uid AND ca.is_active = TRUE"
        ),
        {"ids": case_ids or [-1], "uid": user_id}
    ).fetchall() if case_ids else []

    # Evidence registered for supervised cases
    pending_evidence = []
    if case_ids:
        pending_evidence = Evidence.query.filter(
            Evidence.investigation_id.in_(case_ids),
            Evidence.status.in_(["Collected", "In Custody"])
        ).order_by(Evidence.collected_at.desc()).limit(10).all()

    return render_template(
        "dashboard_lead.html",
        my_cases=my_cases,
        team_members=team_rows,
        pending_evidence=pending_evidence,
    )


def _dashboard_investigator(user_id):
    ids = get_authorized_case_ids(user_id, "Investigator")
    if ids is None:
        my_cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    else:
        my_cases = Investigation.query.filter(
            Investigation.investigation_id.in_(ids)
        ).order_by(Investigation.created_at.desc()).all()

    case_ids = [c.investigation_id for c in my_cases]
    my_evidence = []
    if case_ids:
        my_evidence = Evidence.query.filter(
            Evidence.investigation_id.in_(case_ids)
        ).order_by(Evidence.collected_at.desc()).limit(10).all()

    return render_template(
        "dashboard_investigator.html",
        my_cases=my_cases,
        my_evidence=my_evidence,
        case_count=len(my_cases),
    )


def _dashboard_analyst(user_id):
    ids = get_authorized_case_ids(user_id, "Forensic Analyst")
    if ids is None:
        assigned_evidence = Evidence.query.order_by(Evidence.collected_at.desc()).all()
    else:
        assigned_evidence = Evidence.query.filter(
            Evidence.investigation_id.in_(ids)
        ).order_by(Evidence.collected_at.desc()).all() if ids else []

    # Recent checks performed by this analyst
    recent_checks = IntegrityCheck.query.filter_by(
        checked_by=user_id
    ).order_by(IntegrityCheck.checked_at.desc()).limit(10).all()

    my_tool_usages = EvidenceToolUsage.query.filter_by(
        operator_id=user_id
    ).order_by(EvidenceToolUsage.used_at.desc()).limit(10).all()

    return render_template(
        "dashboard_analyst.html",
        assigned_evidence=assigned_evidence,
        recent_checks=recent_checks,
        my_tool_usages=my_tool_usages,
    )


@app.route("/api/dashboard-stats")
@login_required
def api_dashboard_stats():
    """Chart data endpoint — respects record-level access."""
    user_id = session["user_id"]
    role    = session.get("role")
    ids     = get_authorized_case_ids(user_id, role)

    # Base evidence query filtered by authorized case IDs
    if ids is None:
        ev_query = Evidence.query
    else:
        ev_query = Evidence.query.filter(Evidence.investigation_id.in_(ids)) if ids else Evidence.query.filter(db.false())

    types_query = db.session.query(
        Evidence.evidence_type, db.func.count(Evidence.evidence_id)
    )
    if ids is not None:
        types_query = types_query.filter(Evidence.investigation_id.in_(ids) if ids else db.false())
    evidence_types = {t[0]: t[1] for t in types_query.group_by(Evidence.evidence_type).all()}

    cases_query = db.session.query(
        Investigation.status, db.func.count(Investigation.investigation_id)
    )
    if ids is not None and ids:
        cases_query = cases_query.filter(Investigation.investigation_id.in_(ids))
    elif ids is not None and not ids:
        cases_query = cases_query.filter(db.false())
    cases_status = {c[0]: c[1] for c in cases_query.group_by(Investigation.status).all()}

    verified    = ev_query.filter_by(status="Verified").count()
    compromised = ev_query.filter_by(status="Compromised").count()
    total       = ev_query.count()
    pending     = max(0, total - verified - compromised)

    timeline_query = db.session.query(
        db.func.to_char(ChainOfCustody.transfer_date, "YYYY-MM-DD").label("date"),
        db.func.count(ChainOfCustody.custody_id).label("count")
    ).group_by("date").order_by("date").limit(10).all()
    timeline_data = [{"date": r[0], "count": r[1]} for r in timeline_query]

    return jsonify({
        "evidence_types":  evidence_types,
        "cases_status":    cases_status,
        "integrity_stats": {"verified": verified, "compromised": compromised, "pending": pending},
        "custody_timeline": timeline_data,
    })


# ==============================================================================
# Investigations
# ==============================================================================

@app.route("/cases")
@login_required
def list_cases():
    ids = get_authorized_case_ids(session["user_id"], session.get("role"))
    if ids is None:
        cases = Investigation.query.order_by(Investigation.created_at.desc()).all()
    else:
        cases = Investigation.query.filter(
            Investigation.investigation_id.in_(ids)
        ).order_by(Investigation.created_at.desc()).all() if ids else []
    return render_template("cases.html", cases=cases)


@app.route("/cases/create", methods=["GET", "POST"])
@login_required
@roles_required("Admin", "Lead Investigator")
def create_case():
    if request.method == "POST":
        case_number    = request.form.get("case_number", "").strip().upper()
        title          = request.form.get("title", "").strip()
        description    = request.form.get("description", "").strip()
        priority       = request.form.get("priority", "Medium")
        status         = request.form.get("status", "Open")
        investigator_id = request.form.get("investigator_id", type=int) or session["user_id"]
        incident_str   = request.form.get("incident_date")

        incident_date = None
        if incident_str:
            try:
                incident_date = datetime.strptime(incident_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass

        if not case_number or not title:
            flash("Case number and title are required.", "danger")
            return redirect(url_for("create_case"))

        if Investigation.query.filter_by(case_number=case_number).first():
            flash(f"Case number '{case_number}' is already in use.", "danger")
            return redirect(url_for("create_case"))

        investigation = Investigation(
            case_number=case_number,
            title=title,
            description=description,
            priority=priority,
            status=status,
            investigator_id=investigator_id,
            incident_date=incident_date
        )
        db.session.add(investigation)
        db.session.flush()

        # Auto-assign the lead investigator (and creator if different) to the case
        for uid in {investigator_id, session["user_id"]}:
            if uid:
                ca = CaseAssignment(
                    investigation_id=investigation.investigation_id,
                    user_id=uid,
                    assigned_by=session["user_id"],
                    is_active=True
                )
                db.session.add(ca)

        _set_audit_user()
        db.session.commit()

        flash(f"Investigation {case_number} created successfully.", "success")
        return redirect(url_for("view_case", case_id=investigation.investigation_id))

    investigators = User.query.filter(
        User.is_active == True,
        User.role.in_(["Lead Investigator", "Investigator", "Admin"])
    ).order_by(User.full_name).all()
    count = Investigation.query.count() + 1
    default_cn = f"CASE-{datetime.now().year}-{count:04d}"
    return render_template("case_form.html", case=None, investigators=investigators,
                           default_case_number=default_cn)


@app.route("/cases/<int:case_id>")
@login_required
def view_case(case_id):
    case = db.get_or_404(Investigation, case_id)
    assert_case_access(session["user_id"], session.get("role"), case_id)
    return render_template("case_detail.html", case=case)


@app.route("/cases/<int:case_id>/edit", methods=["GET", "POST"])
@login_required
@roles_required("Admin", "Lead Investigator")
def edit_case(case_id):
    case = db.get_or_404(Investigation, case_id)
    assert_case_access(session["user_id"], session.get("role"), case_id)

    if request.method == "POST":
        case.title          = request.form.get("title", case.title).strip()
        case.description    = request.form.get("description", case.description or "").strip()
        case.priority       = request.form.get("priority", case.priority)
        case.status         = request.form.get("status", case.status)
        case.investigator_id = request.form.get("investigator_id", type=int) or case.investigator_id

        incident_str = request.form.get("incident_date")
        if incident_str:
            try:
                case.incident_date = datetime.strptime(incident_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass

        if case.status == "Closed" and not case.closed_at:
            case.closed_at = current_time()
        elif case.status != "Closed":
            case.closed_at = None

        _set_audit_user()
        db.session.commit()
        flash("Investigation updated.", "success")
        return redirect(url_for("view_case", case_id=case.investigation_id))

    investigators = User.query.filter(User.is_active == True).order_by(User.full_name).all()
    return render_template("case_form.html", case=case, investigators=investigators)


@app.route("/cases/<int:case_id>/notes", methods=["POST"])
@login_required
def add_case_note(case_id):
    case = db.get_or_404(Investigation, case_id)
    assert_case_access(session["user_id"], session.get("role"), case_id)

    title    = request.form.get("title", "").strip()
    content  = request.form.get("content", "").strip()
    note_type = request.form.get("note_type", "Forensic Observation")
    is_conf  = bool(request.form.get("is_confidential"))

    if not title or not content:
        flash("Title and content are required.", "danger")
        return redirect(url_for("view_case", case_id=case_id))

    note = CaseNote(
        investigation_id=case.investigation_id,
        author_id=session["user_id"],
        note_type=note_type,
        title=title,
        content=content,
        is_confidential=is_conf
    )
    db.session.add(note)
    _set_audit_user()
    db.session.commit()

    flash("Forensic observation recorded.", "success")
    return redirect(url_for("view_case", case_id=case_id))


@app.route("/cases/<int:case_id>/assign", methods=["POST"])
@login_required
@roles_required("Admin", "Lead Investigator")
def assign_case_member(case_id):
    """Assign a personnel member to an investigation."""
    case = db.get_or_404(Investigation, case_id)
    assert_case_access(session["user_id"], session.get("role"), case_id)

    user_id = request.form.get("user_id", type=int)
    if not user_id:
        flash("Select a team member to assign.", "danger")
        return redirect(url_for("view_case", case_id=case_id))

    existing = CaseAssignment.query.filter_by(
        investigation_id=case_id, user_id=user_id
    ).first()
    if existing:
        existing.is_active = True
        existing.assigned_by = session["user_id"]
        existing.assigned_at = current_time()
    else:
        ca = CaseAssignment(
            investigation_id=case_id,
            user_id=user_id,
            assigned_by=session["user_id"],
            is_active=True
        )
        db.session.add(ca)

    _set_audit_user()
    db.session.commit()

    assigned_user = db.session.get(User, user_id)
    flash(f"{assigned_user.full_name} assigned to case {case.case_number}.", "success")
    return redirect(url_for("view_case", case_id=case_id))


@app.route("/api/cases/<int:case_id>/summary")
@login_required
def api_case_summary(case_id):
    assert_case_access(session["user_id"], session.get("role"), case_id)
    res = db.session.execute(
        db.text("SELECT fn_get_case_summary(:case_id)"),
        {"case_id": case_id}
    ).scalar()
    if not res:
        abort(404)
    return jsonify(res)


# ==============================================================================
# Evidence
# ==============================================================================

@app.route("/evidence")
@login_required
def list_evidence():
    ids          = get_authorized_case_ids(session["user_id"], session.get("role"))
    filter_type  = request.args.get("filter")

    if ids is None:
        query = Evidence.query
    elif ids:
        query = Evidence.query.filter(Evidence.investigation_id.in_(ids))
    else:
        # No assigned cases
        return render_template("evidence.html", evidence_items=[], current_filter=filter_type)

    if filter_type == "compromised":
        query = query.filter_by(status="Compromised")
    elif filter_type == "verified":
        query = query.filter_by(status="Verified")

    evidence_items = query.order_by(Evidence.collected_at.desc()).all()
    return render_template("evidence.html", evidence_items=evidence_items, current_filter=filter_type)


@app.route("/evidence/add", methods=["GET", "POST"])
@login_required
@roles_required("Admin", "Lead Investigator", "Investigator")
def add_evidence():
    user_id = session["user_id"]
    role    = session.get("role")

    if request.method == "POST":
        investigation_id = request.form.get("investigation_id", type=int)
        evidence_number  = request.form.get("evidence_number", "").strip().upper()
        evidence_name    = request.form.get("evidence_name", "").strip()
        evidence_type    = request.form.get("evidence_type", "Disk Image")
        description      = request.form.get("description", "").strip()
        storage_location = request.form.get("storage_location", "Vault Locker A-1").strip()
        manual_hash      = request.form.get("manual_hash", "").strip().lower()
        selected_tags    = request.form.getlist("tag_ids")

        if not investigation_id or not evidence_number or not evidence_name:
            flash("Evidence number, name, and associated case are required.", "danger")
            return redirect(url_for("add_evidence"))

        # Record-level check: user must be authorized for this case
        assert_case_access(user_id, role, investigation_id)

        if Evidence.query.filter_by(evidence_number=evidence_number).first():
            flash(f"Evidence number '{evidence_number}' already exists.", "danger")
            return redirect(url_for("add_evidence"))

        uploaded_file = request.files.get("evidence_file")
        file_path = sha256_hash = original_filename = None
        file_size = 0
        mime_type = "application/octet-stream"

        if uploaded_file and uploaded_file.filename:
            original_filename = secure_filename(uploaded_file.filename)
            unique_filename   = f"{uuid.uuid4().hex}_{original_filename}"
            target_path       = os.path.join(app.config["UPLOAD_FOLDER"], unique_filename)
            computed_hash, file_size = compute_stream_sha256(uploaded_file)
            uploaded_file.save(target_path)
            file_path   = target_path
            sha256_hash = computed_hash
            mime_type   = mimetypes.guess_type(original_filename)[0] or "application/octet-stream"
        elif manual_hash:
            sha256_hash = manual_hash
        else:
            sha256_hash = hashlib.sha256(
                f"{evidence_number}:{evidence_name}".encode("utf-8")
            ).hexdigest()

        evidence = Evidence(
            evidence_number=evidence_number,
            evidence_name=evidence_name,
            evidence_type=evidence_type,
            description=description,
            file_path=file_path,
            original_filename=original_filename,
            file_size_bytes=file_size,
            mime_type=mime_type,
            sha256_hash=sha256_hash,
            status="In Custody",
            storage_location=storage_location,
            investigation_id=investigation_id,
            collected_by=user_id,
            current_custodian_id=user_id
        )

        for tag_id in selected_tags:
            t = db.session.get(Tag, tag_id)
            if t:
                evidence.tags.append(t)

        db.session.add(evidence)
        db.session.flush()

        # Baseline intake integrity record
        ic = IntegrityCheck(
            evidence_id=evidence.evidence_id,
            checked_by=user_id,
            original_hash=sha256_hash,
            calculated_hash=sha256_hash,
            result="VERIFIED",
            notes="Initial intake cryptographic baseline recorded.",
            is_simulation=False
        )
        db.session.add(ic)
        _set_audit_user()
        db.session.commit()

        flash(f"Evidence {evidence_number} registered. SHA-256: {sha256_hash[:16]}...", "success")
        return redirect(url_for("view_evidence", evidence_id=evidence.evidence_id))

    # GET — build form with only authorized cases
    ids = get_authorized_case_ids(user_id, role)
    if ids is None:
        investigations = Investigation.query.order_by(Investigation.created_at.desc()).all()
    elif ids:
        investigations = Investigation.query.filter(
            Investigation.investigation_id.in_(ids)
        ).order_by(Investigation.created_at.desc()).all()
    else:
        investigations = []

    tags              = Tag.query.order_by(Tag.name).all()
    selected_case_id  = request.args.get("case_id", type=int)
    count             = Evidence.query.count() + 1
    default_ev_num    = f"EVD-{datetime.now().year}-{count:04d}"

    return render_template(
        "add_evidence.html",
        investigations=investigations,
        tags=tags,
        selected_case_id=selected_case_id,
        default_evidence_number=default_ev_num
    )


@app.route("/evidence/<int:evidence_id>")
@login_required
def view_evidence(evidence_id):
    evidence = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)

    users         = User.query.filter_by(is_active=True).order_by(User.full_name).all()
    forensic_tools = ForensicTool.query.filter_by(is_validated=True).order_by(ForensicTool.name).all()

    # Latest genuine (non-simulation) integrity check
    latest_genuine = IntegrityCheck.query.filter_by(
        evidence_id=evidence_id, is_simulation=False
    ).order_by(IntegrityCheck.checked_at.desc()).first()

    # Case assignments to populate transfer recipient list
    case_ids = [evidence.investigation_id]
    assigned_users = db.session.execute(
        db.text(
            "SELECT DISTINCT u.user_id, u.full_name, u.role "
            "FROM case_assignments ca "
            "JOIN users u ON u.user_id = ca.user_id "
            "WHERE ca.investigation_id = ANY(:ids) AND ca.is_active = TRUE AND u.is_active = TRUE"
        ),
        {"ids": case_ids}
    ).fetchall()

    return render_template(
        "evidence_detail.html",
        evidence=evidence,
        users=users,
        forensic_tools=forensic_tools,
        latest_genuine=latest_genuine,
        assigned_users=assigned_users,
    )


@app.route("/evidence/<int:evidence_id>/download")
@login_required
def download_evidence(evidence_id):
    evidence = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)

    # Auditors do not get file downloads
    if session.get("role") == "Auditor":
        flash("Auditors are not authorized to download evidence files.", "danger")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    if not evidence.file_path or not os.path.exists(evidence.file_path):
        flash("Physical artifact file not found on forensic storage volume.", "danger")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="DOWNLOAD",
        table_name="evidence",
        record_id=evidence.evidence_id,
        details=f"Evidence file {evidence.original_filename or evidence.evidence_number} retrieved"
    )
    db.session.add(log)
    db.session.commit()

    return send_file(
        evidence.file_path,
        as_attachment=True,
        download_name=evidence.original_filename or f"{evidence.evidence_number}.bin"
    )


# ==============================================================================
# Integrity Verification
# ==============================================================================

@app.route("/evidence/<int:evidence_id>/verify", methods=["POST"])
@login_required
def verify_evidence(evidence_id):
    evidence = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)

    if evidence.file_path and os.path.exists(evidence.file_path):
        calculated_hash = compute_file_path_sha256(evidence.file_path)
    elif evidence.file_path:
        # File registered but physically missing — record as inaccessible
        _set_audit_user()
        log = AuditLog(
            user_id=session["user_id"],
            action="VERIFY_FAIL",
            table_name="evidence",
            record_id=evidence_id,
            details="Verification failed: physical file not found on storage volume"
        )
        db.session.add(log)
        db.session.commit()
        flash("Verification failed: evidence file not found on storage volume.", "danger")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))
    else:
        # No file — verify against stored baseline hash
        calculated_hash = evidence.sha256_hash

    _set_audit_user()
    result = db.session.execute(
        db.text(
            "SELECT fn_verify_evidence_integrity("
            "  :ev_id, :checker, :calc_hash, :notes, FALSE"
            ")"
        ),
        {
            "ev_id":    evidence.evidence_id,
            "checker":  session["user_id"],
            "calc_hash": calculated_hash,
            "notes":    "On-demand integrity verification."
        }
    ).scalar()
    db.session.commit()

    if result.get("result") == "VERIFIED":
        flash("Integrity verification PASSED: SHA-256 matches baseline.", "success")
    else:
        flash("CRITICAL: Hash mismatch — evidence marked Compromised.", "danger")

    return redirect(url_for("view_evidence", evidence_id=evidence_id))


@app.route("/evidence/<int:evidence_id>/simulate-tamper", methods=["POST"])
@login_required
@roles_required("Admin")
def simulate_tamper(evidence_id):
    """Academic demonstration only (Admin-exclusive).

    Uses a disposable temporary copy of the evidence file — never touches
    the original.  Calls fn_verify_evidence_integrity with p_is_simulation=TRUE,
    so evidence.status is NOT modified.  The integrity_check record is marked
    is_simulation=TRUE to distinguish it from genuine audit events.
    """
    evidence = db.get_or_404(Evidence, evidence_id)

    # Build a tampered hash using a disposable temp file (original untouched)
    if evidence.file_path and os.path.exists(evidence.file_path):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tmp:
            tmp_path = tmp.name
        try:
            shutil.copy2(evidence.file_path, tmp_path)
            with open(tmp_path, "ab") as f:
                f.write(b"\x00SIMULATED_TAMPER_PAYLOAD\x00")
            tampered_hash = compute_file_path_sha256(tmp_path)
        finally:
            os.unlink(tmp_path)
    else:
        # No physical file — produce a deterministically wrong hash
        tampered_hash = hashlib.sha256(
            (evidence.sha256_hash or "none") + ":tampered"
        ).hexdigest()

    _set_audit_user()
    result = db.session.execute(
        db.text(
            "SELECT fn_verify_evidence_integrity("
            "  :ev_id, :checker, :calc_hash, :notes, TRUE"
            ")"
        ),
        {
            "ev_id":     evidence.evidence_id,
            "checker":   session["user_id"],
            "calc_hash": tampered_hash,
            "notes":     "FORENSIC TAMPER DETECTION TEST: Simulated altered byte payload."
        }
    ).scalar()
    db.session.commit()

    flash(
        "SIMULATION EXECUTED: Tamper detected in disposable copy. "
        "Original evidence file and operational status are UNCHANGED. "
        "Simulation check recorded with is_simulation=TRUE.",
        "warning"
    )
    return redirect(url_for("view_evidence", evidence_id=evidence_id))


@app.route("/evidence/<int:evidence_id>/clear-compromise", methods=["POST"])
@login_required
@roles_required("Admin")
def clear_compromise(evidence_id):
    """Admin explicitly clears Compromised status after reviewing genuine verification.

    Requires that the most recent non-simulation check is VERIFIED — meaning
    a genuine re-verification has passed since the compromise event.
    """
    evidence = db.get_or_404(Evidence, evidence_id)

    if evidence.status != "Compromised":
        flash("Evidence is not in Compromised status.", "warning")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    latest_genuine = IntegrityCheck.query.filter_by(
        evidence_id=evidence_id, is_simulation=False
    ).order_by(IntegrityCheck.checked_at.desc()).first()

    if not latest_genuine or latest_genuine.result != "VERIFIED":
        flash(
            "Cannot clear: the latest genuine integrity check is not VERIFIED. "
            "Run a fresh verification first.",
            "danger"
        )
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    reason = request.form.get("reason", "").strip()
    if not reason:
        flash("A written justification is required to clear Compromised status.", "danger")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    evidence.status = "Verified"
    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="CLEAR_COMPROMISE",
        table_name="evidence",
        record_id=evidence_id,
        details=f"Compromise status cleared by {session.get('user_name')}. Reason: {reason}"
    )
    db.session.add(log)
    db.session.commit()

    flash("Compromise status cleared. Evidence restored to Verified.", "success")
    return redirect(url_for("view_evidence", evidence_id=evidence_id))


# ==============================================================================
# Chain of Custody
# ==============================================================================

@app.route("/custody")
@login_required
def custody_hub():
    ids   = get_authorized_case_ids(session["user_id"], session.get("role"))
    users = User.query.filter_by(is_active=True).order_by(User.full_name).all()

    if ids is None:
        custody_records = ChainOfCustody.query.order_by(ChainOfCustody.transfer_date.desc()).all()
        all_evidence    = Evidence.query.order_by(Evidence.evidence_number).all()
    elif ids:
        # Only show custody records for evidence in authorized cases
        ev_ids = [
            e.evidence_id for e in
            Evidence.query.filter(Evidence.investigation_id.in_(ids)).all()
        ]
        custody_records = ChainOfCustody.query.filter(
            ChainOfCustody.evidence_id.in_(ev_ids)
        ).order_by(ChainOfCustody.transfer_date.desc()).all()
        all_evidence = Evidence.query.filter(
            Evidence.investigation_id.in_(ids)
        ).order_by(Evidence.evidence_number).all()
    else:
        custody_records, all_evidence = [], []

    return render_template(
        "custody.html",
        custody_records=custody_records,
        all_evidence=all_evidence,
        users=users
    )


@app.route("/custody/transfer", methods=["POST"])
@login_required
def transfer_custody():
    evidence_id       = request.form.get("evidence_id", type=int)
    transferred_to    = request.form.get("transferred_to", type=int)
    purpose           = request.form.get("purpose", "").strip()
    location          = request.form.get("location", "").strip()
    authorization_notes = request.form.get("authorization_notes", "").strip()

    if not evidence_id or not transferred_to or not purpose or not location:
        flash("All custody transfer fields are required.", "danger")
        return redirect(url_for("custody_hub"))

    evidence = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)

    # Derive the actual sender from the database — not from the form.
    # This prevents a user from forging the sender field.
    actual_sender_id = evidence.current_custodian_id or evidence.collected_by

    # Non-admin users can only transfer evidence they currently hold
    if session.get("role") != "Admin" and actual_sender_id != session["user_id"]:
        flash("You are not the current custodian of this evidence.", "danger")
        return redirect(url_for("custody_hub"))

    if actual_sender_id == transferred_to:
        flash("Sender and recipient cannot be the same person.", "danger")
        return redirect(url_for("custody_hub"))

    try:
        _set_audit_user()
        res = db.session.execute(
            db.text(
                "SELECT fn_transfer_evidence_custody("
                "  :ev_id, :from_u, :to_u, :purpose, :location, :auth_notes"
                ")"
            ),
            {
                "ev_id":     evidence_id,
                "from_u":    actual_sender_id,
                "to_u":      transferred_to,
                "purpose":   purpose,
                "location":  location,
                "auth_notes": authorization_notes or None
            }
        ).scalar()

        if res.get("success"):
            db.session.commit()
            flash("Custody transfer executed and committed.", "success")
        else:
            db.session.rollback()
            flash(f"Transfer rejected: {res.get('message')}", "danger")

    except Exception as e:
        db.session.rollback()
        app.logger.exception("Custody transaction aborted")
        flash(f"Transaction aborted: {str(e)}", "danger")

    return redirect(url_for("view_evidence", evidence_id=evidence_id))


@app.route("/custody/report/<int:evidence_id>")
@login_required
def custody_report(evidence_id):
    evidence = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)
    genuine_checks = IntegrityCheck.query.filter_by(
        evidence_id=evidence_id, is_simulation=False
    ).order_by(IntegrityCheck.checked_at.desc()).all()
    return render_template(
        "custody_report.html",
        evidence=evidence,
        genuine_checks=genuine_checks,
        current_time=current_time()
    )


# ==============================================================================
# Forensic Tools Registry
# ==============================================================================

@app.route("/tools")
@login_required
def tools_registry():
    tools = ForensicTool.query.order_by(ForensicTool.name).all()
    return render_template("tools.html", tools=tools)


@app.route("/tools/create", methods=["POST"])
@login_required
def create_tool():
    user_id = session["user_id"]
    role    = session.get("role")

    if not check_permission(user_id, role, "register_tools"):
        flash("You are not authorized to register forensic tools.", "danger")
        return redirect(url_for("tools_registry"))

    name      = request.form.get("name", "").strip()
    version   = request.form.get("version", "").strip()
    vendor    = request.form.get("vendor", "").strip()
    tool_type = request.form.get("tool_type", "Disk Imager")
    notes     = request.form.get("notes", "").strip()

    if not name or not version:
        flash("Tool name and version are required.", "danger")
        return redirect(url_for("tools_registry"))

    if ForensicTool.query.filter_by(name=name, version=version).first():
        flash(f"'{name} {version}' is already registered.", "danger")
        return redirect(url_for("tools_registry"))

    tool = ForensicTool(
        name=name,
        version=version,
        vendor=vendor or None,
        tool_type=tool_type,
        is_validated=False,
        validation_status="Pending Validation",
        notes=notes or None
    )
    db.session.add(tool)
    _set_audit_user()
    db.session.commit()

    flash(f"Tool '{name} {version}' registered. Pending Admin validation.", "success")
    return redirect(url_for("tools_registry"))


@app.route("/tools/<int:tool_id>/validate", methods=["POST"])
@login_required
@roles_required("Admin")
def validate_tool(tool_id):
    """Admin approves a forensic tool after reviewing its validation reference."""
    tool = db.get_or_404(ForensicTool, tool_id)
    reference = request.form.get("validation_reference", "").strip()

    if not reference:
        flash("Validation reference document/number is required.", "danger")
        return redirect(url_for("tools_registry"))

    tool.is_validated        = True
    tool.validation_status   = "Validated"
    tool.validation_reference = reference
    tool.validated_by        = session["user_id"]
    tool.validation_date     = datetime.now(IST).date()

    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="VALIDATE_TOOL",
        table_name="forensic_tools",
        record_id=tool_id,
        details=f"Tool '{tool.name} {tool.version}' validated. Reference: {reference}"
    )
    db.session.add(log)
    db.session.commit()

    flash(f"Tool '{tool.name}' approved and marked Validated.", "success")
    return redirect(url_for("tools_registry"))


@app.route("/evidence/<int:evidence_id>/tool-usage", methods=["POST"])
@login_required
def log_tool_usage(evidence_id):
    evidence   = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)

    tool_id        = request.form.get("tool_id", type=int)
    action_type    = request.form.get("action_type", "").strip()
    command_exec   = request.form.get("command_executed", "").strip()
    output_summary = request.form.get("output_summary", "").strip()

    if not tool_id or not action_type:
        flash("Tool and action type are required.", "danger")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    tool = db.session.get(ForensicTool, tool_id)
    if not tool or not tool.is_validated:
        flash("Only validated forensic tools may be logged against evidence.", "danger")
        return redirect(url_for("view_evidence", evidence_id=evidence_id))

    usage = EvidenceToolUsage(
        evidence_id=evidence.evidence_id,
        tool_id=tool_id,
        operator_id=session["user_id"],
        action_type=action_type,
        command_executed=command_exec or None,
        output_summary=output_summary or None
    )
    db.session.add(usage)
    _set_audit_user()
    db.session.commit()

    flash("Forensic tool application recorded.", "success")
    return redirect(url_for("view_evidence", evidence_id=evidence_id))


# ==============================================================================
# Evidence Dispositions
# ==============================================================================

@app.route("/dispositions")
@login_required
def dispositions_hub():
    ids  = get_authorized_case_ids(session["user_id"], session.get("role"))
    role = session.get("role")

    if ids is None:
        dispositions = EvidenceDisposition.query.order_by(
            EvidenceDisposition.created_at.desc()
        ).all()
        all_evidence = Evidence.query.order_by(Evidence.evidence_number).all()
    elif ids:
        ev_ids = [
            e.evidence_id for e in
            Evidence.query.filter(Evidence.investigation_id.in_(ids)).all()
        ]
        dispositions = EvidenceDisposition.query.filter(
            EvidenceDisposition.evidence_id.in_(ev_ids)
        ).order_by(EvidenceDisposition.created_at.desc()).all()
        all_evidence = Evidence.query.filter(
            Evidence.investigation_id.in_(ids)
        ).order_by(Evidence.evidence_number).all()
    else:
        dispositions, all_evidence = [], []

    # Auditors see all dispositions read-only but cannot create them
    return render_template(
        "dispositions.html",
        dispositions=dispositions,
        all_evidence=all_evidence
    )


@app.route("/dispositions/create", methods=["POST"])
@login_required
@roles_required("Admin", "Lead Investigator", "Investigator")
def create_disposition():
    evidence_id      = request.form.get("evidence_id", type=int)
    disposition_type = request.form.get("disposition_type", "Permanent Archive")
    legal_auth       = request.form.get("legal_authorization", "").strip()
    reason           = request.form.get("reason", "").strip()

    if not evidence_id or not reason:
        flash("Evidence item and formal reason are required.", "danger")
        return redirect(url_for("dispositions_hub"))

    evidence = db.get_or_404(Evidence, evidence_id)
    assert_case_access(session["user_id"], session.get("role"), evidence.investigation_id)

    # Prevent duplicate pending disposition for the same evidence
    existing = EvidenceDisposition.query.filter_by(
        evidence_id=evidence_id, status="Pending"
    ).first()
    if existing:
        flash("A pending disposition request already exists for this evidence.", "warning")
        return redirect(url_for("dispositions_hub"))

    disp = EvidenceDisposition(
        evidence_id=evidence_id,
        requested_by=session["user_id"],
        disposition_type=disposition_type,
        legal_authorization=legal_auth or None,
        reason=reason,
        status="Pending"
    )
    db.session.add(disp)
    _set_audit_user()
    db.session.commit()

    flash("Disposition request submitted for supervisory authorization.", "success")
    return redirect(url_for("dispositions_hub"))


@app.route("/dispositions/<int:disposition_id>/approve", methods=["POST"])
@login_required
@roles_required("Admin")
def approve_disposition(disposition_id):
    disp = db.get_or_404(EvidenceDisposition, disposition_id)

    # Separation of duties: cannot approve your own request
    if disp.requested_by == session["user_id"]:
        flash(
            "Self-approval is not permitted. "
            "Another Admin must approve requests you submitted.",
            "danger"
        )
        return redirect(url_for("dispositions_hub"))

    if disp.status != "Pending":
        flash("This disposition is no longer pending.", "warning")
        return redirect(url_for("dispositions_hub"))

    disp.status      = "Approved"
    disp.approved_by = session["user_id"]
    disp.completed_at = current_time()

    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="APPROVE_DISPOSITION",
        table_name="evidence_dispositions",
        record_id=disposition_id,
        details=(
            f"Approved disposition {disposition_id} "
            f"({disp.disposition_type}) for evidence {disp.evidence.evidence_number}"
        )
    )
    db.session.add(log)
    db.session.commit()

    flash("Disposition approved and recorded.", "success")
    return redirect(url_for("dispositions_hub"))


@app.route("/dispositions/<int:disposition_id>/reject", methods=["POST"])
@login_required
@roles_required("Admin")
def reject_disposition(disposition_id):
    disp = db.get_or_404(EvidenceDisposition, disposition_id)

    if disp.status != "Pending":
        flash("This disposition is no longer pending.", "warning")
        return redirect(url_for("dispositions_hub"))

    reason = request.form.get("reason", "").strip()
    disp.status = "Rejected"
    disp.approved_by = session["user_id"]
    disp.completed_at = current_time()

    _set_audit_user()
    log = AuditLog(
        user_id=session["user_id"],
        action="REJECT_DISPOSITION",
        table_name="evidence_dispositions",
        record_id=disposition_id,
        details=f"Rejected disposition {disposition_id}. Reason: {reason or 'Not stated'}"
    )
    db.session.add(log)
    db.session.commit()

    flash("Disposition request rejected.", "warning")
    return redirect(url_for("dispositions_hub"))


# ==============================================================================
# Audit Logs (Admin + Auditor only)
# ==============================================================================

@app.route("/audit-logs")
@login_required
@roles_required("Admin", "Auditor")
def audit_logs():
    page         = request.args.get("page", 1, type=int)
    per_page     = 50
    table_filter = request.args.get("table")
    action_filter = request.args.get("action")

    query = AuditLog.query.order_by(AuditLog.timestamp.desc())
    if table_filter:
        query = query.filter_by(table_name=table_filter)
    if action_filter:
        query = query.filter_by(action=action_filter)

    total  = query.count()
    logs   = query.offset((page - 1) * per_page).limit(per_page).all()
    pages  = max(1, (total + per_page - 1) // per_page)

    # Distinct table names and actions for filter dropdowns
    tables  = [r[0] for r in db.session.execute(
        db.text("SELECT DISTINCT table_name FROM audit_logs WHERE table_name IS NOT NULL ORDER BY 1")
    ).fetchall()]
    actions = [r[0] for r in db.session.execute(
        db.text("SELECT DISTINCT action FROM audit_logs ORDER BY 1")
    ).fetchall()]

    return render_template(
        "audit_logs.html",
        logs=logs,
        total=total,
        page=page,
        pages=pages,
        per_page=per_page,
        selected_table=table_filter,
        selected_action=action_filter,
        tables=tables,
        actions=actions,
    )


# ==============================================================================
# Application Entry Point
# ==============================================================================

if __name__ == "__main__":
    app.run(debug=True, port=5000)
