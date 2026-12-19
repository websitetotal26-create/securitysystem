import base64
import hashlib
import hmac
import logging
import re
import secrets
import smtplib
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote, urlsplit

from cryptography.fernet import Fernet, InvalidToken
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    send_file,
    url_for,
)
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.security import check_password_hash, generate_password_hash
from config import Config
from extensions import configure_database, csrf, db_session, login_manager
from models import (
    FileOrganization,
    FileShare,
    RecycledFile,
    SecurityEvent,
    StoredFile,
    User,
    UserSecurity,
    UserSecurityThrottle,
    VaultFolder,
)
from storage import LocalStorage, SupabaseStorage

logger = logging.getLogger(__name__)
MIN_PASSWORD_LENGTH = 12
TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
MAX_TOTP_ATTEMPTS = 5


def generate_totp_code(secret, timestamp=None):
    """Generate the current RFC 6238 TOTP code for a base32 secret."""
    timestamp = time.time() if timestamp is None else timestamp
    padding = "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret + padding, casefold=True)
    counter = int(timestamp // TOTP_PERIOD_SECONDS)
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return str(value % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp_code(secret, submitted_code):
    if not isinstance(submitted_code, str) or not re.fullmatch(r"\d{6}", submitted_code):
        return False
    current_time = time.time()
    return any(
        hmac.compare_digest(generate_totp_code(secret, current_time + drift * TOTP_PERIOD_SECONDS), submitted_code)
        for drift in (-1, 0, 1)
    )


def utc_datetime(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def share_token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_app(test_config=None, storage_client=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    app.config["PUBLIC_BASE_URL"] = (
        app.config.get("PUBLIC_BASE_URL") or ""
    ).strip().rstrip("/")
    if app.config["PUBLIC_BASE_URL"]:
        public_base = urlsplit(app.config["PUBLIC_BASE_URL"])
        if (
            public_base.scheme not in {"http", "https"}
            or not public_base.netloc
            or public_base.username
            or public_base.password
            or public_base.path
            or public_base.query
            or public_base.fragment
        ):
            raise RuntimeError(
                "PUBLIC_BASE_URL must be an absolute HTTP(S) origin without a path."
            )
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("Set FLASK_SECRET_KEY in the environment before starting Airspace.")
    if not app.config.get("DATA_ENCRYPTION_KEY"):
        raise RuntimeError("Set DATA_ENCRYPTION_KEY in the environment before starting Airspace.")
    try:
        Fernet(app.config["DATA_ENCRYPTION_KEY"].encode())
    except (TypeError, ValueError) as exc:
        raise RuntimeError("DATA_ENCRYPTION_KEY must be a valid Fernet key.") from exc

    configure_database(app.config["SQLALCHEMY_DATABASE_URI"])
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "login"
    login_manager.login_message = "Sign in to access your vault."
    app.extensions["airspace_storage"] = storage_client

    def external_url(endpoint, **values):
        path = url_for(endpoint, **values)
        public_base_url = current_app.config.get("PUBLIC_BASE_URL")
        if public_base_url:
            return f"{public_base_url}{path}"
        return url_for(endpoint, _external=True, **values)

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; font-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )
        return response

    @app.teardown_appcontext
    def close_db_session(_error=None):
        db_session.remove()

    @app.get("/health")
    def health_check():
        try:
            db_session.execute(text("SELECT 1"))
        except SQLAlchemyError:
            logger.exception("Health check failed because the database is unavailable.")
            return jsonify(status="unavailable"), 503
        return jsonify(status="ok"), 200

    def storage():
        client = current_app.extensions.get("airspace_storage")
        if client is None:
            backend = current_app.config["STORAGE_BACKEND"]
            if backend == "local":
                path = Path(current_app.config["LOCAL_STORAGE_PATH"])
                if not path.is_absolute():
                    path = Path(current_app.instance_path) / path
                client = LocalStorage(path)
            elif backend == "supabase":
                client = SupabaseStorage(
                    current_app.config["SUPABASE_URL"],
                    current_app.config["SUPABASE_SERVICE_ROLE_KEY"],
                    current_app.config["SUPABASE_BUCKET"],
                )
            else:
                raise RuntimeError(f"Unsupported storage backend: {backend}")
            current_app.extensions["airspace_storage"] = client
        return client

    def data_cipher():
        return Fernet(current_app.config["DATA_ENCRYPTION_KEY"].encode())

    def file_cipher(user):
        try:
            key = data_cipher().decrypt(user.wrapped_key.encode())
            return Fernet(key)
        except (InvalidToken, ValueError) as exc:
            logger.exception("Could not unwrap encryption key for user %s", user.id)
            raise RuntimeError("The vault encryption key is unavailable.") from exc

    def deliver_email(message, purpose):
        required = ("SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM")
        if not all(current_app.config.get(key) for key in required):
            logger.warning("%s email was not sent because SMTP settings are incomplete.", purpose)
            return False
        try:
            if current_app.config["SMTP_USE_TLS"]:
                with smtplib.SMTP(
                    current_app.config["SMTP_HOST"], current_app.config["SMTP_PORT"], timeout=15
                ) as server:
                    server.starttls(context=ssl.create_default_context())
                    server.login(
                        current_app.config["SMTP_USERNAME"],
                        current_app.config["SMTP_PASSWORD"],
                    )
                    server.send_message(message)
            else:
                with smtplib.SMTP_SSL(
                    current_app.config["SMTP_HOST"],
                    current_app.config["SMTP_PORT"],
                    context=ssl.create_default_context(),
                    timeout=15,
                ) as server:
                    server.login(
                        current_app.config["SMTP_USERNAME"],
                        current_app.config["SMTP_PASSWORD"],
                    )
                    server.send_message(message)
            return True
        except (OSError, smtplib.SMTPException):
            logger.exception("Unable to send %s email.", purpose)
            return False

    def send_reset_email(user):
        user.reset_nonce = secrets.token_urlsafe(32)
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not prepare password reset for user %s.", user.id)
            return False
        token = URLSafeTimedSerializer(current_app.config["SECRET_KEY"]).dumps(
            {"email": user.email, "nonce": user.reset_nonce},
            salt="airspace-password-reset",
        )
        reset_url = external_url("reset_password", token=token)
        message = EmailMessage()
        message["Subject"] = "Reset your Airspace password"
        message["From"] = current_app.config["SMTP_FROM"]
        message["To"] = user.email
        message.set_content(
            "A password reset was requested for your Airspace account.\n\n"
            f"Use this link within 30 minutes: {reset_url}\n\n"
            "If you did not request this, you can ignore this email."
        )
        return deliver_email(message, "password reset")

    def log_security_event(user, action, send_alert=False):
        db_session.add(
            SecurityEvent(
                user_id=user.id,
                action=action,
                ip_address=(request.remote_addr or "")[:45] or None,
                user_agent=(request.user_agent.string or "")[:255] or None,
            )
        )
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not record security event %s for user %s.", action, user.id)
            return False
        if send_alert:
            message = EmailMessage()
            message["Subject"] = "New sign-in to your Airspace account"
            message["From"] = current_app.config.get("SMTP_FROM") or "Airspace security"
            message["To"] = user.email
            message.set_content(
                "Your Airspace account was signed in successfully.\n\n"
                f"Time (UTC): {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}\n"
                f"IP address: {request.remote_addr or 'unavailable'}\n\n"
                "If this was not you, change your password and review your security activity."
            )
            deliver_email(message, "login alert")
        return True

    def purge_expired_recycled_files(owner_id):
        cutoff = datetime.now(timezone.utc) - timedelta(days=current_app.config["RECYCLE_BIN_DAYS"])
        expired = db_session.scalars(
            select(RecycledFile).where(
                RecycledFile.owner_id == owner_id,
                RecycledFile.deleted_at < cutoff,
            )
        ).all()
        failures = 0
        for item in expired:
            try:
                storage().delete(item.storage_path)
                db_session.delete(item)
                db_session.commit()
            except Exception:
                db_session.rollback()
                logger.exception("Could not permanently purge recycled file %s.", item.id)
                failures += 1
        return failures

    def recycled_file(file_id):
        item = db_session.get(RecycledFile, file_id)
        if not item or item.owner_id != current_user.id:
            abort(404)
        return item

    def valid_share(token):
        if not token or len(token) > 256:
            abort(404)
        share = db_session.scalar(
            select(FileShare).where(FileShare.token_hash == share_token_hash(token))
        )
        if not share or utc_datetime(share.expires_at) <= datetime.now(timezone.utc):
            abort(404)
        now = datetime.now(timezone.utc)
        if share.locked_until and utc_datetime(share.locked_until) > now:
            return share, None, True
        record = db_session.get(StoredFile, share.file_id)
        if not record or record.owner_id != share.owner_id:
            abort(404)
        return share, record, False

    def share_is_unlocked(share):
        return session.get(f"unlocked_share_{share.id}") == share.expires_at.isoformat()

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db_session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    @app.errorhandler(413)
    def too_large(_error):
        flash("That file exceeds the upload limit. Choose a smaller file and try again.", "error")
        return redirect(url_for("dashboard")), 303

    @app.route("/")
    def index():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        return render_template("landing.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if len(email) > 254 or "@" not in email:
                flash("Enter a valid email address.", "error")
            elif len(password) < MIN_PASSWORD_LENGTH:
                flash(f"Use a password with at least {MIN_PASSWORD_LENGTH} characters.", "error")
            else:
                user = User(
                    email=email,
                    password_hash=generate_password_hash(password),
                    wrapped_key=data_cipher().encrypt(Fernet.generate_key()).decode(),
                )
                db_session.add(user)
                try:
                    db_session.commit()
                except IntegrityError:
                    db_session.rollback()
                    flash("An account with that email already exists.", "error")
                except SQLAlchemyError:
                    db_session.rollback()
                    logger.exception("Account registration failed.")
                    flash("We could not create your account. Please try again.", "error")
                else:
                    login_user(user)
                    log_security_event(user, "account_created")
                    flash("Your private vault is ready.", "success")
                    return redirect(url_for("dashboard"))
        return render_template("auth.html", mode="register")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = db_session.scalar(select(User).where(User.email == email))
            if not user or not check_password_hash(user.password_hash, password):
                if user:
                    log_security_event(user, "sign_in_failed")
                flash("Email or password is incorrect.", "error")
            else:
                security = db_session.get(UserSecurity, user.id)
                if security and security.totp_enabled:
                    session["pending_2fa_user_id"] = user.id
                    session["pending_2fa_remember"] = request.form.get("remember") == "on"
                    return redirect(url_for("two_factor_challenge"))
                login_user(user, remember=request.form.get("remember") == "on")
                log_security_event(user, "sign_in", send_alert=True)
                return redirect(url_for("dashboard"))
        return render_template("auth.html", mode="login")

    @app.route("/two-factor", methods=["GET", "POST"])
    def two_factor_challenge():
        user_id = session.get("pending_2fa_user_id")
        if not isinstance(user_id, int):
            flash("Sign in with your password before entering your authenticator code.", "error")
            return redirect(url_for("login"))
        user = db_session.get(User, user_id)
        security = db_session.get(UserSecurity, user_id)
        if not user or not security or not security.totp_enabled or not security.totp_secret:
            session.pop("pending_2fa_user_id", None)
            session.pop("pending_2fa_remember", None)
            flash("Two-factor sign-in could not be started. Please sign in again.", "error")
            return redirect(url_for("login"))
        throttle = db_session.get(UserSecurityThrottle, user.id)
        now = datetime.now(timezone.utc)
        locked_until = throttle.locked_until if throttle else None
        if locked_until and locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until and locked_until > now:
            session.pop("pending_2fa_user_id", None)
            session.pop("pending_2fa_remember", None)
            flash("Two-factor verification is temporarily locked. Try again later.", "error")
            return redirect(url_for("login"))
        if throttle and throttle.locked_until:
            throttle.failed_attempts = 0
            throttle.locked_until = None
            try:
                db_session.commit()
            except SQLAlchemyError:
                db_session.rollback()
                logger.exception("Could not reset expired two-factor lock for user %s.", user.id)
                flash("Two-factor verification is temporarily unavailable. Please try again.", "error")
                return redirect(url_for("login"))
        if request.method == "POST":
            secret = data_cipher().decrypt(security.totp_secret.encode()).decode()
            if verify_totp_code(secret, request.form.get("code", "").replace(" ", "")):
                remember = session.pop("pending_2fa_remember", False)
                session.pop("pending_2fa_user_id", None)
                if throttle:
                    throttle.failed_attempts = 0
                    throttle.locked_until = None
                    try:
                        db_session.commit()
                    except SQLAlchemyError:
                        db_session.rollback()
                        logger.exception("Could not reset two-factor attempts for user %s.", user.id)
                        flash("Two-factor verification is temporarily unavailable. Please try again.", "error")
                        return redirect(url_for("login"))
                login_user(user, remember=remember)
                log_security_event(user, "sign_in", send_alert=True)
                return redirect(url_for("dashboard"))
            if not throttle:
                throttle = UserSecurityThrottle(user_id=user.id, failed_attempts=0)
                db_session.add(throttle)
            throttle.failed_attempts += 1
            if throttle.failed_attempts >= MAX_TOTP_ATTEMPTS:
                throttle.locked_until = now + timedelta(minutes=15)
            try:
                db_session.commit()
            except SQLAlchemyError:
                db_session.rollback()
                logger.exception("Could not record two-factor failure for user %s.", user.id)
                flash("Two-factor verification is temporarily unavailable. Please try again.", "error")
                return redirect(url_for("login"))
            log_security_event(user, "two_factor_failed")
            if throttle.failed_attempts >= MAX_TOTP_ATTEMPTS:
                session.pop("pending_2fa_user_id", None)
                session.pop("pending_2fa_remember", None)
                flash("Too many incorrect codes. Two-factor verification is locked for 15 minutes.", "error")
                return redirect(url_for("login"))
            flash("That authenticator code is not valid. Try again.", "error")
        return render_template("two_factor.html")

    @app.route("/security", methods=["GET"])
    @login_required
    def security_settings():
        security = db_session.get(UserSecurity, current_user.id)
        events = db_session.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.user_id == current_user.id)
            .order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc())
            .limit(50)
        ).all()
        setup_secret = None
        provisioning_uri = None
        if security and security.totp_secret and not security.totp_enabled:
            setup_secret = data_cipher().decrypt(security.totp_secret.encode()).decode()
            label = quote(f"Airspace:{current_user.email}", safe="")
            provisioning_uri = (
                f"otpauth://totp/{label}?secret={setup_secret}&issuer=Airspace"
                "&algorithm=SHA1&digits=6&period=30"
            )
        return render_template(
            "security.html",
            security=security,
            setup_secret=setup_secret,
            provisioning_uri=provisioning_uri,
            events=events,
        )

    @app.post("/security/two-factor/setup")
    @login_required
    def setup_two_factor():
        security = db_session.get(UserSecurity, current_user.id)
        if security and security.totp_enabled:
            flash("Two-factor authentication is already enabled.", "error")
            return redirect(url_for("security_settings"))
        secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        if not security:
            security = UserSecurity(user_id=current_user.id)
            db_session.add(security)
        security.totp_secret = data_cipher().encrypt(secret.encode()).decode()
        security.totp_enabled = False
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not start two-factor setup for user %s.", current_user.id)
            flash("Two-factor setup could not be started. Please try again.", "error")
        else:
            flash("Add the secret to your authenticator app, then confirm a current code.", "success")
        return redirect(url_for("security_settings"))

    @app.post("/security/two-factor/enable")
    @login_required
    def enable_two_factor():
        security = db_session.get(UserSecurity, current_user.id)
        if not security or not security.totp_secret or security.totp_enabled:
            flash("Start two-factor setup before confirming a code.", "error")
            return redirect(url_for("security_settings"))
        secret = data_cipher().decrypt(security.totp_secret.encode()).decode()
        if not verify_totp_code(secret, request.form.get("code", "").replace(" ", "")):
            flash("That authenticator code is not valid. Try again.", "error")
            return redirect(url_for("security_settings"))
        security.totp_enabled = True
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not enable two-factor authentication for user %s.", current_user.id)
            flash("Two-factor authentication could not be enabled. Please try again.", "error")
        else:
            log_security_event(current_user, "two_factor_enabled")
            flash("Two-factor authentication is now enabled.", "success")
        return redirect(url_for("security_settings"))

    @app.post("/security/two-factor/disable")
    @login_required
    def disable_two_factor():
        security = db_session.get(UserSecurity, current_user.id)
        password = request.form.get("password", "")
        code = request.form.get("code", "").replace(" ", "")
        if (
            not security
            or not security.totp_enabled
            or not security.totp_secret
            or not check_password_hash(current_user.password_hash, password)
        ):
            flash("The password or authenticator code is incorrect.", "error")
            return redirect(url_for("security_settings"))
        secret = data_cipher().decrypt(security.totp_secret.encode()).decode()
        if not verify_totp_code(secret, code):
            flash("The password or authenticator code is incorrect.", "error")
            return redirect(url_for("security_settings"))
        security.totp_enabled = False
        security.totp_secret = None
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not disable two-factor authentication for user %s.", current_user.id)
            flash("Two-factor authentication could not be disabled. Please try again.", "error")
        else:
            log_security_event(current_user, "two_factor_disabled")
            flash("Two-factor authentication has been disabled.", "success")
        return redirect(url_for("security_settings"))

    @app.post("/logout")
    @login_required
    def logout():
        logout_user()
        flash("You have been securely signed out.", "success")
        return redirect(url_for("index"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            user = db_session.scalar(select(User).where(User.email == email))
            if user:
                send_reset_email(user)
            flash(
                "If an account exists for that address, password reset instructions will be sent.",
                "success",
            )
            return redirect(url_for("login"))
        return render_template("forgot_password.html")

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    def reset_password(token):
        serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
        try:
            payload = serializer.loads(token, salt="airspace-password-reset", max_age=1800)
        except (BadSignature, SignatureExpired):
            flash("This reset link is invalid or expired. Request a new one.", "error")
            return redirect(url_for("forgot_password"))
        if not isinstance(payload, dict) or not isinstance(payload.get("email"), str):
            flash("This reset link is invalid or expired. Request a new one.", "error")
            return redirect(url_for("forgot_password"))
        user = db_session.scalar(select(User).where(User.email == payload["email"]))
        nonce = payload.get("nonce")
        if (
            not user
            or not isinstance(nonce, str)
            or not user.reset_nonce
            or not secrets.compare_digest(user.reset_nonce, nonce)
        ):
            flash("This reset link is invalid or expired. Request a new one.", "error")
            return redirect(url_for("forgot_password"))
        if request.method == "POST":
            password = request.form.get("password", "")
            confirmation = request.form.get("confirm_password", "")
            if len(password) < MIN_PASSWORD_LENGTH:
                flash(f"Use a password with at least {MIN_PASSWORD_LENGTH} characters.", "error")
            elif password != confirmation:
                flash("The passwords do not match.", "error")
            else:
                user.password_hash = generate_password_hash(password)
                user.reset_nonce = None
                db_session.commit()
                log_security_event(user, "password_reset")
                flash("Your password has been updated. Please sign in.", "success")
                return redirect(url_for("login"))
        return render_template("reset_password.html")

    @app.get("/vault")
    @login_required
    def dashboard():
        purge_failures = purge_expired_recycled_files(current_user.id)
        if purge_failures:
            flash(
                f"{purge_failures} expired file{'s' if purge_failures != 1 else ''} "
                "could not be permanently removed. Please retry from the recycle bin.",
                "error",
            )
        folders = db_session.scalars(
            select(VaultFolder)
            .where(VaultFolder.owner_id == current_user.id)
            .order_by(VaultFolder.name.asc())
        ).all()
        search = request.args.get("q", "").strip()[:120]
        folder_filter = request.args.get("folder", "")
        sort = request.args.get("sort", "newest")
        order_options = {
            "newest": (StoredFile.created_at.desc(), StoredFile.id.desc()),
            "oldest": (StoredFile.created_at.asc(), StoredFile.id.asc()),
            "name": (StoredFile.original_name.asc(), StoredFile.id.asc()),
            "name_desc": (StoredFile.original_name.desc(), StoredFile.id.desc()),
            "size": (StoredFile.size_bytes.asc(), StoredFile.id.asc()),
            "size_desc": (StoredFile.size_bytes.desc(), StoredFile.id.desc()),
        }
        if sort not in order_options:
            sort = "newest"
        query = select(StoredFile).where(StoredFile.owner_id == current_user.id)
        if search:
            query = query.where(StoredFile.original_name.ilike(f"%{search}%"))
        if folder_filter == "unfiled":
            query = query.outerjoin(
                FileOrganization, FileOrganization.file_id == StoredFile.id
            ).where(FileOrganization.folder_id.is_(None))
        elif folder_filter:
            try:
                folder_id = int(folder_filter)
            except ValueError:
                folder_id = -1
            owned_folder = db_session.scalar(
                select(VaultFolder.id).where(
                    VaultFolder.id == folder_id,
                    VaultFolder.owner_id == current_user.id,
                )
            )
            if owned_folder:
                query = query.join(
                    FileOrganization, FileOrganization.file_id == StoredFile.id
                ).where(FileOrganization.folder_id == folder_id)
            else:
                folder_filter = ""
        files = db_session.scalars(query.order_by(*order_options[sort])).unique().all()
        folder_names = {}
        if files:
            folder_rows = db_session.execute(
                select(FileOrganization.file_id, VaultFolder.name)
                .join(VaultFolder, VaultFolder.id == FileOrganization.folder_id)
                .where(
                    FileOrganization.file_id.in_([item.id for item in files]),
                    VaultFolder.owner_id == current_user.id,
                )
            ).all()
            folder_names = {file_id: name for file_id, name in folder_rows}
        total_bytes = sum(item.size_bytes for item in files)
        return render_template(
            "dashboard.html",
            files=files,
            total_bytes=total_bytes,
            folders=folders,
            folder_names=folder_names,
            search=search,
            folder_filter=folder_filter,
            sort=sort,
            trash_count=db_session.scalar(
                select(func.count()).select_from(RecycledFile).where(
                    RecycledFile.owner_id == current_user.id
                )
            ),
        )

    @app.post("/folders")
    @login_required
    def create_folder():
        name = request.form.get("name", "").strip()
        if not name or len(name) > 80 or "/" in name or "\\" in name or any(
            ord(character) < 32 for character in name
        ):
            flash("Folder names must be 1–80 characters and cannot contain path separators.", "error")
            return redirect(url_for("dashboard"))
        db_session.add(VaultFolder(owner_id=current_user.id, name=name))
        try:
            db_session.commit()
        except IntegrityError:
            db_session.rollback()
            flash("A folder with that name already exists.", "error")
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not create folder for user %s.", current_user.id)
            flash("The folder could not be created. Please try again.", "error")
        else:
            flash(f'Folder "{name}" created.', "success")
        return redirect(url_for("dashboard"))

    @app.post("/folders/<int:folder_id>/delete")
    @login_required
    def delete_folder(folder_id):
        folder = db_session.scalar(
            select(VaultFolder).where(
                VaultFolder.id == folder_id,
                VaultFolder.owner_id == current_user.id,
            )
        )
        if not folder:
            abort(404)

        folder_name = folder.name
        try:
            db_session.execute(
                update(FileOrganization)
                .where(FileOrganization.folder_id == folder.id)
                .values(folder_id=None)
            )
            db_session.execute(
                update(RecycledFile)
                .where(RecycledFile.folder_id == folder.id)
                .values(folder_id=None)
            )
            db_session.delete(folder)
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception(
                "Could not delete folder %s for user %s.", folder_id, current_user.id
            )
            flash("The folder could not be deleted. Please try again.", "error")
        else:
            log_security_event(current_user, "folder_deleted")
            flash(
                f'Folder "{folder_name}" deleted. Its files are still in your vault as unfiled.',
                "success",
            )
        return redirect(url_for("dashboard"))

    @app.post("/files/<file_id>/folder")
    @login_required
    def move_file_to_folder(file_id):
        record = owned_file(file_id)
        folder_value = request.form.get("folder_id", "")
        folder_id = None
        if folder_value:
            try:
                folder_id = int(folder_value)
            except ValueError:
                abort(400)
            folder = db_session.scalar(
                select(VaultFolder).where(
                    VaultFolder.id == folder_id,
                    VaultFolder.owner_id == current_user.id,
                )
            )
            if not folder:
                abort(404)
        placement = db_session.get(FileOrganization, record.id)
        if not folder_id:
            if placement:
                db_session.delete(placement)
        elif placement:
            placement.folder_id = folder_id
        else:
            db_session.add(FileOrganization(file_id=record.id, folder_id=folder_id))
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not move file %s for user %s.", record.id, current_user.id)
            flash("The file could not be moved. Please try again.", "error")
        else:
            flash("File moved.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/recycle-bin")
    @login_required
    def recycle_bin():
        failures = purge_expired_recycled_files(current_user.id)
        if failures:
            flash(
                f"{failures} expired file{'s' if failures != 1 else ''} "
                "could not be permanently removed.",
                "error",
            )
        items = db_session.scalars(
            select(RecycledFile)
            .where(RecycledFile.owner_id == current_user.id)
            .order_by(RecycledFile.deleted_at.desc(), RecycledFile.id.desc())
        ).all()
        return render_template(
            "recycle_bin.html",
            items=items,
            retention_days=current_app.config["RECYCLE_BIN_DAYS"],
            timedelta=timedelta,
        )

    @app.post("/recycle-bin/<file_id>/restore")
    @login_required
    def restore_recycled_file(file_id):
        item = recycled_file(file_id)
        cutoff = datetime.now(timezone.utc) - timedelta(days=current_app.config["RECYCLE_BIN_DAYS"])
        if utc_datetime(item.deleted_at) < cutoff:
            flash("This file has expired from the recycle bin and cannot be restored.", "error")
            return redirect(url_for("recycle_bin"))
        restored = StoredFile(
            id=item.id,
            owner_id=item.owner_id,
            storage_path=item.storage_path,
            original_name=item.original_name,
            content_type=item.content_type,
            size_bytes=item.size_bytes,
            created_at=item.created_at,
        )
        db_session.add(restored)
        try:
            db_session.flush()
            folder = (
                db_session.scalar(
                    select(VaultFolder).where(
                        VaultFolder.id == item.folder_id,
                        VaultFolder.owner_id == current_user.id,
                    )
                )
                if item.folder_id
                else None
            )
            if folder:
                db_session.add(FileOrganization(file_id=item.id, folder_id=folder.id))
            db_session.delete(item)
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not restore recycled file %s.", item.id)
            flash("The file could not be restored. Please try again.", "error")
        else:
            log_security_event(current_user, "file_restored")
            flash("File restored to your vault.", "success")
        return redirect(url_for("recycle_bin"))

    @app.post("/recycle-bin/<file_id>/delete")
    @login_required
    def permanently_delete_recycled_file(file_id):
        item = recycled_file(file_id)
        try:
            storage().delete(item.storage_path)
            db_session.delete(item)
            db_session.commit()
        except Exception:
            db_session.rollback()
            logger.exception("Could not permanently delete recycled file %s.", item.id)
            flash("The file could not be permanently deleted. Please try again.", "error")
        else:
            log_security_event(current_user, "file_permanently_deleted")
            flash("File permanently deleted.", "success")
        return redirect(url_for("recycle_bin"))

    @app.post("/recycle-bin/empty")
    @login_required
    def empty_recycle_bin():
        items = db_session.scalars(
            select(RecycledFile).where(RecycledFile.owner_id == current_user.id)
        ).all()
        deleted_count = 0
        failed_count = 0
        for item in items:
            try:
                storage().delete(item.storage_path)
                db_session.delete(item)
                db_session.commit()
                deleted_count += 1
            except Exception:
                db_session.rollback()
                logger.exception("Could not empty recycled file %s.", item.id)
                failed_count += 1
        if deleted_count:
            log_security_event(current_user, "recycle_bin_emptied")
            flash(f"Permanently deleted {deleted_count} file{'s' if deleted_count != 1 else ''}.", "success")
        if failed_count:
            flash(f"{failed_count} file{'s' if failed_count != 1 else ''} could not be deleted.", "error")
        if not items:
            flash("The recycle bin is already empty.", "success")
        return redirect(url_for("recycle_bin"))

    @app.post("/files/upload")
    @login_required
    def upload_file():
        uploads = [
            item for item in request.files.getlist("files") + request.files.getlist("file")
            if item.filename
        ]
        if not uploads:
            flash("Choose a file to upload.", "error")
            return redirect(url_for("dashboard"))
        max_files = current_app.config["MAX_UPLOAD_FILES"]
        if len(uploads) > max_files:
            flash(f"Choose no more than {max_files} files at a time.", "error")
            return redirect(url_for("dashboard"))

        uploaded_count = 0
        failed_count = 0
        for uploaded in uploads:
            filename = re.sub(r"[\x00-\x1f\x7f]", "", uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1])
            filename = filename.strip()[:255] or "unnamed-file"
            plaintext = uploaded.read(current_app.config["MAX_FILE_SIZE"] + 1)
            if len(plaintext) > current_app.config["MAX_FILE_SIZE"]:
                failed_count += 1
                flash(f"{filename}: file exceeds the {current_app.config['MAX_UPLOAD_MB']} MB per-file limit.", "error")
                continue

            file_id = str(uuid.uuid4())
            path = f"{current_user.id}/{file_id}.enc"
            stored_in_cloud = False
            stage = "encryption"
            try:
                ciphertext = file_cipher(current_user).encrypt(plaintext)
                stage = "storage"
                storage().upload(path, ciphertext)
                stored_in_cloud = True
                stage = "database"
                record = StoredFile(
                    id=file_id,
                    owner_id=current_user.id,
                    storage_path=path,
                    original_name=filename,
                    content_type=(uploaded.mimetype or "application/octet-stream")[:255],
                    size_bytes=len(plaintext),
                )
                db_session.add(record)
                db_session.commit()
            except Exception:
                db_session.rollback()
                logger.exception(
                    "File upload failed during %s for user %s.",
                    stage,
                    current_user.id,
                )
                if stored_in_cloud:
                    try:
                        storage().delete(path)
                    except Exception:
                        logger.exception("Could not clean up an incomplete cloud upload.")
                failed_count += 1
                if stage == "encryption":
                    reason = "The file could not be encrypted. Check the vault encryption key."
                elif stage == "storage":
                    reason = (
                        "The file could not be saved to cloud storage."
                        if current_app.config["STORAGE_BACKEND"] == "supabase"
                        else "The file could not be saved to local storage. Check disk space and folder access."
                    )
                else:
                    reason = "The file was not added to your vault list. Please try again."
                flash(f"{filename}: {reason}", "error")
            else:
                uploaded_count += 1
                log_security_event(current_user, "file_uploaded")

        if uploaded_count:
            flash(f"{uploaded_count} file{'s' if uploaded_count != 1 else ''} encrypted and uploaded securely.", "success")
        if failed_count and uploaded_count:
            flash(f"{failed_count} file{'s' if failed_count != 1 else ''} could not be uploaded.", "error")
        return redirect(url_for("dashboard"))

    def owned_file(file_id):
        record = db_session.get(StoredFile, file_id)
        if not record or record.owner_id != current_user.id:
            abort(404)
        return record

    @app.get("/files/<file_id>/download")
    @login_required
    def download_file(file_id):
        record = owned_file(file_id)
        try:
            ciphertext = storage().download(record.storage_path)
            plaintext = file_cipher(current_user).decrypt(ciphertext)
        except InvalidToken:
            logger.exception("Stored file failed integrity verification: %s", record.id)
            flash("This file could not be verified and was not downloaded.", "error")
            return redirect(url_for("dashboard"))
        except Exception:
            logger.exception("File download failed for file %s.", record.id)
            flash("The file could not be downloaded. Please try again.", "error")
            return redirect(url_for("dashboard"))
        import io

        return send_file(
            io.BytesIO(plaintext),
            as_attachment=True,
            download_name=record.original_name,
            mimetype="application/octet-stream",
        )

    @app.post("/files/<file_id>/delete")
    @login_required
    def delete_file(file_id):
        record = owned_file(file_id)
        placement = db_session.get(FileOrganization, record.id)
        recycled = RecycledFile(
            id=record.id,
            owner_id=record.owner_id,
            storage_path=record.storage_path,
            original_name=record.original_name,
            content_type=record.content_type,
            size_bytes=record.size_bytes,
            created_at=record.created_at,
            deleted_at=datetime.now(timezone.utc),
            folder_id=placement.folder_id if placement else None,
        )
        try:
            db_session.add(recycled)
            db_session.execute(delete(FileShare).where(FileShare.file_id == record.id))
            if placement:
                db_session.delete(placement)
            db_session.delete(record)
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not move file %s to the recycle bin.", record.id)
            flash("The file could not be moved to the recycle bin. Please try again.", "error")
        else:
            log_security_event(current_user, "file_recycled")
            flash(
                f"File moved to the recycle bin. It will be permanently deleted after "
                f"{current_app.config['RECYCLE_BIN_DAYS']} days.",
                "success",
            )
        return redirect(url_for("dashboard"))

    @app.get("/shares")
    @login_required
    def manage_shares():
        shares = db_session.execute(
            select(FileShare, StoredFile.original_name)
            .join(StoredFile, StoredFile.id == FileShare.file_id)
            .where(FileShare.owner_id == current_user.id)
            .order_by(FileShare.created_at.desc())
        ).all()
        return render_template("shares.html", shares=shares)

    @app.post("/files/<file_id>/share")
    @login_required
    def create_file_share(file_id):
        record = owned_file(file_id)
        password = request.form.get("share_password", "")
        if len(password) < 8 or len(password) > 128:
            flash("Use a share password between 8 and 128 characters.", "error")
            return redirect(url_for("dashboard"))
        token = secrets.token_urlsafe(32)
        share = FileShare(
            id=str(uuid.uuid4()),
            token_hash=share_token_hash(token),
            file_id=record.id,
            owner_id=current_user.id,
            password_hash=generate_password_hash(password),
            expires_at=datetime.now(timezone.utc)
            + timedelta(hours=current_app.config["SHARE_EXPIRY_HOURS"]),
        )
        db_session.add(share)
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not create share for file %s.", record.id)
            flash("The share link could not be created. Please try again.", "error")
            return redirect(url_for("dashboard"))
        log_security_event(current_user, "share_created")
        return render_template(
            "shares.html",
            shares=db_session.execute(
                select(FileShare, StoredFile.original_name)
                .join(StoredFile, StoredFile.id == FileShare.file_id)
                .where(FileShare.owner_id == current_user.id)
                .order_by(FileShare.created_at.desc())
            ).all(),
            new_share_url=external_url("open_shared_file", token=token),
            public_base_url_configured=bool(current_app.config.get("PUBLIC_BASE_URL")),
        )

    @app.post("/shares/<share_id>/revoke")
    @login_required
    def revoke_file_share(share_id):
        share = db_session.get(FileShare, share_id)
        if not share or share.owner_id != current_user.id:
            abort(404)
        db_session.delete(share)
        try:
            db_session.commit()
        except SQLAlchemyError:
            db_session.rollback()
            logger.exception("Could not revoke share %s.", share_id)
            flash("The share link could not be revoked. Please try again.", "error")
        else:
            log_security_event(current_user, "share_revoked")
            flash("Share link revoked.", "success")
        return redirect(url_for("manage_shares"))

    @app.route("/s/<token>", methods=["GET", "POST"])
    def open_shared_file(token):
        share, record, is_locked = valid_share(token)
        if is_locked:
            return render_template("shared_file.html", share=share, locked=True), 423
        if request.method == "POST":
            password = request.form.get("password", "")
            if check_password_hash(share.password_hash, password):
                share.failed_attempts = 0
                share.locked_until = None
                try:
                    db_session.commit()
                except SQLAlchemyError:
                    db_session.rollback()
                    logger.exception("Could not validate share password for share %s.", share.id)
                    return render_template(
                        "shared_file.html", share=share, locked=False, error="The link is temporarily unavailable."
                    ), 503
                session[f"unlocked_share_{share.id}"] = share.expires_at.isoformat()
                return redirect(url_for("open_shared_file", token=token))
            share.failed_attempts += 1
            if share.failed_attempts >= current_app.config["SHARE_MAX_FAILED_ATTEMPTS"]:
                share.locked_until = datetime.now(timezone.utc) + timedelta(
                    minutes=current_app.config["SHARE_LOCK_MINUTES"]
                )
            try:
                db_session.commit()
            except SQLAlchemyError:
                db_session.rollback()
                logger.exception("Could not record failed share password attempt for share %s.", share.id)
                return render_template(
                    "shared_file.html", share=share, locked=False, error="The link is temporarily unavailable."
                ), 503
            is_locked = (
                share.locked_until is not None
                and utc_datetime(share.locked_until) > datetime.now(timezone.utc)
            )
            return render_template(
                "shared_file.html",
                share=share,
                record=record,
                locked=is_locked,
                error=(
                    "This link is locked for 15 minutes after too many incorrect passwords."
                    if is_locked
                    else "That password is incorrect."
                ),
            ), 423 if is_locked else 401
        return render_template(
            "shared_file.html",
            share=share,
            record=record,
            locked=False,
            unlocked=share_is_unlocked(share),
            token=token,
        )

    @app.get("/s/<token>/download")
    def download_shared_file(token):
        share, record, is_locked = valid_share(token)
        if is_locked:
            return render_template("shared_file.html", share=share, locked=True), 423
        if not share_is_unlocked(share):
            return redirect(url_for("open_shared_file", token=token))
        try:
            ciphertext = storage().download(record.storage_path)
            plaintext = file_cipher(db_session.get(User, share.owner_id)).decrypt(ciphertext)
        except InvalidToken:
            logger.exception("Shared file failed integrity verification: %s", record.id)
            return "This file could not be verified.", 500
        except Exception:
            logger.exception("Shared file download failed for share %s.", share.id)
            return "The file could not be downloaded. Please try again.", 503
        log_security_event(db_session.get(User, share.owner_id), "shared_file_downloaded")
        import io

        response = send_file(
            io.BytesIO(plaintext),
            as_attachment=True,
            download_name=record.original_name,
            mimetype="application/octet-stream",
            max_age=0,
        )
        response.headers["Cache-Control"] = "no-store, private"
        return response

    return app

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=False)
