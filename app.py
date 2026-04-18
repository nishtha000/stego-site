from __future__ import annotations

import mimetypes
import sqlite3
import uuid
from pathlib import Path
from typing import Optional

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from stego import StegoConfig, embed_message, estimate_required_carrier_bits, extract_message

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
POST_DIR = BASE_DIR / "posts"
DB_PATH = BASE_DIR / "stego_site.db"

ALLOWED_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "bmp", "webp",
    "txt", "pdf", "doc", "docx",
    "mp3", "wav", "mp4", "mov", "avi", "ogg"
}
DISPLAY_IMAGE_EXTS = {"png", "jpg", "jpeg", "gif", "bmp", "webp"}


def ensure_directories() -> None:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    POST_DIR.mkdir(parents=True, exist_ok=True)


ensure_directories()

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-before-submitting"
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)
app.config["POST_FOLDER"] = str(POST_DIR)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB


# ---------- Database ----------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn



def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                title TEXT NOT NULL,
                carrier_original_name TEXT NOT NULL,
                stored_filename TEXT NOT NULL,
                message_original_name TEXT NOT NULL,
                start_bit INTEGER NOT NULL,
                period INTEGER NOT NULL,
                mode TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


init_db()


# ---------- Helpers ----------
def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS



def extension_of(filename: str) -> str:
    if "." not in filename:
        return ""
    return "." + filename.rsplit(".", 1)[1].lower()



def current_user() -> Optional[str]:
    return session.get("username")



def require_login():
    if not current_user():
        flash("Please log in first.")
        return redirect(url_for("login"))
    return None



def parse_positive_int(value: str, field_name: str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field_name} must be an integer.")
    if parsed < 0:
        raise ValueError(f"{field_name} must be non-negative.")
    return parsed



def get_post_or_404(post_id: int):
    with get_db() as conn:
        post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        abort(404)
    return post



def post_path(stored_filename: str) -> Path:
    return POST_DIR / stored_filename



def recovered_path(filename: str) -> Path:
    return UPLOAD_DIR / filename



def send_existing_file(path: Path, as_attachment: bool):
    if not path.exists() or not path.is_file():
        abort(404, description=f"File not found on server: {path.name}")
    guessed_mimetype, _ = mimetypes.guess_type(str(path))
    return send_file(
        path,
        mimetype=guessed_mimetype,
        as_attachment=as_attachment,
        download_name=path.name,
        conditional=True,
    )


# ---------- Routes ----------
@app.route("/")
def index():
    with get_db() as conn:
        posts = conn.execute("SELECT * FROM posts ORDER BY created_at DESC, id DESC").fetchall()
    return render_template("index.html", posts=posts, user=current_user())


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("register"))

        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                conn.commit()
            flash("Registration successful. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists.")
            return redirect(url_for("register"))

    return render_template("register.html", user=current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with get_db() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session["username"] = username
            flash("Logged in successfully.")
            return redirect(url_for("index"))

        flash("Invalid username or password.")
        return redirect(url_for("login"))

    return render_template("login.html", user=current_user())


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.")
    return redirect(url_for("index"))


@app.route("/submit", methods=["GET", "POST"])
def submit():
    redirect_resp = require_login()
    if redirect_resp:
        return redirect_resp

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        mode = request.form.get("mode", "").strip()
        carrier_file = request.files.get("carrier_file")
        secret_file = request.files.get("secret_file")

        try:
            start_bit = parse_positive_int(request.form.get("start_bit", ""), "Start bit")
            period = parse_positive_int(request.form.get("period", ""), "Period")
        except ValueError as exc:
            flash(str(exc))
            return redirect(url_for("submit"))

        if period == 0:
            flash("Period must be greater than 0.")
            return redirect(url_for("submit"))
        if mode not in {"lsb", "msb"}:
            flash("Invalid embedding mode.")
            return redirect(url_for("submit"))
        if not title:
            flash("Title is required.")
            return redirect(url_for("submit"))
        if not carrier_file or not carrier_file.filename:
            flash("Carrier file is required.")
            return redirect(url_for("submit"))
        if not secret_file or not secret_file.filename:
            flash("Secret message file is required.")
            return redirect(url_for("submit"))
        if not allowed_file(carrier_file.filename) or not allowed_file(secret_file.filename):
            flash("Unsupported file extension.")
            return redirect(url_for("submit"))

        carrier_name = secure_filename(carrier_file.filename)
        secret_name = secure_filename(secret_file.filename)
        if not carrier_name or not secret_name:
            flash("Invalid file name.")
            return redirect(url_for("submit"))

        carrier_bytes = carrier_file.read()
        secret_bytes = secret_file.read()
        if not carrier_bytes:
            flash("Carrier file is empty.")
            return redirect(url_for("submit"))
        if not secret_bytes:
            flash("Secret message file is empty.")
            return redirect(url_for("submit"))

        secret_ext = extension_of(secret_name)

        try:
            stego_bytes = embed_message(
                carrier_bytes,
                secret_bytes,
                secret_ext,
                StegoConfig(start_bit=start_bit, period=period, mode=mode),
            )
        except Exception as exc:
            required_bits = estimate_required_carrier_bits(secret_bytes, secret_ext)
            flash(f"Embedding failed: {exc}")
            flash(f"Approximate required embedded bits: {required_bits}")
            return redirect(url_for("submit"))

        stored_filename = f"{uuid.uuid4().hex}_{carrier_name}"
        saved_path = post_path(stored_filename)
        saved_path.write_bytes(stego_bytes)

        if not saved_path.exists() or saved_path.stat().st_size == 0:
            flash("Failed to save the generated stego file on the server.")
            return redirect(url_for("submit"))

        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO posts (
                    username, title, carrier_original_name, stored_filename,
                    message_original_name, start_bit, period, mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    current_user(),
                    title,
                    carrier_name,
                    stored_filename,
                    secret_name,
                    start_bit,
                    period,
                    mode,
                ),
            )
            conn.commit()

        flash("Stego file created and posted successfully.")
        return redirect(url_for("index"))

    return render_template("submit.html", user=current_user())


@app.route("/post/<int:post_id>")
def post_detail(post_id: int):
    post = get_post_or_404(post_id)
    file_ext = extension_of(post["stored_filename"]).lstrip(".")
    exists_on_disk = post_path(post["stored_filename"]).exists()
    return render_template(
        "post_detail.html",
        post=post,
        file_ext=file_ext,
        user=current_user(),
        display_image_exts=DISPLAY_IMAGE_EXTS,
        exists_on_disk=exists_on_disk,
    )


@app.route("/files/<path:filename>")
def serve_posted_file(filename: str):
    safe_name = Path(filename).name
    return send_existing_file(post_path(safe_name), as_attachment=False)


@app.route("/download/<path:filename>")
def download_posted_file(filename: str):
    safe_name = Path(filename).name
    return send_existing_file(post_path(safe_name), as_attachment=True)


@app.route("/extract/<int:post_id>", methods=["GET", "POST"])
def extract_view(post_id: int):
    redirect_resp = require_login()
    if redirect_resp:
        return redirect_resp

    post = get_post_or_404(post_id)
    stego_path = post_path(post["stored_filename"])
    if not stego_path.exists():
        flash("The posted stego file is missing from the server.")
        return redirect(url_for("post_detail", post_id=post_id))

    recovered = None
    if request.method == "POST":
        mode = request.form.get("mode", "").strip()
        try:
            start_bit = parse_positive_int(request.form.get("start_bit", ""), "Start bit")
            period = parse_positive_int(request.form.get("period", ""), "Period")
        except ValueError as exc:
            flash(str(exc))
            return redirect(url_for("extract_view", post_id=post_id))

        if period == 0:
            flash("Period must be greater than 0.")
            return redirect(url_for("extract_view", post_id=post_id))
        if mode not in {"lsb", "msb"}:
            flash("Invalid extraction mode.")
            return redirect(url_for("extract_view", post_id=post_id))

        stego_bytes = stego_path.read_bytes()
        try:
            msg_bytes, ext = extract_message(
                stego_bytes,
                StegoConfig(start_bit=start_bit, period=period, mode=mode),
            )
            recovered_filename = f"recovered_{uuid.uuid4().hex}{ext or '.bin'}"
            out_path = recovered_path(recovered_filename)
            out_path.write_bytes(msg_bytes)
            recovered = {"filename": recovered_filename, "size": len(msg_bytes)}
            flash("Message extracted successfully.")
        except Exception as exc:
            flash(f"Extraction failed: {exc}")

    return render_template("extract.html", post=post, recovered=recovered, user=current_user())


@app.route("/recovered/<path:filename>")
def download_recovered(filename: str):
    safe_name = Path(filename).name
    return send_existing_file(recovered_path(safe_name), as_attachment=True)


@app.route("/debug/paths")
def debug_paths():
    post_files = sorted(p.name for p in POST_DIR.iterdir() if p.is_file())
    recovered_files = sorted(p.name for p in UPLOAD_DIR.iterdir() if p.is_file())
    return {
        "base_dir": str(BASE_DIR),
        "post_dir": str(POST_DIR),
        "upload_dir": str(UPLOAD_DIR),
        "post_file_count": len(post_files),
        "recovered_file_count": len(recovered_files),
        "post_files": post_files[:50],
        "recovered_files": recovered_files[:50],
    }


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
