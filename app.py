"""TraceLoop - Digital Product Passport & Lifecycle Traceability System."""
import hashlib, io, os, sqlite3, sys, uuid
from datetime import datetime, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, Response, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-key")
# Vercel only allows writing to /tmp
DB = "/tmp/traceloop.db" if os.environ.get("VERCEL") else "traceloop.db"
GENESIS = "0" * 64

# Which lifecycle events each role may record
ROLE_EVENTS = {
    "manufacturer": ["Manufactured", "Quality Checked"],
    "distributor": ["Shipped", "Received at Warehouse"],
    "retailer": ["Received at Store", "Sold"],
    "consumer": ["Ownership Transferred", "Repaired"],
    "recycler": ["Collected for Recycling", "Dismantled", "Recycled"],
}
ROLE_EVENTS["admin"] = sorted({e for v in ROLE_EVENTS.values() for e in v})
STAGES = ["Manufactured", "Shipped", "Sold", "Repaired", "Recycled"]


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE,
        role TEXT, password_hash TEXT);
    CREATE TABLE IF NOT EXISTS products(
        id TEXT PRIMARY KEY, name TEXT, category TEXT, batch_no TEXT,
        materials TEXT, origin TEXT, carbon_kg REAL, recycled_pct REAL,
        repair_score INTEGER, recyclable INTEGER, certifications TEXT,
        manufacturer_id INTEGER, created_at TEXT);
    CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY, product_id TEXT, type TEXT, actor_id INTEGER,
        location TEXT, notes TEXT, timestamp TEXT, prev_hash TEXT, hash TEXT);
    """)
    conn.commit()
    conn.close()


# ---------- integrity layer (hash chain) ----------
def compute_hash(prev_hash, product_id, etype, actor_id, location, notes, ts):
    payload = "|".join([prev_hash, product_id, etype, str(actor_id), location, notes, ts])
    return hashlib.sha256(payload.encode()).hexdigest()


def add_event(product_id, etype, actor_id, location, notes):
    last = db().execute("SELECT hash FROM events WHERE product_id=? ORDER BY id DESC LIMIT 1",
                        (product_id,)).fetchone()
    prev = last["hash"] if last else GENESIS
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    h = compute_hash(prev, product_id, etype, actor_id, location, notes, ts)
    db().execute("INSERT INTO events(product_id,type,actor_id,location,notes,timestamp,prev_hash,hash)"
                 " VALUES(?,?,?,?,?,?,?,?)", (product_id, etype, actor_id, location, notes, ts, prev, h))
    db().commit()


def verify_chain(events):
    """Return (ok, index_of_first_broken_event or None)."""
    prev = GENESIS
    for i, e in enumerate(events):
        expected = compute_hash(prev, e["product_id"], e["type"], e["actor_id"],
                                e["location"], e["notes"], e["timestamp"])
        if e["prev_hash"] != prev or e["hash"] != expected:
            return False, i
        prev = e["hash"]
    return True, None


def circularity_score(p):
    """0-100: 40% recycled content, 30% repairability (1-10), 30% recyclable."""
    return round(0.4 * (p["recycled_pct"] or 0) + 0.3 * (p["repair_score"] or 0) * 10
                 + 0.3 * (100 if p["recyclable"] else 0))


# ---------- auth ----------
@app.before_request
def load_user():
    g.user = None
    if "uid" in session:
        g.user = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()


def login_required(roles=None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not g.user:
                return redirect(url_for("login"))
            if roles and g.user["role"] not in roles:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        if f["role"] not in ROLE_EVENTS or f["role"] == "admin":
            abort(400)
        try:
            db().execute("INSERT INTO users(name,email,role,password_hash) VALUES(?,?,?,?)",
                         (f["name"], f["email"].lower(), f["role"], generate_password_hash(f["password"])))
            db().commit()
        except sqlite3.IntegrityError:
            flash("That email is already registered. Log in instead.")
            return redirect(url_for("login"))
        flash("Account created. Log in to continue.")
        return redirect(url_for("login"))
    return render_template("register.html", roles=[r for r in ROLE_EVENTS if r != "admin"])


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE email=?", (request.form["email"].lower(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form["password"]):
            session["uid"] = u["id"]
            return redirect(url_for("dashboard"))
        flash("Email or password is incorrect.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ---------- pages ----------
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/dashboard")
@login_required()
def dashboard():
    rows = db().execute("SELECT * FROM products ORDER BY created_at DESC").fetchall()
    products, stage_counts = [], {s: 0 for s in STAGES}
    for p in rows:
        last = db().execute("SELECT type FROM events WHERE product_id=? ORDER BY id DESC LIMIT 1",
                            (p["id"],)).fetchone()
        stage = last["type"] if last else "Manufactured"
        for s in STAGES:                      # map detailed events onto the 5 headline stages
            if stage == s or (s == "Shipped" and stage == "Received at Warehouse") or \
               (s == "Sold" and stage in ("Received at Store", "Ownership Transferred")) or \
               (s == "Recycled" and stage in ("Collected for Recycling", "Dismantled")):
                stage_counts[s] += 1
                break
        products.append({**dict(p), "stage": stage, "score": circularity_score(p)})
    totals = {
        "count": len(products),
        "carbon": round(sum(p["carbon_kg"] or 0 for p in products), 1),
        "avg_score": round(sum(p["score"] for p in products) / len(products)) if products else 0,
    }
    return render_template("dashboard.html", products=products, stages=stage_counts, totals=totals)


@app.route("/product/new", methods=["GET", "POST"])
@login_required(roles=["manufacturer", "admin"])
def new_product():
    if request.method == "POST":
        f = request.form
        pid = "TL-" + uuid.uuid4().hex[:8].upper()
        db().execute("INSERT INTO products VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            pid, f["name"], f["category"], f["batch_no"], f["materials"], f["origin"],
            float(f["carbon_kg"] or 0), float(f["recycled_pct"] or 0), int(f["repair_score"] or 1),
            1 if f.get("recyclable") else 0, f["certifications"], g.user["id"],
            datetime.now(timezone.utc).strftime("%Y-%m-%d")))
        db().commit()
        add_event(pid, "Manufactured", g.user["id"], f["origin"], "Passport created")
        return redirect(url_for("passport", pid=pid))
    return render_template("new_product.html")


@app.route("/p/<pid>")
def passport(pid):
    p = db().execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone() or abort(404)
    events = db().execute("""SELECT e.*, u.name AS actor, u.role AS actor_role FROM events e
                             LEFT JOIN users u ON u.id=e.actor_id WHERE product_id=? ORDER BY e.id""",
                          (pid,)).fetchall()
    ok, broken = verify_chain(events)
    allowed = ROLE_EVENTS.get(g.user["role"], []) if g.user else []
    return render_template("passport.html", p=p, events=events, ok=ok, broken=broken,
                           score=circularity_score(p), allowed=allowed,
                           link=request.url_root.rstrip("/") + url_for("passport", pid=pid))


@app.route("/p/<pid>/event", methods=["POST"])
@login_required()
def record_event(pid):
    db().execute("SELECT 1 FROM products WHERE id=?", (pid,)).fetchone() or abort(404)
    etype = request.form["type"]
    if etype not in ROLE_EVENTS[g.user["role"]]:
        abort(403)
    add_event(pid, etype, g.user["id"], request.form["location"], request.form["notes"])
    return redirect(url_for("passport", pid=pid))


@app.route("/p/<pid>/tamper", methods=["POST"])
@login_required(roles=["admin"])
def tamper(pid):
    """Demo only: edit an event WITHOUT re-hashing, so verification fails."""
    db().execute("UPDATE events SET notes='[edited after the fact]' WHERE id=("
                 "SELECT MIN(id) FROM events WHERE product_id=?)", (pid,))
    db().commit()
    return redirect(url_for("passport", pid=pid))


@app.route("/p/<pid>/qr.svg")
def qr(pid):
    import qrcode, qrcode.image.svg
    link = request.url_root.rstrip("/") + url_for("passport", pid=pid)
    buf = io.BytesIO()
    qrcode.make(link, image_factory=qrcode.image.svg.SvgPathImage, box_size=10).save(buf)
    return Response(buf.getvalue(), mimetype="image/svg+xml")


@app.route("/api/products/<pid>")
def api_product(pid):
    p = db().execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone() or abort(404)
    ev = [dict(e) for e in db().execute("SELECT * FROM events WHERE product_id=? ORDER BY id", (pid,))]
    ok, _ = verify_chain(ev)
    return jsonify(product=dict(p), circularity_score=circularity_score(p), chain_valid=ok, events=ev)


# ---------- demo data ----------
def seed():
    init_db()
    with app.app_context():
        for name, email, role in [("Admin", "admin@traceloop.test", "admin"),
                                  ("GreenThread Mills", "maker@traceloop.test", "manufacturer"),
                                  ("FastFreight", "ship@traceloop.test", "distributor"),
                                  ("CityStore", "shop@traceloop.test", "retailer"),
                                  ("Asha (customer)", "asha@traceloop.test", "consumer"),
                                  ("ReLoop Recyclers", "recycle@traceloop.test", "recycler")]:
            try:
                db().execute("INSERT INTO users(name,email,role,password_hash) VALUES(?,?,?,?)",
                             (name, email, role, generate_password_hash("demo1234")))
            except sqlite3.IntegrityError:
                pass
        db().commit()
        if db().execute("SELECT COUNT(*) c FROM products").fetchone()["c"]:
            return
        uid = lambda r: db().execute("SELECT id FROM users WHERE role=?", (r,)).fetchone()["id"]
        db().execute("INSERT INTO products VALUES('TL-DEMO0001','Organic Cotton T-Shirt','Textiles','B-2026-114',"
                     "'95% organic cotton, 5% elastane','Tiruppur, India',4.8,35,7,1,'GOTS, OEKO-TEX',?,'2026-09-01')",
                     (uid("manufacturer"),))
        db().commit()
        for etype, role, loc, note in [
            ("Manufactured", "manufacturer", "Tiruppur, India", "Passport created"),
            ("Quality Checked", "manufacturer", "Tiruppur, India", "Passed colourfastness test"),
            ("Shipped", "distributor", "Chennai Port", "Container CX-4471 to Patna"),
            ("Received at Store", "retailer", "Patna, India", "Shelf stock"),
            ("Sold", "retailer", "Patna, India", "Sold to customer")]:
            add_event("TL-DEMO0001", etype, uid(role), loc, note)
        print("Seeded. Log in with any @traceloop.test email, password: demo1234")


# On Vercel /tmp starts empty on every cold start, so create tables + demo data
if os.environ.get("VERCEL"):
    seed()

if __name__ == "__main__":
    init_db()
    if len(sys.argv) > 1 and sys.argv[1] == "seed":
        seed()
    else:
        app.run(debug=True)  # local only
