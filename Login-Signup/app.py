import hashlib
import hmac
import os
from dotenv import load_dotenv
load_dotenv()
import random
import re
import secrets
import sqlite3
import time
import tkinter as tk
from tkinter import messagebox
import requests

# ================= CONFIGURATION =================

BREVO_API_KEY = os.getenv("BREVO_API_KEY", "")
SENDER_EMAIL = os.getenv("BREVO_SENDER_EMAIL", "prabhanjansrivastava528@gmail.com")
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

WIN_W = 1060
WIN_H = 640

# Theme palette
BG = "#050b18"
CARD = "#0f1c34"
INPUT_BG = "#23324a"
INPUT_BORDER = "#3b4f6e"
INPUT_FOCUS = "#3b82f6"
BTN_SUBTLE = "#23324a"
BTN_SUBTLE_HOVER = "#2f4260"
WHITE = "#f8fafc"
GRAY = "#94a3b8"
MUTED = "#64748b"
PLACEHOLDER = "#8094b0"
BLUE = "#3b82f6"
BLUE_BTN = "#2f7cf6"
BLUE_HOVER = "#2563eb"
GREEN = "#22c55e"
GREEN_HOVER = "#16a34a"
RED = "#ef4444"
RED_HOVER = "#dc2626"

# OTP state
current_otp = None
otp_email = None
otp_expiry = 0


def clear_otp_state():
    global current_otp, otp_email, otp_expiry
    current_otp = None
    otp_email = None
    otp_expiry = 0


def generate_and_send_otp(email):
    global current_otp, otp_email, otp_expiry

    if not BREVO_API_KEY:
        print("Error: BREVO_API_KEY environment variable is not set.")
        return False

    otp = str(secrets.randbelow(900000) + 100000)
    url = "https://api.brevo.com/v3/smtp/email"

    headers = {
        "accept": "application/json",
        "api-key": BREVO_API_KEY,
        "content-type": "application/json",
    }

    data = {
        "sender": {
            "name": "BYTEFORGE",
            "email": SENDER_EMAIL,
        },
        "to": [{"email": email}],
        "subject": "Password Reset OTP",
        "textContent": (
            "Hello,\n\n"
            "Your OTP for resetting your password is:\n\n"
            f"{otp}\n\n"
            "This OTP is valid for 5 minutes.\n\n"
            "If you did not request a password reset, please ignore this email.\n\n"
            "Regards,\n"
            "BYTEFORGE"
        ),
    }

    try:
        response = requests.post(url, headers=headers, json=data, timeout=10)
    except requests.RequestException as err:
        print("Network error while sending OTP:", err)
        return False

    print("OTP Status Code:", response.status_code)

    if response.status_code == 201:
        current_otp = otp
        otp_email = email.lower()
        otp_expiry = time.time() + 300
        return True

    print("OTP Response:", response.text)
    return False


# ================= DATABASE =================


def create_database():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password TEXT NOT NULL
        )
        """
    )

    cursor.execute("PRAGMA table_info(users)")
    columns = [column[1] for column in cursor.fetchall()]

    if "email" not in columns:
        cursor.execute("ALTER TABLE users ADD COLUMN email TEXT")

    try:
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)")
    except sqlite3.IntegrityError:
        pass

    conn.commit()
    conn.close()


def hash_password(password):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        100_000,
    )
    return f"{salt}${dk.hex()}"


def verify_password(password, stored_hash):
    if "$" in stored_hash:
        salt, key = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            100_000,
        )
        return hmac.compare_digest(dk.hex(), key)

    # Compatibility with accounts previously saved with unsalted SHA-256
    legacy_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_hash, stored_hash)


def register_user(username, email, password):
    normalized_email = email.strip().lower()
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cursor.fetchone():
            return False, "This username is already registered."

        cursor.execute("SELECT id FROM users WHERE LOWER(email) = ?", (normalized_email,))
        if cursor.fetchone():
            return False, "This email is already registered."

        cursor.execute(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            (username, normalized_email, hash_password(password)),
        )
        conn.commit()
        return True, "Account created successfully!"
    except sqlite3.IntegrityError:
        return False, "Username or email is already registered."
    finally:
        conn.close()


def login_user(username_or_email, password):
    identifier = username_or_email.strip()
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT username, password FROM users
        WHERE username = ? OR LOWER(email) = LOWER(?)
        """,
        (identifier, identifier),
    )

    row = cursor.fetchone()
    conn.close()

    if row and verify_password(password, row[1]):
        return row[0]

    return None


# ================= MAIN WINDOW & CANVAS =================

root = tk.Tk()
root.title("Login & Signup")
root.geometry(f"{WIN_W}x{WIN_H}")
root.resizable(False, False)
root.configure(bg=BG)

bg_canvas = tk.Canvas(root, width=WIN_W, height=WIN_H, bg=BG, highlightthickness=0)
bg_canvas.place(x=0, y=0, relwidth=1, relheight=1)


def draw_rounded_rect(canvas, x1, y1, x2, y2, r=18, **kwargs):
    points = [
        x1 + r, y1,
        x1 + r, y1,
        x2 - r, y1,
        x2 - r, y1,
        x2, y1,
        x2, y1 + r,
        x2, y1 + r,
        x2, y2 - r,
        x2, y2 - r,
        x2, y2,
        x2 - r, y2,
        x2 - r, y2,
        x1 + r, y2,
        x1 + r, y2,
        x1, y2,
        x1, y2 - r,
        x1, y2 - r,
        x1, y1 + r,
        x1, y1 + r,
        x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, **kwargs)


def draw_static_decorations():
    """Draws the left typography, right tilted code block, glowing laptop, and badges."""
    # ----- LEFT SIDE: CODE / LEARN / BUILD / GROW -----
    left_x = 58
    words = [
        ("C O D E", "#8fa3bf", ("Segoe UI", 18)),
        ("L E A R N", "#8fa3bf", ("Segoe UI", 18)),
        ("B U I L D", "#8fa3bf", ("Segoe UI", 18)),
        ("G R O W", "#3b82f6", ("Segoe UI", 19, "bold")),
    ]
    y = 175
    for text, color, font in words:
        bg_canvas.create_text(
            left_x, y, text=text, fill=color, font=font, anchor="w", tags="deco"
        )
        y += 33

    # Glowing accent dash + subtitle
    bg_canvas.create_line(left_x + 2, 315, left_x + 30, 315, fill="#3b82f6", width=2, tags="deco")
    bg_canvas.create_text(
        left_x, 336, text="Crafting", fill="#6e82a0", font=("Segoe UI", 11), anchor="w", tags="deco"
    )
    bg_canvas.create_text(
        left_x, 356, text="Digital Solutions", fill="#6e82a0", font=("Segoe UI", 11), anchor="w", tags="deco"
    )

    # Bottom-left quote
    bg_canvas.create_text(
        28, 565, text="“", fill="#3b82f6", font=("Georgia", 20, "bold"), anchor="w", tags="deco"
    )
    bg_canvas.create_text(
        48, 562, text="Ideas into", fill="#8599b5", font=("Segoe UI", 11), anchor="w", tags="deco"
    )
    bg_canvas.create_text(
        48, 584, text="Real Solutions", fill="#8599b5", font=("Segoe UI", 11), anchor="w", tags="deco"
    )
    bg_canvas.create_text(
        148, 588, text="”", fill="#3b82f6", font=("Georgia", 20, "bold"), anchor="w", tags="deco"
    )

    # ----- RIGHT SIDE: TILTED CODE SNIPPET -----
    code_lines = [
        ("1", "# Build something amazing", "#32649a"),
        ("2", "def login():", "#427ab8"),
        ("3", '    return "Welcome"', "#3669a1"),
        ("4", "", "#24476e"),
        ("5", 'if __name__ == "__main__":', "#427ab8"),
        ("6", '    print("BYTEFORGE")', "#3875b8"),
        ("7", "", "#24476e"),
        ("8", "# Secure. Simple. Smart.", "#2e5c8c"),
    ]
    base_x = 815
    base_y = 48
    for idx, (lineno, code, color) in enumerate(code_lines):
        cy = base_y + idx * 21
        try:
            bg_canvas.create_text(
                base_x, cy, text=lineno, fill="#1f3b5c",
                font=("Consolas", 8), anchor="w", angle=10, tags="deco"
            )
            bg_canvas.create_text(
                base_x + 18, cy - 3, text=code, fill=color,
                font=("Consolas", 9), anchor="w", angle=10, tags="deco"
            )
        except tk.TclError:
            bg_canvas.create_text(
                base_x, cy, text=f"{lineno}  {code}", fill=color,
                font=("Consolas", 9), anchor="w", tags="deco"
            )

    # ----- RIGHT SIDE: GLOWING WIREFRAME LAPTOP WITH </> -----
    # Laptop screen outer glow & bezel
    screen_pts = [918, 256, 1054, 240, 1042, 396, 875, 405]
    bg_canvas.create_polygon(
        screen_pts, fill="#081630", outline="#1a4aa8", width=5, tags="deco"
    )
    bg_canvas.create_polygon(
        screen_pts, fill="#081630", outline="#3b82f6", width=2, tags="deco"
    )

    # Inner screen border
    inner_screen = [924, 265, 1046, 251, 1035, 388, 886, 396]
    bg_canvas.create_polygon(
        inner_screen, fill="#0b1d3d", outline="#1e40af", width=1, tags="deco"
    )

    # </> icon on laptop screen
    try:
        bg_canvas.create_text(
            972, 326, text="</>", fill="#4b94ff",
            font=("Consolas", 34, "bold"), angle=5, tags="deco"
        )
    except tk.TclError:
        bg_canvas.create_text(
            972, 326, text="</>", fill="#4b94ff",
            font=("Consolas", 34, "bold"), tags="deco"
        )

    # Laptop keyboard base
    base_pts = [875, 405, 1042, 396, 985, 452, 792, 434]
    bg_canvas.create_polygon(
        base_pts, fill="#0a1833", outline="#2563eb", width=2, tags="deco"
    )
    # Bottom edge bevel
    lip_pts = [792, 434, 985, 452, 980, 460, 795, 442]
    bg_canvas.create_polygon(
        lip_pts, fill="#0e244d", outline="#3b82f6", width=1, tags="deco"
    )
    # Subtle keyboard row lines
    for i in range(1, 4):
        t = i / 4.2
        lx1 = 875 + (792 - 875) * t + 18
        ly1 = 405 + (434 - 405) * t + 1
        lx2 = 1042 + (985 - 1042) * t - 18
        ly2 = 396 + (452 - 396) * t - 2
        bg_canvas.create_line(lx1, ly1, lx2, ly2, fill="#1d4ed8", width=1, tags="deco")

    # ----- BOTTOM-RIGHT: DEVELOP / INNOVATE / SECURE / TOGETHER -----
    rx = 928
    bg_canvas.create_line(rx, 488, rx + 22, 488, fill="#3b82f6", width=2, tags="deco")
    right_words = [
        ("DEVELOP", "#7b8fa8", ("Segoe UI", 9)),
        ("INNOVATE", "#7b8fa8", ("Segoe UI", 9)),
        ("SECURE", "#7b8fa8", ("Segoe UI", 9)),
        ("TOGETHER", "#3b82f6", ("Segoe UI", 9, "bold")),
    ]
    ry = 508
    for text, color, font in right_words:
        bg_canvas.create_text(
            rx, ry, text=text, fill=color, font=font, anchor="w", tags="deco"
        )
        ry += 19


# ================= ANIMATED PARTICLES =================

particles = []
for _ in range(42):
    radius = random.randint(2, 4)
    x = random.randint(radius + 8, WIN_W - radius - 8)
    y = random.randint(radius + 8, WIN_H - radius - 8)
    dx = random.choice([-0.8, -0.5, 0.5, 0.8])
    dy = random.choice([-0.8, -0.5, 0.5, 0.8])
    particles.append([x, y, dx, dy, radius])


def animate_background():
    bg_canvas.delete("anim")

    # Connecting lines (140^2 = 19600)
    for i in range(len(particles)):
        x1, y1 = particles[i][0], particles[i][1]
        for j in range(i + 1, len(particles)):
            x2, y2 = particles[j][0], particles[j][1]
            dist_sq = (x2 - x1) ** 2 + (y2 - y1) ** 2
            if dist_sq < 19600:
                bg_canvas.create_line(
                    x1, y1, x2, y2, fill="#102c5c", width=1, tags="anim"
                )

    for p in particles:
        x, y, dx, dy, r = p
        x += dx
        y += dy

        if x <= r:
            x = r
            dx = abs(dx)
        elif x >= WIN_W - r:
            x = WIN_W - r
            dx = -abs(dx)

        if y <= r:
            y = r
            dy = abs(dy)
        elif y >= WIN_H - r:
            y = WIN_H - r
            dy = -abs(dy)

        p[0], p[1], p[2], p[3] = x, y, dx, dy

        # Outer halo glow
        bg_canvas.create_oval(
            x - r - 6, y - r - 6, x + r + 6, y + r + 6,
            fill="#0b1d3d", outline="", tags="anim"
        )
        # Inner glow
        bg_canvas.create_oval(
            x - r - 2, y - r - 2, x + r + 2, y + r + 2,
            fill="#1d4ed8", outline="", tags="anim"
        )
        # Core node
        bg_canvas.create_oval(
            x - r, y - r, x + r, y + r,
            fill="#60a5fa", outline="", tags="anim"
        )

    bg_canvas.tag_lower("anim")
    root.after(40, animate_background)


# ================= UI COMPONENTS =================


def clear_screen():
    bg_canvas.delete("card_bg")
    for widget in root.winfo_children():
        if widget != bg_canvas:
            widget.destroy()


def create_card(width=500, height=500):
    """Draws a glowing rounded card on the canvas and returns its centred inner Frame."""
    cx = WIN_W // 2
    cy = WIN_H // 2
    x1 = cx - width // 2
    y1 = cy - height // 2
    x2 = cx + width // 2
    y2 = cy + height // 2

    # Multi-layer soft neon blue glow
    draw_rounded_rect(
        bg_canvas, x1 - 9, y1 - 9, x2 + 9, y2 + 9, r=24,
        fill="", outline="#0b224a", width=6, tags="card_bg"
    )
    draw_rounded_rect(
        bg_canvas, x1 - 5, y1 - 5, x2 + 5, y2 + 5, r=21,
        fill="", outline="#143c82", width=4, tags="card_bg"
    )
    draw_rounded_rect(
        bg_canvas, x1 - 2, y1 - 2, x2 + 2, y2 + 2, r=19,
        fill="", outline="#1e56b8", width=2, tags="card_bg"
    )
    # Main card background + crisp blue border
    draw_rounded_rect(
        bg_canvas, x1, y1, x2, y2, r=18,
        fill=CARD, outline=BLUE, width=2, tags="card_bg"
    )
    bg_canvas.tag_raise("card_bg")

    inner = tk.Frame(root, bg=CARD, width=width - 34, height=height - 34)
    inner.place(relx=0.5, rely=0.5, anchor="center")
    inner.pack_propagate(False)
    return inner


def add_card_footer(parent):
    """Adds the '─── Secure. Simple. Smart. ───' divider at the bottom of a card."""
    footer = tk.Frame(parent, bg=CARD)
    footer.pack(side="bottom", fill="x", padx=24, pady=(0, 6))

    tk.Frame(footer, bg="#223452", height=1).pack(
        side="left", expand=True, fill="x", padx=(0, 10)
    )
    tk.Label(
        footer,
        text="Secure.  Simple.  Smart.",
        font=("Segoe UI", 9),
        bg=CARD,
        fg=MUTED,
    ).pack(side="left")
    tk.Frame(footer, bg="#223452", height=1).pack(
        side="left", expand=True, fill="x", padx=(10, 0)
    )


def add_hover(widget, normal_bg, hover_bg):
    widget.bind("<Enter>", lambda e: widget.config(bg=hover_bg))
    widget.bind("<Leave>", lambda e: widget.config(bg=normal_bg))


class IconEntry:
    """Bordered dark input with a crisp vector icon, placeholder, and optional Show/Hide."""

    def __init__(self, parent, icon="user", placeholder="", is_password=False, height=40, justify="left"):
        self.placeholder = placeholder
        self.is_password = is_password
        self.password_visible = False
        self.has_placeholder = False

        self.outer = tk.Frame(parent, bg=INPUT_BORDER, padx=1, pady=1)
        self.inner = tk.Frame(self.outer, bg=INPUT_BG, height=height)
        self.inner.pack(fill="both", expand=True)
        self.inner.pack_propagate(False)

        self.icon_canvas = tk.Canvas(
            self.inner, width=38, height=height, bg=INPUT_BG, highlightthickness=0
        )
        self.icon_canvas.pack(side="left", fill="y")
        self._draw_icon(icon, height)

        self.entry = tk.Entry(
            self.inner,
            font=("Segoe UI", 11 if justify == "left" else 14, "bold" if justify == "center" else "normal"),
            bg=INPUT_BG,
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat",
            bd=0,
            justify=justify,
        )
        self.entry.pack(side="left", fill="both", expand=True, padx=(2, 10), pady=6)

        self.icon_canvas.bind("<Button-1>", lambda e: self.entry.focus_set())
        self.entry.bind("<FocusIn>", self._on_focus_in)
        self.entry.bind("<FocusOut>", self._on_focus_out)

        if self.placeholder:
            self._show_placeholder()
        elif self.is_password:
            self.entry.config(show="*")

    def _draw_icon(self, icon, h):
        c = self.icon_canvas
        cy = h // 2
        cx = 20
        col = "#9db0cc"

        if icon == "user":
            c.create_oval(cx - 4, cy - 8, cx + 4, cy, fill=col, outline="")
            c.create_arc(
                cx - 8, cy + 1, cx + 8, cy + 13,
                start=0, extent=180, fill=col, outline=""
            )
        elif icon == "lock":
            c.create_arc(
                cx - 5, cy - 9, cx + 5, cy + 1,
                start=0, extent=180, style="arc", outline=col, width=1.8
            )
            c.create_rectangle(
                cx - 6, cy - 3, cx + 6, cy + 7,
                fill="", outline=col, width=1.6
            )
            c.create_oval(cx - 1.5, cy + 0.5, cx + 1.5, cy + 3.5, fill=col, outline="")
        elif icon == "mail":
            c.create_rectangle(
                cx - 7, cy - 5, cx + 7, cy + 5,
                fill="", outline=col, width=1.5
            )
            c.create_line(cx - 7, cy - 5, cx, cy + 1, cx + 7, cy - 5, fill=col, width=1.5)
        elif icon == "key":
            c.create_oval(cx - 7, cy - 4, cx - 1, cy + 2, fill="", outline=col, width=1.6)
            c.create_line(cx - 1, cy - 1, cx + 7, cy - 1, fill=col, width=1.6)
            c.create_line(cx + 4, cy - 1, cx + 4, cy + 3, fill=col, width=1.5)
            c.create_line(cx + 7, cy - 1, cx + 7, cy + 2, fill=col, width=1.5)

    def _show_placeholder(self):
        self.has_placeholder = True
        self.entry.config(show="", fg=PLACEHOLDER)
        self.entry.delete(0, tk.END)
        self.entry.insert(0, self.placeholder)

    def _on_focus_in(self, _event=None):
        self.outer.config(bg=INPUT_FOCUS)
        if self.has_placeholder:
            self.entry.delete(0, tk.END)
            self.entry.config(fg=WHITE)
            self.has_placeholder = False
            if self.is_password and not self.password_visible:
                self.entry.config(show="*")

    def _on_focus_out(self, _event=None):
        self.outer.config(bg=INPUT_BORDER)
        if not self.entry.get() and self.placeholder:
            self._show_placeholder()

    def toggle_visibility(self, button):
        self.password_visible = not self.password_visible
        button.config(text="Hide" if self.password_visible else "Show")
        if not self.has_placeholder:
            self.entry.config(show="" if self.password_visible else "*")

    def get_value(self):
        return "" if self.has_placeholder else self.entry.get()

    def bind_return(self, callback):
        self.entry.bind("<Return>", lambda e: callback())

    def pack(self, **kwargs):
        self.outer.pack(**kwargs)


def make_password_row(parent, placeholder, height=40):
    """Creates a password IconEntry paired with a bordered Show/Hide button."""
    row = tk.Frame(parent, bg=CARD)
    row.pack(fill="x", padx=24, pady=(4, 12))

    pwd_field = IconEntry(
        row, icon="lock", placeholder=placeholder, is_password=True, height=height
    )
    pwd_field.pack(side="left", fill="x", expand=True, padx=(0, 8))

    btn_border = tk.Frame(row, bg=INPUT_BORDER, padx=1, pady=1)
    btn_border.pack(side="right")

    show_btn = tk.Button(
        btn_border,
        text="Show",
        font=("Segoe UI", 9, "bold"),
        bg=BTN_SUBTLE,
        fg=WHITE,
        activebackground=BTN_SUBTLE_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        width=8,
        bd=0,
    )
    show_btn.pack(ipady=(height - 22) // 2)
    show_btn.config(command=lambda: pwd_field.toggle_visibility(show_btn))
    add_hover(show_btn, BTN_SUBTLE, BTN_SUBTLE_HOVER)

    return pwd_field


# ================= LOGIN PAGE =================


def login_page():
    clear_screen()
    card = create_card(width=500, height=500)

    # Header: Welcome To BYTEFORGE
    title_row = tk.Frame(card, bg=CARD)
    title_row.pack(fill="x", padx=24, pady=(16, 0))

    tk.Label(
        title_row,
        text="Welcome To ",
        font=("Segoe UI", 22, "bold"),
        bg=CARD,
        fg=WHITE,
    ).pack(side="left")

    tk.Label(
        title_row,
        text="BYTEFORGE",
        font=("Segoe UI", 22, "bold"),
        bg=CARD,
        fg=BLUE,
    ).pack(side="left")

    tk.Label(
        card,
        text="Login to your account",
        font=("Segoe UI", 11),
        bg=CARD,
        fg=GRAY,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(2, 18))

    # Username or Email
    tk.Label(
        card,
        text="Username or Email",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24)

    username_field = IconEntry(
        card, icon="user", placeholder="Enter your username or email", height=42
    )
    username_field.pack(fill="x", padx=24, pady=(5, 14))

    # Password + Show button
    tk.Label(
        card,
        text="Password",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24)

    password_field = make_password_row(card, placeholder="Enter your password", height=42)

    def login():
        user_input = username_field.get_value().strip()
        pwd = password_field.get_value()

        if not user_input or not pwd:
            messagebox.showwarning("Missing Information", "Please enter username and password.")
            return

        logged_in_user = login_user(user_input, pwd)
        if logged_in_user:
            messagebox.showinfo("Login Successful", f"Welcome, {logged_in_user}!")
            dashboard(logged_in_user)
        else:
            messagebox.showerror("Login Failed", "Invalid username or password.")

    username_field.bind_return(login)
    password_field.bind_return(login)

    # LOGIN button
    login_btn = tk.Button(
        card,
        text="LOGIN",
        font=("Segoe UI", 11, "bold"),
        bg=BLUE_BTN,
        fg=WHITE,
        activebackground=BLUE_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        command=login,
    )
    login_btn.pack(fill="x", padx=24, pady=(10, 12), ipady=9)
    add_hover(login_btn, BLUE_BTN, BLUE_HOVER)

    # Forgot Password?
    tk.Button(
        card,
        text="Forgot Password?",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=BLUE,
        activebackground=CARD,
        activeforeground="#60a5fa",
        relief="flat",
        cursor="hand2",
        bd=0,
        command=forgot_password_page,
    ).pack(pady=(0, 6))

    # Don't have an account? Sign Up
    signup_row = tk.Frame(card, bg=CARD)
    signup_row.pack(pady=(0, 6))

    tk.Label(
        signup_row,
        text="Don't have an account?",
        font=("Segoe UI", 10),
        bg=CARD,
        fg=GRAY,
    ).pack(side="left")

    tk.Button(
        signup_row,
        text="Sign Up",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=BLUE,
        activebackground=CARD,
        activeforeground="#60a5fa",
        relief="flat",
        cursor="hand2",
        bd=0,
        command=signup_page,
    ).pack(side="left", padx=(6, 0))

    add_card_footer(card)


# ================= SIGNUP PAGE =================


def signup_page():
    clear_screen()
    card = create_card(width=500, height=565)

    title_row = tk.Frame(card, bg=CARD)
    title_row.pack(fill="x", padx=24, pady=(8, 0))

    tk.Label(
        title_row,
        text="Join ",
        font=("Segoe UI", 21, "bold"),
        bg=CARD,
        fg=WHITE,
    ).pack(side="left")

    tk.Label(
        title_row,
        text="BYTEFORGE",
        font=("Segoe UI", 21, "bold"),
        bg=CARD,
        fg=BLUE,
    ).pack(side="left")

    tk.Label(
        card,
        text="Create your account to get started",
        font=("Segoe UI", 10),
        bg=CARD,
        fg=GRAY,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(2, 10))

    tk.Label(
        card, text="Username", font=("Segoe UI", 10, "bold"), bg=CARD, fg=WHITE, anchor="w"
    ).pack(fill="x", padx=24)
    username_field = IconEntry(card, icon="user", placeholder="Choose a username", height=36)
    username_field.pack(fill="x", padx=24, pady=(4, 8))

    tk.Label(
        card, text="Email", font=("Segoe UI", 10, "bold"), bg=CARD, fg=WHITE, anchor="w"
    ).pack(fill="x", padx=24)
    email_field = IconEntry(card, icon="mail", placeholder="Enter your email address", height=36)
    email_field.pack(fill="x", padx=24, pady=(4, 8))

    tk.Label(
        card, text="Password", font=("Segoe UI", 10, "bold"), bg=CARD, fg=WHITE, anchor="w"
    ).pack(fill="x", padx=24)
    password_field = make_password_row(card, placeholder="Create a password (min 6 chars)", height=36)

    tk.Label(
        card, text="Confirm Password", font=("Segoe UI", 10, "bold"), bg=CARD, fg=WHITE, anchor="w"
    ).pack(fill="x", padx=24)
    confirm_field = make_password_row(card, placeholder="Re-enter your password", height=36)

    def signup():
        user = username_field.get_value().strip()
        user_email = email_field.get_value().strip().lower()
        pwd = password_field.get_value()
        confirm = confirm_field.get_value()

        if not user or not user_email or not pwd or not confirm:
            messagebox.showwarning("Missing Information", "Please fill all fields.")
            return

        if len(user) < 3:
            messagebox.showwarning("Invalid Username", "Username must contain at least 3 characters.")
            return

        if not EMAIL_REGEX.match(user_email):
            messagebox.showwarning("Invalid Email", "Please enter a valid email address.")
            return

        if len(pwd) < 6:
            messagebox.showwarning("Weak Password", "Password must contain at least 6 characters.")
            return

        if pwd != confirm:
            messagebox.showerror("Password Error", "Passwords do not match.")
            return

        success, message = register_user(user, user_email, pwd)
        if success:
            messagebox.showinfo("Success", message)
            login_page()
        else:
            messagebox.showerror("Registration Failed", message)

    confirm_field.bind_return(signup)

    signup_btn = tk.Button(
        card,
        text="CREATE ACCOUNT",
        font=("Segoe UI", 11, "bold"),
        bg=GREEN,
        fg=WHITE,
        activebackground=GREEN_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        command=signup,
    )
    signup_btn.pack(fill="x", padx=24, pady=(4, 8), ipady=8)
    add_hover(signup_btn, GREEN, GREEN_HOVER)

    login_row = tk.Frame(card, bg=CARD)
    login_row.pack(pady=(0, 4))

    tk.Label(
        login_row,
        text="Already have an account?",
        font=("Segoe UI", 10),
        bg=CARD,
        fg=GRAY,
    ).pack(side="left")

    tk.Button(
        login_row,
        text="Login",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=BLUE,
        activebackground=CARD,
        activeforeground="#60a5fa",
        relief="flat",
        cursor="hand2",
        bd=0,
        command=login_page,
    ).pack(side="left", padx=(6, 0))

    add_card_footer(card)


# ================= FORGOT PASSWORD PAGE =================


def forgot_password_page():
    clear_screen()
    card = create_card(width=500, height=420)

    tk.Label(
        card,
        text="Forgot Password",
        font=("Segoe UI", 22, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(18, 0))

    tk.Label(
        card,
        text="Reset your password using email OTP",
        font=("Segoe UI", 11),
        bg=CARD,
        fg=GRAY,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(2, 22))

    tk.Label(
        card,
        text="Registered Email",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24)

    email_field = IconEntry(card, icon="mail", placeholder="Enter your registered email", height=42)
    email_field.pack(fill="x", padx=24, pady=(5, 22))

    def send_otp():
        user_email = email_field.get_value().strip().lower()

        if not user_email:
            messagebox.showwarning("Missing Email", "Please enter your registered email.")
            return

        if not EMAIL_REGEX.match(user_email):
            messagebox.showwarning("Invalid Email", "Please enter a valid email address.")
            return

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE LOWER(email) = ?", (user_email,))
        user = cursor.fetchone()
        conn.close()

        if user is None:
            messagebox.showerror("Email Not Found", "This email is not registered.")
            return

        send_btn.config(state="disabled", text="SENDING...")
        root.update_idletasks()

        if generate_and_send_otp(user_email):
            otp_page()
        else:
            send_btn.config(state="normal", text="SEND OTP")
            messagebox.showerror(
                "Error",
                "Failed to send OTP. Check your internet connection and BREVO_API_KEY.",
            )

    email_field.bind_return(send_otp)

    send_btn = tk.Button(
        card,
        text="SEND OTP",
        font=("Segoe UI", 11, "bold"),
        bg=BLUE_BTN,
        fg=WHITE,
        activebackground=BLUE_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        command=send_otp,
    )
    send_btn.pack(fill="x", padx=24, pady=(0, 14), ipady=9)
    add_hover(send_btn, BLUE_BTN, BLUE_HOVER)

    tk.Button(
        card,
        text="Back to Login",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=BLUE,
        activebackground=CARD,
        activeforeground="#60a5fa",
        relief="flat",
        cursor="hand2",
        bd=0,
        command=login_page,
    ).pack()

    add_card_footer(card)


# ================= OTP PAGE =================


def otp_page():
    global otp_timer_id
    clear_screen()
    card = create_card(width=500, height=475)

    tk.Label(
        card,
        text="Verify OTP",
        font=("Segoe UI", 22, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(16, 0))

    tk.Label(
        card,
        text="Enter the 6-digit OTP sent to your email",
        font=("Segoe UI", 11),
        bg=CARD,
        fg=GRAY,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(2, 18))

    tk.Label(
        card,
        text="Verification Code",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24)

    otp_field = IconEntry(
        card, icon="key", placeholder="6-digit OTP", height=44, justify="center"
    )
    otp_field.pack(fill="x", padx=24, pady=(5, 10))

    # Live OTP countdown label
    timer_label = tk.Label(
        card,
        text="",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg="#60a5fa",
    )
    timer_label.pack(pady=(0, 14))

    def verify_otp():
        global current_otp, otp_expiry
        entered_otp = otp_field.get_value().strip()

        if not entered_otp:
            messagebox.showwarning("Missing OTP", "Please enter the OTP.")
            return

        if not current_otp or time.time() > otp_expiry:
            messagebox.showerror("OTP Expired", "This OTP has expired. Click Resend OTP to get a new one.")
            return

        if not hmac.compare_digest(entered_otp, current_otp):
            messagebox.showerror("Invalid OTP", "Incorrect OTP. Please try again.")
            return

        current_otp = None
        otp_expiry = 0
        reset_password_page()

    otp_field.bind_return(verify_otp)

    verify_btn = tk.Button(
        card,
        text="VERIFY OTP",
        font=("Segoe UI", 11, "bold"),
        bg=BLUE_BTN,
        fg=WHITE,
        activebackground=BLUE_HOVER,
        activeforeground=WHITE,
        disabledforeground=GRAY,
        relief="flat",
        cursor="hand2",
        command=verify_otp,
    )
    verify_btn.pack(fill="x", padx=24, pady=(0, 12), ipady=9)
    add_hover(verify_btn, BLUE_BTN, BLUE_HOVER)

    def resend_otp():
        if not otp_email:
            messagebox.showerror("Session Expired", "Please enter your email again.")
            forgot_password_page()
            return

        resend_btn.config(state="disabled", text="Sending OTP...", cursor="arrow")
        root.update_idletasks()

        if generate_and_send_otp(otp_email):
            # Clear input and restore placeholder
            otp_field.entry.delete(0, tk.END)
            otp_field._show_placeholder()

            # Re-enable Verify button
            verify_btn.config(state="normal", bg=BLUE_BTN, cursor="hand2")
            messagebox.showinfo("OTP Sent", f"A new OTP has been sent to {otp_email}.")
            update_timer()
        else:
            resend_btn.config(state="normal", text="Resend OTP", fg=BLUE, cursor="hand2")
            messagebox.showerror(
                "Error",
                "Failed to resend OTP. Please check your connection and try again.",
            )

    # Resend OTP row (disabled until timer completes)
    resend_row = tk.Frame(card, bg=CARD)
    resend_row.pack(pady=(0, 8))

    tk.Label(
        resend_row,
        text="Didn't receive the code?",
        font=("Segoe UI", 10),
        bg=CARD,
        fg=GRAY,
    ).pack(side="left")

    resend_btn = tk.Button(
        resend_row,
        text="Resend OTP",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=MUTED,
        activebackground=CARD,
        activeforeground="#60a5fa",
        disabledforeground=MUTED,
        relief="flat",
        cursor="arrow",
        bd=0,
        state="disabled",
        command=resend_otp,
    )
    resend_btn.pack(side="left", padx=(6, 0))

    tk.Button(
        card,
        text="Back",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=BLUE,
        activebackground=CARD,
        activeforeground="#60a5fa",
        relief="flat",
        cursor="hand2",
        bd=0,
        command=forgot_password_page,
    ).pack()

    def update_timer():
        global otp_timer_id
        remaining = int(otp_expiry - time.time())

        if remaining > 0:
            mins, secs = divmod(remaining, 60)
            time_str = f"{mins:02d}:{secs:02d}"

            timer_color = "#f59e0b" if remaining <= 30 else "#60a5fa"
            timer_label.config(text=f"OTP expires in {time_str}", fg=timer_color)
            resend_btn.config(
                state="disabled",
                text=f"Resend OTP ({time_str})",
                fg=MUTED,
                cursor="arrow",
            )
            otp_timer_id = root.after(1000, update_timer)
        else:
            otp_timer_id = None
            timer_label.config(
                text="OTP expired! Click Resend OTP to get a new code.",
                fg=RED,
            )
            verify_btn.config(state="disabled", bg=BTN_SUBTLE, cursor="arrow")
            resend_btn.config(
                state="normal",
                text="Resend OTP",
                fg=BLUE,
                cursor="hand2",
            )

    add_card_footer(card)
    update_timer()


# ================= RESET PASSWORD PAGE =================


def reset_password_page():
    clear_screen()
    card = create_card(width=500, height=490)

    tk.Label(
        card,
        text="Reset Password",
        font=("Segoe UI", 22, "bold"),
        bg=CARD,
        fg=WHITE,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(16, 0))

    tk.Label(
        card,
        text="Create a new password for your account",
        font=("Segoe UI", 11),
        bg=CARD,
        fg=GRAY,
        anchor="w",
    ).pack(fill="x", padx=24, pady=(2, 18))

    tk.Label(
        card, text="New Password", font=("Segoe UI", 10, "bold"), bg=CARD, fg=WHITE, anchor="w"
    ).pack(fill="x", padx=24)
    new_pwd_field = make_password_row(card, placeholder="Enter new password (min 6 chars)", height=40)

    tk.Label(
        card, text="Confirm Password", font=("Segoe UI", 10, "bold"), bg=CARD, fg=WHITE, anchor="w"
    ).pack(fill="x", padx=24)
    confirm_pwd_field = make_password_row(card, placeholder="Re-enter new password", height=40)

    def reset_password():
        pwd = new_pwd_field.get_value()
        confirm = confirm_pwd_field.get_value()

        if not otp_email:
            messagebox.showerror("Session Expired", "Please request a new OTP.")
            forgot_password_page()
            return

        if not pwd or not confirm:
            messagebox.showwarning("Missing Information", "Please fill both password fields.")
            return

        if len(pwd) < 6:
            messagebox.showwarning("Weak Password", "Password must be at least 6 characters.")
            return

        if pwd != confirm:
            messagebox.showerror("Password Mismatch", "Passwords do not match.")
            return

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE users SET password = ? WHERE LOWER(email) = ?",
            (hash_password(pwd), otp_email.lower()),
        )
        conn.commit()
        conn.close()

        clear_otp_state()
        messagebox.showinfo("Success", "Password reset successfully!")
        login_page()

    def go_back():
        clear_otp_state()
        login_page()

    confirm_pwd_field.bind_return(reset_password)

    reset_btn = tk.Button(
        card,
        text="RESET PASSWORD",
        font=("Segoe UI", 11, "bold"),
        bg=BLUE_BTN,
        fg=WHITE,
        activebackground=BLUE_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        command=reset_password,
    )
    reset_btn.pack(fill="x", padx=24, pady=(10, 12), ipady=9)
    add_hover(reset_btn, BLUE_BTN, BLUE_HOVER)

    tk.Button(
        card,
        text="Back to Login",
        font=("Segoe UI", 10, "bold"),
        bg=CARD,
        fg=BLUE,
        activebackground=CARD,
        activeforeground="#60a5fa",
        relief="flat",
        cursor="hand2",
        bd=0,
        command=go_back,
    ).pack()

    add_card_footer(card)


# ================= DASHBOARD =================


def dashboard(username):
    clear_screen()
    card = create_card(width=500, height=400)

    tk.Label(
        card,
        text="BYTEFORGE",
        font=("Segoe UI", 12, "bold"),
        bg=CARD,
        fg=BLUE,
    ).pack(pady=(38, 4))

    tk.Label(
        card,
        text="Dashboard",
        font=("Segoe UI", 28, "bold"),
        bg=CARD,
        fg=WHITE,
    ).pack(pady=(0, 12))

    tk.Label(
        card,
        text=f"Welcome, {username}!",
        font=("Segoe UI", 16, "bold"),
        bg=CARD,
        fg="#60a5fa",
    ).pack(pady=(4, 6))

    tk.Label(
        card,
        text="You have successfully logged in to your account.",
        font=("Segoe UI", 11),
        bg=CARD,
        fg=GRAY,
    ).pack(pady=(0, 26))

    logout_btn = tk.Button(
        card,
        text="LOGOUT",
        font=("Segoe UI", 11, "bold"),
        bg=RED,
        fg=WHITE,
        activebackground=RED_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        command=login_page,
    )
    logout_btn.pack(fill="x", padx=80, ipady=9)
    add_hover(logout_btn, RED, RED_HOVER)

    add_card_footer(card)


# ================= START APPLICATION =================

create_database()
draw_static_decorations()
animate_background()
login_page()

root.mainloop()