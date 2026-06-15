"""
╔══════════════════════════════════════════════════════════════════════════════╗
║          ADVANCED RANDOM PASSWORD GENERATOR  — Full Project                 ║
║  Covers all 7 learning objectives:                                          ║
║   1. Randomization            5. Security Rules                             ║
║   2. Input Validation         6. Clipboard Integration                      ║
║   3. Character Set Handling   7. Customization                              ║
║   4. GUI Design (Tkinter)                                                   ║
╚══════════════════════════════════════════════════════════════════════════════╝

Run:  python password_generator.py
Deps: Python 3.8+  |  tkinter (stdlib)  |  pyperclip (optional: pip install pyperclip)

NOTE ON BUTTONS (macOS fix):
  tk.Button ignores bg colour on macOS due to native theme rendering.
  Buttons are built as tk.Label inside a coloured tk.Frame — this always
  works on Windows, macOS, and Linux.
"""

# ┌──────────────────────────────────────────────────────────────────────┐
# │  IMPORTS                                                             │
# └──────────────────────────────────────────────────────────────────────┘
import tkinter as tk
from tkinter import ttk, messagebox
import random        # OBJECTIVE 1 – standard RNG
import string        # OBJECTIVE 3 – built-in character constants
import re            # OBJECTIVE 2 – input validation via regex
import secrets       # OBJECTIVE 5 – cryptographically secure RNG

try:
    import pyperclip          # OBJECTIVE 6 – cross-platform clipboard
    _PYPERCLIP = True
except ImportError:
    _PYPERCLIP = False        # falls back to tkinter clipboard


# ╔══════════════════════════════════════════════════════════════════════╗
# ║  OBJECTIVE 3 — CHARACTER SET HANDLING                               ║
# ╚══════════════════════════════════════════════════════════════════════╝
class CharacterSets:
    UPPERCASE = string.ascii_uppercase            # A-Z
    LOWERCASE = string.ascii_lowercase            # a-z
    DIGITS    = string.digits                     # 0-9
    SYMBOLS   = "!@#$%^&*()_+-=[]{}|;:,.<>?"     # safe specials
    AMBIGUOUS = "O0Il1|`'\""                      # visually confusing

    PRESETS = {
        "PIN (digits only)":  {"upper": False, "lower": False, "digits": True,  "symbols": False},
        "Letters only":       {"upper": True,  "lower": True,  "digits": False, "symbols": False},
        "Alphanumeric":       {"upper": True,  "lower": True,  "digits": True,  "symbols": False},
        "Full (recommended)": {"upper": True,  "lower": True,  "digits": True,  "symbols": True},
        "Symbols heavy":      {"upper": True,  "lower": False, "digits": True,  "symbols": True},
    }

    @classmethod
    def build(cls, *, upper, lower, digits, symbols,
              exclude_ambiguous, custom_exclude=""):
        pool = ""
        if upper:   pool += cls.UPPERCASE
        if lower:   pool += cls.LOWERCASE
        if digits:  pool += cls.DIGITS
        if symbols: pool += cls.SYMBOLS
        if exclude_ambiguous:
            pool = "".join(c for c in pool if c not in cls.AMBIGUOUS)
        if custom_exclude:
            pool = "".join(c for c in pool if c not in custom_exclude)
        seen, unique = set(), []
        for c in pool:
            if c not in seen:
                seen.add(c); unique.append(c)
        return "".join(unique)


# ╔══════════════════════════════════════════════════════════════════════╗
# ║  OBJECTIVE 2 — INPUT VALIDATION                                     ║
# ╚══════════════════════════════════════════════════════════════════════╝
class Validator:
    MIN_LEN, MAX_LEN = 4, 256

    @staticmethod
    def length(value):
        value = value.strip()
        if not value:                       return False, "Length is required.", 0
        if not re.fullmatch(r"\d+", value): return False, "Must be a whole number.", 0
        n = int(value)
        if n < Validator.MIN_LEN: return False, f"Minimum length is {Validator.MIN_LEN}.", n
        if n > Validator.MAX_LEN: return False, f"Maximum length is {Validator.MAX_LEN}.", n
        return True, "", n

    @staticmethod
    def charset(pool, length, no_repeat):
        if not pool:
            return False, "Enable at least one character type."
        if no_repeat and length > len(pool):
            return False, (f"No-repeat needs ≥{length} unique chars; pool has {len(pool)}.")
        return True, ""

    @staticmethod
    def quantity(value):
        value = value.strip()
        if not re.fullmatch(r"\d+", value): return False, "Must be a whole number.", 1
        n = int(value)
        if n < 1:   return False, "At least 1 password.", 1
        if n > 100: return False, "Max batch is 100.", 100
        return True, "", n


# ╔══════════════════════════════════════════════════════════════════════╗
# ║  OBJECTIVE 1 — RANDOMIZATION  |  OBJECTIVE 5 — SECURITY RULES      ║
# ╚══════════════════════════════════════════════════════════════════════╝
class PasswordEngine:
    @staticmethod
    def _pick(pool, secure):
        return secrets.choice(pool) if secure else random.choice(pool)

    @classmethod
    def generate(cls, length, pool, *, enforce_types, no_repeat,
                 upper, lower, digits, symbols, secure=True):
        mandatory = []
        if enforce_types:
            for cat in [c for flag, c in [
                (upper,   CharacterSets.UPPERCASE),
                (lower,   CharacterSets.LOWERCASE),
                (digits,  CharacterSets.DIGITS),
                (symbols, CharacterSets.SYMBOLS),
            ] if flag]:
                avail = [c for c in cat if c in pool]
                if avail:
                    mandatory.append(cls._pick("".join(avail), secure))
            if len(mandatory) > length:
                raise ValueError(
                    f"Length {length} too short for {len(mandatory)} required types.")

        remaining = length - len(mandatory)
        if no_repeat:
            used  = set(mandatory)
            avail = [c for c in pool if c not in used]
            if len(avail) < remaining:
                raise ValueError("Not enough unique characters for no-repeat mode.")
            fill = cls._secure_sample(avail, remaining) if secure \
                   else random.sample(avail, remaining)
        else:
            fill = [cls._pick(pool, secure) for _ in range(remaining)]

        result = mandatory + fill
        rng = random.SystemRandom() if secure else random
        rng.shuffle(result)
        return "".join(result)

    @staticmethod
    def _secure_sample(population, k):
        pop, out = list(population), []
        for _ in range(k):
            i = secrets.randbelow(len(pop))
            out.append(pop.pop(i))
        return out

    @classmethod
    def batch(cls, count, **kw):
        return [cls.generate(**kw) for _ in range(count)]


# ╔══════════════════════════════════════════════════════════════════════╗
# ║  OBJECTIVE 5 — STRENGTH ANALYSIS                                    ║
# ╚══════════════════════════════════════════════════════════════════════╝
class StrengthMeter:
    @classmethod
    def analyse(cls, pwd):
        if not pwd:
            return {"score": 0, "label": "—", "color": "#52525b", "checks": []}
        score, checks, n = 0, [], len(pwd)

        for threshold, pts, msg in [
            (24, 35, "≥ 24 chars — excellent"),
            (20, 30, "≥ 20 chars — very good"),
            (16, 24, "≥ 16 chars — good"),
            (12, 16, "≥ 12 chars — acceptable"),
            (8,   8, "≥ 8 chars  — minimum"),
            (0,   0, "< 8 chars  — too short"),
        ]:
            if n >= threshold:
                checks.append(("✔" if pts else "✘") + f"  {msg}")
                score += pts; break

        for pat, pts, lbl in [
            (r"[A-Z]",        10, "Uppercase letters"),
            (r"[a-z]",        10, "Lowercase letters"),
            (r"\d",           10, "Digits"),
            (r"[^A-Za-z0-9]", 15, "Special characters"),
        ]:
            if re.search(pat, pwd):
                score += pts; checks.append(f"✔  {lbl}")
            else:
                checks.append(f"✘  No {lbl.lower()}")

        uniq = len(set(pwd)) / n
        if uniq >= 0.85:   score += 10; checks.append("✔  Very high character diversity")
        elif uniq >= 0.65: score += 5;  checks.append("△  Moderate character diversity")
        else:                            checks.append("✘  Low character diversity")

        score = min(score, 100)
        label, color = next(
            (l, c) for thr, l, c in [
                (80, "Strong",   "#22c55e"),
                (55, "Good",     "#84cc16"),
                (35, "Moderate", "#f59e0b"),
                (0,  "Weak",     "#ef4444"),
            ] if score >= thr
        )
        return {"score": score, "label": label, "color": color, "checks": checks}


# ╔══════════════════════════════════════════════════════════════════════╗
# ║  OBJECTIVE 6 — CLIPBOARD                                            ║
# ╚══════════════════════════════════════════════════════════════════════╝
class Clipboard:
    @staticmethod
    def copy(text, root=None):
        try:
            if _PYPERCLIP:
                pyperclip.copy(text)
            elif root:
                root.clipboard_clear()
                root.clipboard_append(text)
                root.update()
            else:
                return False
            return True
        except Exception:
            return False


# ╔══════════════════════════════════════════════════════════════════════╗
# ║  OBJECTIVE 4 — GUI  |  OBJECTIVE 7 — CUSTOMIZATION                 ║
# ╚══════════════════════════════════════════════════════════════════════╝

# Design tokens
C = {
    "bg":      "#09090b",
    "surface": "#18181b",
    "border":  "#27272a",
    "input":   "#141416",
    "accent":  "#7c3aed",
    "fg":      "#fafafa",
    "fg_dim":  "#a1a1aa",
    "ui":      ("Segoe UI", 10),
    "ui_sm":   ("Segoe UI", 9),
    "head":    ("Segoe UI Semibold", 11),
    "title":   ("Segoe UI Semibold", 17),
    "mono":    ("Courier New", 16, "bold"),
}

# Button colour specs: (label, bg, hover)
BTN_SPECS = [
    ("⟳   Generate",    "#7c3aed", "#a855f7"),   # violet
    ("📋  Copy",         "#0891b2", "#0ea5e9"),   # cyan
    ("📄  Batch & Copy", "#16a34a", "#22c55e"),   # green
    ("🗑   Clear",        "#dc2626", "#ef4444"),   # red
]


def make_button(parent, text, bg, hover_bg, command):
    """
    Cross-platform coloured button using tk.Label inside tk.Frame.
    tk.Button ignores bg on macOS — this approach works everywhere.
    """
    frame = tk.Frame(parent, bg=bg, padx=1, pady=1, cursor="hand2")
    frame.pack(side="left", fill="x", expand=True, padx=4, pady=2)

    lbl = tk.Label(
        frame, text=text,
        bg=bg, fg="#ffffff",
        font=("Segoe UI Semibold", 12),
        padx=16, pady=13,
        anchor="center",
        cursor="hand2",
    )
    lbl.pack(fill="x")

    def on_enter(_):
        frame.config(bg=hover_bg)
        lbl.config(bg=hover_bg)

    def on_leave(_):
        frame.config(bg=bg)
        lbl.config(bg=bg)

    def on_click(_):
        command()

    for widget in (frame, lbl):
        widget.bind("<Enter>",    on_enter)
        widget.bind("<Leave>",    on_leave)
        widget.bind("<Button-1>", on_click)

    return frame


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("🔐  Password Generator")
        self.configure(bg=C["bg"])
        self.resizable(True, True)
        self.minsize(860, 640)

        # State vars
        self.sv_length  = tk.StringVar(value="16")
        self.bv_upper   = tk.BooleanVar(value=True)
        self.bv_lower   = tk.BooleanVar(value=True)
        self.bv_digits  = tk.BooleanVar(value=True)
        self.bv_symbols = tk.BooleanVar(value=True)
        self.bv_ambig   = tk.BooleanVar(value=False)
        self.bv_repeat  = tk.BooleanVar(value=False)
        self.bv_enforce = tk.BooleanVar(value=True)
        self.bv_secure  = tk.BooleanVar(value=True)
        self.sv_exclude = tk.StringVar()
        self.sv_qty     = tk.StringVar(value="1")
        self.sv_preset  = tk.StringVar(value="Full (recommended)")

        self._build_ui()
        self._on_change()

    # ── UI helpers ────────────────────────────────────────────────────

    def _card(self, parent, title, pady_top=0):
        wrap = tk.Frame(parent, bg=C["surface"],
                        highlightthickness=1,
                        highlightbackground=C["border"])
        wrap.pack(fill="x", pady=(pady_top, 8))
        tk.Label(wrap, text=title, bg=C["surface"],
                 fg=C["fg_dim"], font=C["head"]).pack(
                 anchor="w", padx=14, pady=(10, 2))
        inner = tk.Frame(wrap, bg=C["surface"])
        inner.pack(fill="x", padx=14, pady=(0, 12))
        return inner

    def _check(self, parent, text, var):
        tk.Checkbutton(
            parent, text=text, variable=var,
            command=self._on_change,
            bg=C["surface"], fg=C["fg"],
            selectcolor=C["accent"],
            activebackground=C["surface"],
            activeforeground=C["fg"],
            font=C["ui"],
        ).pack(anchor="w", pady=1)

    # ── Build UI ──────────────────────────────────────────────────────

    def _build_ui(self):
        # Top accent stripe
        tk.Frame(self, bg=C["accent"], height=4).pack(fill="x")

        # Header
        hdr = tk.Frame(self, bg=C["bg"], pady=14)
        hdr.pack(fill="x", padx=24)
        tk.Label(hdr, text="🔐", bg=C["bg"], fg=C["accent"],
                 font=("Segoe UI", 20)).pack(side="left")
        tk.Label(hdr, text="  Password Generator",
                 bg=C["bg"], fg=C["fg"], font=C["title"]).pack(side="left")
        tk.Label(hdr, text="Cryptographically secure · 7 learning objectives",
                 bg=C["bg"], fg=C["fg_dim"], font=C["ui_sm"]).pack(side="right")

        # Two-column body
        body = tk.Frame(self, bg=C["bg"])
        body.pack(fill="both", expand=True, padx=24, pady=(0, 16))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)

        left  = tk.Frame(body, bg=C["bg"])
        right = tk.Frame(body, bg=C["bg"])
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        right.grid(row=0, column=1, sticky="nsew")

        self._build_output(left)
        self._build_length(left)
        self._build_charset(left)
        self._build_options(left)
        self._build_buttons(left)

        self._build_strength(right)
        self._build_batch(right)

    def _build_output(self, parent):
        inner = self._card(parent, "Generated password")
        self.sv_pwd = tk.StringVar()
        tk.Entry(
            inner, textvariable=self.sv_pwd,
            font=C["mono"], bg=C["input"], fg="#67e8f9",
            insertbackground=C["fg"], relief="flat",
            highlightthickness=1, highlightbackground=C["border"],
            highlightcolor=C["accent"],
            justify="center", state="readonly",
            readonlybackground=C["input"],
        ).pack(fill="x", ipady=12)

    def _build_length(self, parent):
        inner = self._card(parent, "Length")
        row = tk.Frame(inner, bg=C["surface"])
        row.pack(fill="x")

        self.lbl_len = tk.Label(row, text="16", width=4,
                                bg=C["accent"], fg="white",
                                font=("Segoe UI Semibold", 12))
        self.lbl_len.pack(side="left", padx=(0, 8))

        self.slider = tk.Scale(
            row, from_=4, to=128,
            orient="horizontal",
            bg=C["surface"], fg=C["fg"],
            troughcolor=C["border"],
            highlightthickness=0, bd=0,
            activebackground=C["accent"],
            showvalue=False,
            command=self._on_slider,
        )
        self.slider.set(16)
        self.slider.pack(side="left", fill="x", expand=True)

        self.entry_len = tk.Entry(
            row, textvariable=self.sv_length, width=5,
            bg=C["input"], fg=C["fg"], relief="flat",
            font=C["ui"], insertbackground=C["fg"],
            justify="center",
            highlightthickness=1, highlightbackground=C["border"],
        )
        self.entry_len.pack(side="left", padx=(8, 0))
        self.entry_len.bind("<Return>",   lambda e: self._on_manual_len())
        self.entry_len.bind("<FocusOut>", lambda e: self._on_manual_len())

        # Quick-set
        qrow = tk.Frame(inner, bg=C["surface"])
        qrow.pack(fill="x", pady=(6, 0))
        tk.Label(qrow, text="Quick:", bg=C["surface"],
                 fg=C["fg_dim"], font=C["ui_sm"]).pack(side="left", padx=(0, 4))
        for v in (8, 12, 16, 20, 24, 32, 64):
            tk.Button(
                qrow, text=str(v), bg=C["border"], fg=C["fg"],
                relief="flat", font=C["ui_sm"], cursor="hand2",
                command=lambda x=v: self._set_length(x),
            ).pack(side="left", padx=2)

        self.lbl_len_err = tk.Label(inner, text="", bg=C["surface"],
                                    fg="#ef4444", font=C["ui_sm"])
        self.lbl_len_err.pack(anchor="w")

    def _build_charset(self, parent):
        inner = self._card(parent, "Character types  — Objective 3 & 7")

        # Preset dropdown
        prow = tk.Frame(inner, bg=C["surface"])
        prow.pack(fill="x", pady=(0, 8))
        tk.Label(prow, text="Preset:", bg=C["surface"],
                 fg=C["fg_dim"], font=C["ui_sm"]).pack(side="left")
        cmb = ttk.Combobox(
            prow, textvariable=self.sv_preset,
            values=list(CharacterSets.PRESETS.keys()),
            state="readonly", width=24, font=C["ui"],
        )
        cmb.pack(side="left", padx=(6, 0))
        cmb.bind("<<ComboboxSelected>>", self._apply_preset)
        style = ttk.Style()
        style.theme_use("default")
        style.configure("TCombobox",
                        fieldbackground=C["input"],
                        background=C["border"],
                        foreground=C["fg"],
                        selectbackground=C["accent"],
                        selectforeground=C["fg"])

        self._check(inner, "  ABC   Uppercase letters (A–Z)", self.bv_upper)
        self._check(inner, "  abc   Lowercase letters (a–z)", self.bv_lower)
        self._check(inner, "  123   Digits (0–9)",            self.bv_digits)
        self._check(inner, "  !@#   Symbols ( !@#$%^&*… )",  self.bv_symbols)

        tk.Label(inner, text="Exclude specific characters:",
                 bg=C["surface"], fg=C["fg_dim"],
                 font=C["ui_sm"]).pack(anchor="w", pady=(8, 2))
        tk.Entry(
            inner, textvariable=self.sv_exclude,
            bg=C["input"], fg=C["fg"], relief="flat",
            insertbackground=C["fg"], font=C["ui"],
            highlightthickness=1, highlightbackground=C["border"],
        ).pack(fill="x", ipady=4)
        self.sv_exclude.trace_add("write", lambda *_: self._on_change())

    def _build_options(self, parent):
        inner = self._card(parent, "Security options  — Objective 5")
        self._check(inner, "  No repeated characters",                    self.bv_repeat)
        self._check(inner, "  Enforce one char from each enabled type",   self.bv_enforce)
        self._check(inner, "  Exclude ambiguous chars (O, 0, I, l, 1)",  self.bv_ambig)
        self._check(inner, "  Use cryptographically secure RNG (secrets)",self.bv_secure)

        qrow = tk.Frame(inner, bg=C["surface"])
        qrow.pack(fill="x", pady=(8, 0))
        tk.Label(qrow, text="Batch quantity (1–100):",
                 bg=C["surface"], fg=C["fg_dim"],
                 font=C["ui_sm"]).pack(side="left")
        tk.Spinbox(qrow, from_=1, to=100, textvariable=self.sv_qty,
                   width=6, bg=C["input"], fg=C["fg"],
                   relief="flat", font=C["ui"],
                   buttonbackground=C["border"]).pack(side="left", padx=8)

    def _build_buttons(self, parent):
        """
        2x2 colour grid of action buttons.
        Uses tk.Label inside tk.Frame — guaranteed colour on macOS, Windows, Linux.
        """
        # Divider
        tk.Frame(parent, bg="#3f3f46", height=1).pack(fill="x", pady=(6, 10))

        # Section label
        tk.Label(parent, text="ACTIONS", bg=C["bg"], fg=C["fg_dim"],
                 font=("Segoe UI Semibold", 8)).pack(anchor="w", pady=(0, 6))

        GRID = [
            # Row 0
            [
                ("⟳   Generate",    "#7c3aed", "#a855f7", self._generate),
                ("📋  Copy",         "#0891b2", "#0ea5e9", self._copy_single),
            ],
            # Row 1
            [
                ("📄  Batch & Copy", "#16a34a", "#22c55e", self._batch_copy),
                ("🗑   Clear",        "#dc2626", "#ef4444", self._clear),
            ],
        ]

        for row_specs in GRID:
            row_frame = tk.Frame(parent, bg=C["bg"])
            row_frame.pack(fill="x", pady=(0, 6))
            row_frame.columnconfigure(0, weight=1)
            row_frame.columnconfigure(1, weight=1)

            for col_idx, (label, bg_col, hover_col, cmd) in enumerate(row_specs):
                # Outer coloured frame acts as the visible button body
                cell = tk.Frame(
                    row_frame,
                    bg=bg_col,
                    highlightthickness=2,
                    highlightbackground=hover_col,
                    cursor="hand2",
                )
                cell.grid(row=0, column=col_idx, sticky="nsew",
                          padx=(0 if col_idx == 0 else 4, 0))

                lbl = tk.Label(
                    cell,
                    text=label,
                    bg=bg_col,
                    fg="#ffffff",
                    font=("Segoe UI Semibold", 12),
                    padx=10, pady=14,
                    anchor="center",
                    cursor="hand2",
                )
                lbl.pack(fill="x")

                def on_enter(e, c=cell, l=lbl, h=hover_col):
                    c.config(bg=h, highlightbackground="#ffffff")
                    l.config(bg=h)

                def on_leave(e, c=cell, l=lbl, b=bg_col, h=hover_col):
                    c.config(bg=b, highlightbackground=h)
                    l.config(bg=b)

                def on_click(e, fn=cmd):
                    fn()

                for w in (cell, lbl):
                    w.bind("<Enter>",    on_enter)
                    w.bind("<Leave>",    on_leave)
                    w.bind("<Button-1>", on_click)


    def _build_strength(self, parent):
        inner = self._card(parent, "Strength analysis  — Objective 5")

        self.canvas_bar = tk.Canvas(inner, height=14, bg=C["border"],
                                    highlightthickness=0)
        self.canvas_bar.pack(fill="x")
        self.bar_rect = self.canvas_bar.create_rectangle(
            0, 0, 0, 14, fill=C["accent"], width=0)

        lrow = tk.Frame(inner, bg=C["surface"])
        lrow.pack(fill="x", pady=(6, 0))
        self.lbl_score = tk.Label(lrow, text="—", bg=C["surface"],
                                  fg=C["fg"],
                                  font=("Segoe UI Semibold", 14))
        self.lbl_score.pack(side="left")
        self.lbl_slabel = tk.Label(lrow, text="", bg=C["surface"],
                                   fg=C["fg_dim"], font=C["ui"])
        self.lbl_slabel.pack(side="left", padx=8)

        self.txt_checks = tk.Text(
            inner, height=10, bg=C["input"], fg=C["fg"],
            font=C["ui_sm"], relief="flat", state="disabled",
            wrap="none", bd=0, highlightthickness=0,
        )
        sb = tk.Scrollbar(inner, command=self.txt_checks.yview,
                          bg=C["border"], troughcolor=C["border"])
        self.txt_checks.config(yscrollcommand=sb.set)
        self.txt_checks.pack(side="left", fill="both", expand=True, pady=(4, 0))
        sb.pack(side="right", fill="y", pady=(4, 0))

    def _build_batch(self, parent):
        inner = self._card(parent, "Batch output  — Objective 6")
        self.txt_batch = tk.Text(
            inner, height=14, bg=C["input"], fg="#67e8f9",
            font=("Courier New", 10), relief="flat",
            state="disabled", wrap="none",
            bd=0, highlightthickness=0,
        )
        sb2 = tk.Scrollbar(inner, command=self.txt_batch.yview,
                           bg=C["border"], troughcolor=C["border"])
        self.txt_batch.config(yscrollcommand=sb2.set)
        self.txt_batch.pack(side="left", fill="both", expand=True)
        sb2.pack(side="right", fill="y")

    # ── Event handlers ────────────────────────────────────────────────

    def _on_slider(self, val):
        v = int(float(val))
        self.sv_length.set(str(v))
        self.lbl_len.config(text=str(v))
        self._on_change()

    def _on_manual_len(self):
        ok, err, n = Validator.length(self.sv_length.get())
        if ok:
            self.slider.set(n)
            self.lbl_len.config(text=str(n))
            self.lbl_len_err.config(text="")
        else:
            self.lbl_len_err.config(text=err)
        self._on_change()

    def _set_length(self, val):
        self.sv_length.set(str(val))
        self.slider.set(val)
        self.lbl_len.config(text=str(val))
        self.lbl_len_err.config(text="")
        self._on_change()

    def _apply_preset(self, _=None):
        cfg = CharacterSets.PRESETS.get(self.sv_preset.get(), {})
        if cfg:
            self.bv_upper.set(cfg["upper"])
            self.bv_lower.set(cfg["lower"])
            self.bv_digits.set(cfg["digits"])
            self.bv_symbols.set(cfg["symbols"])
        self._on_change()

    def _on_change(self, *_):
        pwd = self._make_one()
        if pwd:
            self.sv_pwd.set(pwd)
            self._update_strength(pwd)

    def _make_one(self):
        ok, err, length = Validator.length(self.sv_length.get())
        if not ok:
            self.lbl_len_err.config(text=err)
            return ""
        self.lbl_len_err.config(text="")

        pool = CharacterSets.build(
            upper=self.bv_upper.get(), lower=self.bv_lower.get(),
            digits=self.bv_digits.get(), symbols=self.bv_symbols.get(),
            exclude_ambiguous=self.bv_ambig.get(),
            custom_exclude=self.sv_exclude.get(),
        )
        ok, err = Validator.charset(pool, length, self.bv_repeat.get())
        if not ok:
            self.sv_pwd.set("")
            self._update_strength("")
            return ""

        try:
            return PasswordEngine.generate(
                length=length, pool=pool,
                enforce_types=self.bv_enforce.get(),
                no_repeat=self.bv_repeat.get(),
                upper=self.bv_upper.get(),
                lower=self.bv_lower.get(),
                digits=self.bv_digits.get(),
                symbols=self.bv_symbols.get(),
                secure=self.bv_secure.get(),
            )
        except ValueError as exc:
            messagebox.showerror("Cannot Generate", str(exc))
            return ""

    def _generate(self):
        ok, err, qty = Validator.quantity(self.sv_qty.get())
        if not ok:
            messagebox.showwarning("Invalid quantity", err)
            return
        passwords = []
        for _ in range(qty):
            p = self._make_one()
            if not p: return
            passwords.append(p)
        self.sv_pwd.set(passwords[0])
        self._update_strength(passwords[0])
        self.txt_batch.config(state="normal")
        self.txt_batch.delete("1.0", "end")
        self.txt_batch.insert("end", "\n".join(passwords))
        self.txt_batch.config(state="disabled")

    def _copy_single(self):
        pwd = self.sv_pwd.get()
        if not pwd:
            messagebox.showwarning("Nothing to copy", "Generate a password first.")
            return
        if Clipboard.copy(pwd, self):
            self._toast("✔  Password copied to clipboard")
        else:
            messagebox.showerror("Clipboard error",
                                 "Run:  pip install pyperclip")

    def _batch_copy(self):
        self._generate()
        content = self.txt_batch.get("1.0", "end").strip()
        if content and Clipboard.copy(content, self):
            self._toast("✔  All passwords copied to clipboard")

    def _clear(self):
        self.sv_pwd.set("")
        self.txt_batch.config(state="normal")
        self.txt_batch.delete("1.0", "end")
        self.txt_batch.config(state="disabled")
        self._update_strength("")

    def _update_strength(self, pwd):
        r = StrengthMeter.analyse(pwd)
        self.canvas_bar.update_idletasks()
        w = self.canvas_bar.winfo_width()
        fw = int(w * r["score"] / 100)
        self.canvas_bar.coords(self.bar_rect, 0, 0, fw, 14)
        self.canvas_bar.itemconfig(
            self.bar_rect,
            fill=r["color"] if r["score"] else C["border"])
        self.lbl_score.config(
            text=f"{r['score']}%" if r["score"] else "—",
            fg=r["color"] if r["score"] else C["fg_dim"])
        self.lbl_slabel.config(
            text=r["label"] if r["score"] else "")
        self.txt_checks.config(state="normal")
        self.txt_checks.delete("1.0", "end")
        self.txt_checks.insert("end", "\n".join(r["checks"]))
        self.txt_checks.config(state="disabled")

    def _toast(self, msg, ms=2200):
        t = tk.Toplevel(self)
        t.overrideredirect(True)
        t.configure(bg="#15803d")
        self.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 340) // 2
        y = self.winfo_y() + 24
        t.geometry(f"340x38+{x}+{y}")
        tk.Label(t, text=msg, bg="#15803d", fg="white",
                 font=("Segoe UI Semibold", 10)).pack(expand=True)
        t.after(ms, t.destroy)


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app = App()
    app.mainloop()