
"""
╔══════════════════════════════════════════════════════════════╗
║         PRIVACRYPT  —  GUI Front-end                         ║
╚══════════════════════════════════════════════════════════════╝
Run:      python vault_app.py
Requires: pip install cryptography tkinterdnd2 (tkinterdnd2 optional)
"""

import io
import os
import datetime
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    DND_AVAILABLE = True
except ImportError:
    DND_AVAILABLE = False

from VaultCore import (
    VAULT_EXT, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE,
    KEY_INFO_FILE, KEY_LIFETIME_DAYS, KEY_LIFETIME_MINUTES,
    generate_keys, load_public_key,
    lock_file, unlock_file, collect_files, check_vault_integrity,
    _encrypt_one, _secure_delete,
    assert_key_fresh_for_encrypt,
    write_key_info, key_is_expired, fmt_key_age,
    load_history, save_history, add_history, flush_history_batch,
    fmt_bytes,
)

# ══════════════════════════════════════════════════════════════
#  THEME
# ══════════════════════════════════════════════════════════════

DARK_BG   = "#1a1a2e"
PANEL_BG  = "#16213e"
CARD_BG   = "#0f3460"
ACCENT    = "#e94560"
ACCENT2   = "#00b4d8"
SUCCESS   = "#06d6a0"
WARNING   = "#ffd166"
DANGER    = "#ff6b6b"
TEXT_MAIN = "#eaeaea"
TEXT_SUB  = "#a0a8b8"
FONT_HEAD = ("Segoe UI", 11, "bold")
FONT_BODY = ("Segoe UI", 10)
FONT_MONO = ("Consolas", 9)
FONT_SM   = ("Segoe UI", 9)


# ══════════════════════════════════════════════════════════════
#  PASSWORD DIALOG
# ══════════════════════════════════════════════════════════════

class PasswordDialog(tk.Toplevel):
    def __init__(self, parent, title, prompt, confirm=False):
        super().__init__(parent)
        self.title(title)
        self.configure(bg=DARK_BG)
        self.resizable(False, False)
        self.result = None
        self._confirm = confirm
        self.transient(parent)
        self.grab_set()

        tk.Label(self, text=prompt, font=FONT_BODY, bg=DARK_BG, fg=TEXT_MAIN,
                 wraplength=340, justify="left").pack(padx=24, pady=(20, 8))
        tk.Label(self, text="Password:", font=FONT_BODY,
                 bg=DARK_BG, fg=TEXT_SUB, anchor="w").pack(fill="x", padx=24)
        self._v1 = tk.StringVar()
        self._e1 = tk.Entry(self, textvariable=self._v1, show="*", font=FONT_MONO,
                            bg="#0a1628", fg=TEXT_MAIN, insertbackground=TEXT_MAIN,
                            relief="flat", bd=6)
        self._e1.pack(fill="x", padx=24, pady=(2, 8))

        if confirm:
            tk.Label(self, text="Confirm password:", font=FONT_BODY,
                     bg=DARK_BG, fg=TEXT_SUB, anchor="w").pack(fill="x", padx=24)
            self._v2 = tk.StringVar()
            self._e2 = tk.Entry(self, textvariable=self._v2, show="*", font=FONT_MONO,
                                bg="#0a1628", fg=TEXT_MAIN, insertbackground=TEXT_MAIN,
                                relief="flat", bd=6)
            self._e2.pack(fill="x", padx=24, pady=(2, 8))

        self._show = tk.BooleanVar(value=False)
        tk.Checkbutton(self, text="Show password", variable=self._show,
                       command=self._toggle, bg=DARK_BG, fg=TEXT_SUB,
                       selectcolor=CARD_BG, activebackground=DARK_BG,
                       activeforeground=TEXT_MAIN, font=FONT_SM).pack(anchor="w", padx=24)

        self._err = tk.Label(self, text="", font=FONT_SM, bg=DARK_BG, fg=ACCENT)
        self._err.pack(padx=24, pady=(4, 0))

        bf = tk.Frame(self, bg=DARK_BG)
        bf.pack(fill="x", padx=24, pady=16)
        self._mkbtn(bf, "OK",     self._ok,     ACCENT2, DARK_BG).pack(side="left", padx=(0, 8))
        self._mkbtn(bf, "Cancel", self._cancel, CARD_BG, TEXT_SUB).pack(side="left")

        self._e1.focus_set()
        self.bind("<Return>", lambda e: self._ok())
        self.bind("<Escape>", lambda e: self._cancel())
        self.update_idletasks()
        px = parent.winfo_rootx() + (parent.winfo_width()  - self.winfo_width())  // 2
        py = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{px}+{py}")
        self.wait_window(self)

    def _mkbtn(self, p, t, c, bg, fg):
        b = tk.Button(p, text=t, command=c, font=FONT_HEAD,
                      bg=bg, fg=fg, relief="flat", bd=0, cursor="hand2", padx=18, pady=6)
        b.bind("<Enter>", lambda e: b.config(bg=fg, fg=bg))
        b.bind("<Leave>", lambda e: b.config(bg=bg, fg=fg))
        return b

    def _toggle(self):
        ch = "" if self._show.get() else "*"
        self._e1.config(show=ch)
        if self._confirm: self._e2.config(show=ch)

    def _ok(self):
        p = self._v1.get()
        if not p:
            self._err.config(text="Password cannot be empty."); return
        if len(p) < 6:
            self._err.config(text="Minimum 6 characters."); return
        if self._confirm and p != self._v2.get():
            self._err.config(text="Passwords do not match."); return
        self.result = p
        self.destroy()

    def _cancel(self):
        self.result = None
        self.destroy()


def ask_password(parent, title, prompt, confirm=False):
    return PasswordDialog(parent, title, prompt, confirm=confirm).result


# ══════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ══════════════════════════════════════════════════════════════

Base = TkinterDnD.Tk if DND_AVAILABLE else tk.Tk


class VaultApp(Base):
    def __init__(self):
        super().__init__()
        self.title("File Vault  —  Hybrid Encryption Suite")
        self.geometry("860x680")
        self.minsize(780, 600)
        self.configure(bg=DARK_BG)
        self.resizable(True, True)

        self.lock_src        = tk.StringVar()
        self.lock_pubkey     = tk.StringVar(value=PUBLIC_KEY_FILE)
        self.batch_folder    = tk.StringVar()
        self.batch_pubkey    = tk.StringVar(value=PUBLIC_KEY_FILE)
        self.batch_recursive = tk.BooleanVar(value=False)
        self.unlk_vault      = tk.StringVar()
        self.unlk_privkey    = tk.StringVar(value=PRIVATE_KEY_FILE)
        self.unlk_relock_pub = tk.StringVar()
        self.keygen_priv     = tk.StringVar(value=PRIVATE_KEY_FILE)
        self.keygen_pub      = tk.StringVar(value=PUBLIC_KEY_FILE)
        self.chk_path        = tk.StringVar()

        self._build_ui()
        self._check_key_age()

    # ══════════════════════════════════════════════════════════
    #  MAIN LAYOUT
    # ══════════════════════════════════════════════════════════

    def _build_ui(self):
        hdr = tk.Frame(self, bg=PANEL_BG, height=58)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="PRIVACRYPT", font=("Segoe UI", 15, "bold"),
                 bg=PANEL_BG, fg=ACCENT).pack(side="left", padx=20, pady=10)
        tk.Label(hdr, text="AES-256-GCM + RSA-2048 OAEP  |  Password-Protected  |  Batch + Recursive + Integrity Check",
                 font=FONT_SM, bg=PANEL_BG, fg=TEXT_SUB).pack(side="left")

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TNotebook",     background=DARK_BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL_BG, foreground=TEXT_SUB,
                         padding=[14, 8], font=FONT_HEAD)
        style.map("TNotebook.Tab",
                  background=[("selected", CARD_BG)],
                  foreground=[("selected", TEXT_MAIN)])
        style.configure("green.Horizontal.TProgressbar",
                         troughcolor="#0a1628", background=SUCCESS, thickness=14)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=14, pady=10)

        for attr, label in [
            ("tab_lock",      "  Lock File  "),
            ("tab_batch",     "  Batch Encrypt  "),
            ("tab_unlock",    "  Unlock File  "),
            ("tab_integrity", "  Integrity Checker  "),
            ("tab_history",   "  History  "),
            ("tab_keygen",    "  Key Pair  "),
            ("tab_info",      "  How It Works  "),
        ]:
            f = tk.Frame(nb, bg=DARK_BG)
            setattr(self, attr, f)
            nb.add(f, text=label)

        self._build_lock_tab()
        self._build_batch_tab()
        self._build_unlock_tab()
        self._build_integrity_tab()
        self._build_history_tab()
        self._build_keygen_tab()
        self._build_info_tab()

        self.status_var = tk.StringVar(value="Ready.")
        sb = tk.Frame(self, bg=PANEL_BG, height=26)
        sb.pack(fill="x", side="bottom")
        sb.pack_propagate(False)
        tk.Label(sb, textvariable=self.status_var, font=FONT_MONO,
                 bg=PANEL_BG, fg=TEXT_SUB, anchor="w").pack(fill="x", padx=10)

    # ══════════════════════════════════════════════════════════
    #  REUSABLE WIDGETS
    # ══════════════════════════════════════════════════════════

    def _card(self, parent, title=None):
        outer = tk.Frame(parent, bg=CARD_BG)
        outer.pack(fill="x", padx=18, pady=(8, 0))
        if title:
            tk.Label(outer, text=title, font=FONT_HEAD,
                     bg=CARD_BG, fg=ACCENT2).pack(anchor="w", padx=12, pady=(8, 2))
        inner = tk.Frame(outer, bg=CARD_BG)
        inner.pack(fill="x", padx=12, pady=(0, 10))
        return inner

    def _file_row(self, parent, label, var, cmd, btn="Browse..."):
        row = tk.Frame(parent, bg=CARD_BG)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=label, font=FONT_BODY, bg=CARD_BG,
                 fg=TEXT_SUB, width=13, anchor="w").pack(side="left")
        tk.Entry(row, textvariable=var, font=FONT_MONO,
                 bg="#0a1628", fg=TEXT_MAIN, insertbackground=TEXT_MAIN,
                 relief="flat", bd=4).pack(side="left", fill="x", expand=True, padx=(0, 6))
        self._btn(row, btn, cmd, color=CARD_BG, fg=ACCENT2).pack(side="right")

    def _btn(self, parent, text, cmd, color=ACCENT, fg=DARK_BG):
        b = tk.Button(parent, text=text, command=cmd, font=FONT_HEAD,
                      bg=color, fg=fg, activebackground=fg, activeforeground=color,
                      relief="flat", bd=0, cursor="hand2", padx=12, pady=5)
        b.bind("<Enter>", lambda e, b=b, c=color, f=fg: b.config(bg=f, fg=c))
        b.bind("<Leave>", lambda e, b=b, c=color, f=fg: b.config(bg=c, fg=f))
        return b

    def _log_box(self, parent, height=7):
        frame = tk.Frame(parent, bg="#0a1628")
        frame.pack(fill="both", expand=True, padx=18, pady=(6, 10))
        sb = tk.Scrollbar(frame)
        sb.pack(side="right", fill="y")
        txt = tk.Text(frame, height=height, font=FONT_MONO, bg="#0a1628", fg=SUCCESS,
                      insertbackground=SUCCESS, relief="flat", bd=6,
                      yscrollcommand=sb.set, state="disabled")
        txt.pack(fill="both", expand=True)
        sb.config(command=txt.yview)
        for tag, col in [("err", DANGER), ("warn", WARNING), ("info", ACCENT2),
                          ("ok", SUCCESS), ("mute", TEXT_SUB)]:
            txt.tag_config(tag, foreground=col)
        return txt

    def _log(self, w, msg, tag=""):
        w.config(state="normal")
        w.insert("end", msg + "\n", tag)
        w.see("end")
        w.config(state="disabled")

    def _clear_log(self, w):
        w.config(state="normal")
        w.delete("1.0", "end")
        w.config(state="disabled")

    def _progress_bar(self, parent):
        pb = ttk.Progressbar(parent, style="green.Horizontal.TProgressbar",
                              orient="horizontal", mode="determinate")
        pb.pack(fill="x", padx=18, pady=(0, 4))
        return pb

    def _drop_hint(self, parent, var, filetypes="any file"):
        hint = f"Drag & drop {filetypes} here" if DND_AVAILABLE else f"Use Browse to select {filetypes}"
        lbl = tk.Label(parent, text=hint, font=FONT_SM, bg=CARD_BG,
                       fg=TEXT_SUB, relief="flat", bd=0, pady=6,
                       highlightbackground=ACCENT2, highlightthickness=1)
        lbl.pack(fill="x", pady=(4, 0))
        if DND_AVAILABLE:
            lbl.drop_target_register(DND_FILES)
            lbl.dnd_bind("<<Drop>>", lambda e: var.set(e.data.strip().strip("{}")))
        return lbl

    # ══════════════════════════════════════════════════════════
    #  KEY AGE BANNER
    # ══════════════════════════════════════════════════════════

    def _check_key_age(self):
        """
        Show/hide the advisory banner AND the hard-block banner.
        - Encrypt tab: if expired, Lock/Batch buttons are disabled + red notice shown.
        - Key Pair tab: orange banner always shows age when expired.
        Decrypt is never blocked.
        """
        expired, age_min = key_is_expired()

        # Key Pair tab banner
        if expired and age_min is not None:
            age_str = fmt_key_age(age_min)
            self._key_age_banner.config(
                text=f"⚠  Key pair is {age_str} old — consider regenerating for best security."
                     f"  (NIST SP 800-57: {KEY_LIFETIME_DAYS}-day rotation)"
            )
            self._key_age_banner.pack(fill="x", padx=18, pady=(10, 0),
                                      before=self._keygen_first_card)
        else:
            self._key_age_banner.pack_forget()

        # Lock tab block banner
        if expired and age_min is not None:
            age_str = fmt_key_age(age_min)
            self._lock_block_banner.config(
                text=f"🔒 ENCRYPTION BLOCKED — Key pair is {age_str} old (limit: {KEY_LIFETIME_DAYS} days).\n"
                     "   Go to the Key Pair tab and generate a new key pair to resume encrypting.\n"
                     "   Decryption is unaffected — you can still recover your files."
            )
            self._lock_block_banner.pack(fill="x", padx=18, pady=(10, 0),
                                         before=self._lock_first_card)
            self._lock_encrypt_btn.config(state="disabled")

            # Batch tab block banner
            self._batch_block_banner.config(
                text=f"🔒 ENCRYPTION BLOCKED — Key pair is {age_str} old. Regenerate keys first."
            )
            self._batch_block_banner.pack(fill="x", padx=18, pady=(10, 0),
                                          before=self._batch_first_card)
            self._batch_encrypt_btn.config(state="disabled")
        else:
            self._lock_block_banner.pack_forget()
            self._lock_encrypt_btn.config(state="normal")
            self._batch_block_banner.pack_forget()
            self._batch_encrypt_btn.config(state="normal")

    # ══════════════════════════════════════════════════════════
    #  LOCK TAB
    # ══════════════════════════════════════════════════════════

    def _build_lock_tab(self):
        p = self.tab_lock

        # Block banner (hidden until key expires)
        self._lock_block_banner = tk.Label(
            p, text="", font=("Segoe UI", 10, "bold"),
            bg="#3a0000", fg=DANGER, relief="flat", bd=0,
            pady=8, padx=12, anchor="w", justify="left",
            highlightbackground=DANGER, highlightthickness=1,
        )

        tk.Label(p, text="Encrypt a single file into a .vault archive",
                 font=FONT_BODY, bg=DARK_BG, fg=TEXT_SUB).pack(anchor="w", padx=18, pady=(12, 0))

        c1 = self._card(p, "File to encrypt")
        self._lock_first_card = c1.master
        self._file_row(c1, "File:", self.lock_src,
                       lambda: self.lock_src.set(
                           filedialog.askopenfilename(title="Select file to encrypt")
                           or self.lock_src.get()))
        self._drop_hint(c1, self.lock_src, "any file")

        c2 = self._card(p, "Public key (.pem)  —  safe to share")
        self._file_row(c2, "Public key:", self.lock_pubkey,
                       lambda: self.lock_pubkey.set(
                           filedialog.askopenfilename(
                               title="Select public key",
                               filetypes=[("PEM", "*.pem"), ("All", "*.*")])
                           or self.lock_pubkey.get()))

        badges = self._card(p, "Encryption layers")
        brow = tk.Frame(badges, bg=CARD_BG)
        brow.pack(fill="x")
        for label, detail, col in [
            ("AES-256-GCM",   "Encrypts the file",    SUCCESS),
            ("RSA-2048 OAEP", "Wraps the AES key",    ACCENT2),
            ("GCM Auth Tag",  "Tamper detection",      WARNING),
            ("SHA-256",       "Integrity fingerprint", "#b388ff"),
        ]:
            b = tk.Frame(brow, bg=col)
            b.pack(side="left", padx=(0, 8), pady=4, ipadx=8, ipady=5)
            tk.Label(b, text=label,  font=("Segoe UI", 9, "bold"), bg=col, fg=DARK_BG).pack()
            tk.Label(b, text=detail, font=("Segoe UI", 8),          bg=col, fg=DARK_BG).pack()

        self.lock_shred = tk.BooleanVar(value=False)
        shred_row = tk.Frame(p, bg=DARK_BG)
        shred_row.pack(fill="x", padx=18, pady=(4, 0))
        tk.Checkbutton(
            shred_row,
            text="Secure-delete original after encryption  (3-pass overwrite — HDD-safe)",
            variable=self.lock_shred,
            bg=DARK_BG, fg=WARNING, selectcolor="#0a1628",
            activebackground=DARK_BG, activeforeground=WARNING, font=FONT_SM,
        ).pack(side="left")

        bf = tk.Frame(p, bg=DARK_BG)
        bf.pack(fill="x", padx=18, pady=8)
        self._lock_encrypt_btn = self._btn(bf, "Lock / Encrypt File", self._do_lock,
                                           color=ACCENT, fg="#fff")
        self._lock_encrypt_btn.pack(side="left")
        self.lock_log = self._log_box(p)

    def _do_lock(self):
        src = self.lock_src.get().strip()
        pub = self.lock_pubkey.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showerror("Error", "Please select a valid file to encrypt."); return
        if not os.path.isfile(pub):
            messagebox.showerror("Error", f"Public key not found:\n{pub}"); return
        if self.lock_shred.get():
            if not messagebox.askyesno("Confirm Secure Delete",
                    f"Original will be permanently shredded after encryption:\n\n{src}"
                    "\n\nThis cannot be undone. Proceed?"):
                return
        self._clear_log(self.lock_log)
        self._log(self.lock_log, "Starting encryption...", "info")
        self.status_var.set("Encrypting...")
        threading.Thread(target=self._lock_worker, args=(src, pub), daemon=True).start()

    def _lock_worker(self, src, pub):
        try:
            self._log(self.lock_log, f"  Source  : {os.path.basename(src)}", "mute")
            self._log(self.lock_log, "  Generating AES-256 session key...", "mute")
            self._log(self.lock_log, "  Computing SHA-256 fingerprint...", "mute")
            self._log(self.lock_log, "  Encrypting with AES-256-GCM...", "mute")
            vp, os_, vs, fh = lock_file(src, pub)   # raises ValueError if key expired
            self._log(self.lock_log, "  Wrapping key with RSA-2048 OAEP...", "mute")
            self._log(self.lock_log, "  Writing .vault file...", "mute")
            self._log(self.lock_log, "", "")
            self._log(self.lock_log, f"[+] Done!  ->  {os.path.basename(vp)}", "ok")
            self._log(self.lock_log, f"    Original: {fmt_bytes(os_)}  |  Vault: {fmt_bytes(vs)}", "mute")
            self._log(self.lock_log, f"    SHA-256 : {fh[:32]}...", "mute")
            if self.lock_shred.get():
                self._log(self.lock_log, "  Secure-deleting original (3-pass)...", "mute")
                _secure_delete(src)
                self._log(self.lock_log, "[+] Original shredded — only .vault remains.", "ok")
                add_history("Lock", os.path.basename(src), "Success",
                            f"vault: {os.path.basename(vp)} | original shredded")
            else:
                add_history("Lock", os.path.basename(src), "Success", f"vault: {os.path.basename(vp)}")
            self.status_var.set(f"Encrypted -> {vp}")
            messagebox.showinfo("Encrypted", f"Vault file created:\n{vp}")
        except Exception as e:
            self._log(self.lock_log, f"[!] Error: {e}", "err")
            add_history("Lock", os.path.basename(src), "Failed", str(e))
            self.status_var.set("Encryption failed.")
            messagebox.showerror("Error", str(e))

    # ══════════════════════════════════════════════════════════
    #  BATCH TAB
    # ══════════════════════════════════════════════════════════

    def _build_batch_tab(self):
        p = self.tab_batch

        self._batch_block_banner = tk.Label(
            p, text="", font=("Segoe UI", 10, "bold"),
            bg="#3a0000", fg=DANGER, relief="flat", bd=0,
            pady=8, padx=12, anchor="w",
            highlightbackground=DANGER, highlightthickness=1,
        )

        tk.Label(p, text="Encrypt files in a folder — flat or recursive (all subdirectories)",
                 font=FONT_BODY, bg=DARK_BG, fg=TEXT_SUB).pack(anchor="w", padx=18, pady=(12, 0))

        c1 = self._card(p, "Folder to encrypt")
        self._batch_first_card = c1.master
        self._file_row(c1, "Folder:", self.batch_folder,
                       lambda: self.batch_folder.set(
                           filedialog.askdirectory(title="Select folder to encrypt")
                           or self.batch_folder.get()))

        opt_row = tk.Frame(c1, bg=CARD_BG)
        opt_row.pack(fill="x", pady=(4, 0))
        self._rec_cb = tk.Checkbutton(
            opt_row, text="Recursive — include all subdirectories",
            variable=self.batch_recursive, command=self._on_recursive_toggle,
            bg=CARD_BG, fg=TEXT_MAIN, selectcolor="#0a1628",
            activebackground=CARD_BG, activeforeground=TEXT_MAIN, font=FONT_BODY,
        )
        self._rec_cb.pack(side="left")
        tk.Button(opt_row, text="Preview file count", command=self._preview_file_count,
                  font=FONT_SM, bg="#0a1628", fg=ACCENT2,
                  relief="flat", bd=0, cursor="hand2", padx=8, pady=3,
                  ).pack(side="left", padx=(14, 0))

        self._preview_label = tk.Label(c1, text="", font=FONT_SM, bg=CARD_BG, fg=WARNING, anchor="w")
        self._preview_label.pack(fill="x", pady=(2, 0))

        self._depth_frame = tk.Frame(c1, bg=CARD_BG)
        self._depth_frame.pack(fill="x", pady=(2, 0))
        tk.Label(self._depth_frame, text="Max depth (0 = unlimited):",
                 font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB).pack(side="left")
        self._depth_var = tk.IntVar(value=0)
        tk.Spinbox(self._depth_frame, from_=0, to=99, width=4,
                   textvariable=self._depth_var, font=FONT_MONO, bg="#0a1628", fg=TEXT_MAIN,
                   buttonbackground=CARD_BG, relief="flat").pack(side="left", padx=6)
        tk.Label(self._depth_frame, text="(1 = only immediate subfolders)",
                 font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB).pack(side="left")
        self._depth_frame.pack_forget()

        tk.Label(c1, text="Existing .vault files are always skipped.",
                 font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB).pack(anchor="w", pady=(4, 0))

        c2 = self._card(p, "Public key (.pem)")
        self._file_row(c2, "Public key:", self.batch_pubkey,
                       lambda: self.batch_pubkey.set(
                           filedialog.askopenfilename(
                               title="Select public key",
                               filetypes=[("PEM", "*.pem"), ("All", "*.*")])
                           or self.batch_pubkey.get()))

        self.batch_shred = tk.BooleanVar(value=False)
        shred_row = tk.Frame(p, bg=DARK_BG)
        shred_row.pack(fill="x", padx=18, pady=(4, 0))
        tk.Checkbutton(
            shred_row,
            text="Secure-delete each original after encryption  (3-pass overwrite — HDD-safe)",
            variable=self.batch_shred,
            bg=DARK_BG, fg=WARNING, selectcolor="#0a1628",
            activebackground=DARK_BG, activeforeground=WARNING, font=FONT_SM,
        ).pack(side="left")

        bf = tk.Frame(p, bg=DARK_BG)
        bf.pack(fill="x", padx=18, pady=8)
        self._batch_encrypt_btn = self._btn(bf, "Batch Encrypt Folder", self._do_batch,
                                            color=WARNING, fg=DARK_BG)
        self._batch_encrypt_btn.pack(side="left")

        prog_frame = tk.Frame(p, bg=DARK_BG)
        prog_frame.pack(fill="x", padx=18, pady=(0, 4))
        self.batch_progress_label = tk.Label(prog_frame, text="", font=FONT_SM,
                                              bg=DARK_BG, fg=TEXT_SUB, anchor="w")
        self.batch_progress_label.pack(fill="x")
        self.batch_pb  = self._progress_bar(p)
        self.batch_log = self._log_box(p, height=8)

    def _on_recursive_toggle(self):
        if self.batch_recursive.get():
            self._depth_frame.pack(fill="x", pady=(2, 0))
        else:
            self._depth_frame.pack_forget()
        self._preview_label.config(text="")

    def _preview_file_count(self):
        folder = self.batch_folder.get().strip()
        if not folder or not os.path.isdir(folder):
            self._preview_label.config(text="Select a valid folder first.", fg=DANGER); return
        recursive = self.batch_recursive.get()
        max_depth = self._depth_var.get() if recursive else 0
        files     = self._collect_with_depth(folder, recursive, max_depth)
        n         = len(files)
        mode_label = (f"recursive (max depth: {'unlimited' if max_depth == 0 else max_depth})"
                      if recursive else "flat (top-level only)")
        self._preview_label.config(
            text=f"  {n} file(s) would be encrypted  [{mode_label}]",
            fg=WARNING if n > 0 else TEXT_SUB)

    def _collect_with_depth(self, folder: str, recursive: bool, max_depth: int) -> list:
        if not recursive:
            return collect_files(folder, recursive=False)
        if max_depth == 0:
            return collect_files(folder, recursive=True)
        files = []
        root_depth = folder.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(folder):
            current_depth = dirpath.rstrip(os.sep).count(os.sep) - root_depth
            if current_depth >= max_depth:
                dirnames.clear()
            dirnames.sort()
            for fname in sorted(filenames):
                if not fname.endswith(VAULT_EXT):
                    files.append(os.path.join(dirpath, fname))
        return files

    def _do_batch(self):
        folder = self.batch_folder.get().strip()
        pub    = self.batch_pubkey.get().strip()
        if not folder or not os.path.isdir(folder):
            messagebox.showerror("Error", "Please select a valid folder."); return
        if not os.path.isfile(pub):
            messagebox.showerror("Error", f"Public key not found:\n{pub}"); return

        recursive = self.batch_recursive.get()
        max_depth = self._depth_var.get() if recursive else 0

        if recursive:
            files = self._collect_with_depth(folder, recursive, max_depth)
            n = len(files)
            if n == 0:
                messagebox.showinfo("Nothing to encrypt",
                                    "No encryptable files found under that folder."); return
            depth_msg  = "unlimited depth" if max_depth == 0 else f"max depth {max_depth}"
            shred_note = "\n⚠ Originals will be secure-deleted." if self.batch_shred.get() else ""
            if not messagebox.askyesno("Confirm Recursive Encrypt",
                    f"This will encrypt {n} file(s) in:\n{folder}\n\n"
                    f"Mode: recursive ({depth_msg}){shred_note}\n\nProceed?"):
                return

        self._clear_log(self.batch_log)
        self.batch_pb["value"] = 0
        self._preview_label.config(text="")
        mode_txt = (f"recursive (depth {'unlimited' if max_depth == 0 else max_depth})"
                    if recursive else "flat")
        self._log(self.batch_log, f"Batch encrypting [{mode_txt}]: {folder}", "info")
        self.status_var.set("Batch encrypting...")
        threading.Thread(target=self._batch_worker,
                         args=(folder, pub, recursive, max_depth), daemon=True).start()

    def _batch_worker(self, folder, pub, recursive, max_depth):
        def progress(cur, total, rel_path):
            pct = int((cur / total) * 100) if total else 100
            self.batch_pb["value"] = pct
            self.batch_progress_label.config(
                text=(f"  {cur}/{total}  —  {rel_path}"
                      if cur < total else f"  All {total} file(s) processed."))

        shred = self.batch_shred.get()
        history_batch = []
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            # Check key age once up front for the entire batch
            assert_key_fresh_for_encrypt()

            files   = self._collect_with_depth(folder, recursive, max_depth)
            pub_key = load_public_key(pub)
            results, errors = [], []
            total = len(files)

            for i, path in enumerate(files):
                rel = os.path.relpath(path, folder)
                progress(i, total, rel)
                try:
                    vp, os_, vs, _ = _encrypt_one(path, pub_key)
                    if shred:
                        _secure_delete(path)
                        self._log(self.batch_log,
                                  f"[+] {rel}  ({fmt_bytes(os_)} -> {fmt_bytes(vs)}) [shredded]", "ok")
                        history_batch.append({"time": ts, "action": "Batch Lock", "file": rel,
                                              "status": "Success", "detail": "shredded"})
                    else:
                        self._log(self.batch_log,
                                  f"[+] {rel}  ({fmt_bytes(os_)} -> {fmt_bytes(vs)})", "ok")
                        history_batch.append({"time": ts, "action": "Batch Lock", "file": rel,
                                              "status": "Success", "detail": ""})
                    results.append((vp, os_, vs, rel))
                except Exception as exc:
                    errors.append((rel, str(exc)))
                    self._log(self.batch_log, f"[!] {rel}  — {exc}", "err")
                    history_batch.append({"time": ts, "action": "Batch Lock", "file": rel,
                                          "status": "Failed", "detail": str(exc)})

            progress(total, total, "Done")
            flush_history_batch(history_batch)
            self._log(self.batch_log, "", "")
            self._log(self.batch_log,
                      f"[+] Done — {len(results)} encrypted, {len(errors)} failed.", "ok")
            summary = f"{len(results)} file(s) encrypted in:\n{folder}"
            if errors:
                summary += f"\n\n{len(errors)} file(s) failed — see log for details."
            self.status_var.set(f"Batch done — {len(results)} encrypted, {len(errors)} failed.")
            messagebox.showinfo("Batch Complete", summary)
        except Exception as e:
            flush_history_batch(history_batch)
            self._log(self.batch_log, f"[!] Fatal error: {e}", "err")
            self.status_var.set("Batch failed.")
            messagebox.showerror("Error", str(e))

    # ══════════════════════════════════════════════════════════
    #  UNLOCK TAB
    # ══════════════════════════════════════════════════════════

    def _build_unlock_tab(self):
        p = self.tab_unlock
        tk.Label(p, text="Decrypt a .vault file — requires your password + private key",
                 font=FONT_BODY, bg=DARK_BG, fg=TEXT_SUB).pack(anchor="w", padx=18, pady=(12, 0))

        c1 = self._card(p, "Vault file to decrypt")
        self._file_row(c1, "Vault file:", self.unlk_vault,
                       lambda: self.unlk_vault.set(
                           filedialog.askopenfilename(
                               title="Select .vault file",
                               filetypes=[("Vault files", "*.vault"), ("All", "*.*")])
                           or self.unlk_vault.get()))
        self._drop_hint(c1, self.unlk_vault, ".vault file")

        c2 = self._card(p, "Password-protected private key (.pem)")
        self._file_row(c2, "Private key:", self.unlk_privkey,
                       lambda: self.unlk_privkey.set(
                           filedialog.askopenfilename(
                               title="Select private key",
                               filetypes=[("PEM", "*.pem"), ("All", "*.*")])
                           or self.unlk_privkey.get()))

        c3 = self._card(p, "Public key (.pem)  —  for re-encryption after in-memory edit")
        self._file_row(c3, "Public key:", self.unlk_relock_pub,
                       lambda: self.unlk_relock_pub.set(
                           filedialog.askopenfilename(
                               title="Select public key",
                               filetypes=[("PEM", "*.pem"), ("All", "*.*")])
                           or self.unlk_relock_pub.get()))
        tk.Label(c3, text="Only needed if you plan to edit in memory and re-encrypt.",
                 font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB).pack(anchor="w")

        notice = self._card(p, "Confidentiality protection")
        tk.Label(notice,
                 text=("Private key is AES-256-CBC encrypted on disk with your password.\n"
                       "Stolen .pem file is useless without the correct password.\n"
                       "⚠ Decryption is always permitted regardless of key age — you can always recover your files."),
                 font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB, justify="left").pack(anchor="w")

        # ── Post-decrypt vault cleanup ──────────────────────────────────────
        cleanup_row = tk.Frame(p, bg=DARK_BG)
        cleanup_row.pack(fill="x", padx=18, pady=(4, 0))
        self.unlk_shred_vault = tk.BooleanVar(value=False)
        tk.Checkbutton(
            cleanup_row,
            text="Secure-delete .vault file after successful decryption  "
                 "(3-pass shred — original is already restored)",
            variable=self.unlk_shred_vault,
            bg=DARK_BG, fg=WARNING, selectcolor="#0a1628",
            activebackground=DARK_BG, activeforeground=WARNING, font=FONT_SM,
        ).pack(side="left")

        bf = tk.Frame(p, bg=DARK_BG)
        bf.pack(fill="x", padx=18, pady=8)
        self._btn(bf, "Unlock / Decrypt File", self._do_unlock,
                  color=ACCENT2, fg=DARK_BG).pack(side="left")
        self._btn(bf, "Open in Memory  (no disk write)", self._do_open_in_memory,
                  color="#1e1e2e", fg=ACCENT2).pack(side="left", padx=(10, 0))
        self.unlock_log = self._log_box(p)

    def _do_unlock(self):
        vault = self.unlk_vault.get().strip()
        priv  = self.unlk_privkey.get().strip()
        if not vault or not os.path.isfile(vault):
            messagebox.showerror("Error", "Please select a valid .vault file."); return
        if not os.path.isfile(priv):
            messagebox.showerror("Error", f"Private key not found:\n{priv}"); return
        pwd = ask_password(self, "Password Required",
                           "Enter your private key password:", confirm=False)
        if pwd is None: return
        self._clear_log(self.unlock_log)
        self._log(self.unlock_log, "Starting decryption...", "info")
        self.status_var.set("Decrypting...")
        threading.Thread(target=self._unlock_worker,
                         args=(vault, priv, pwd.encode()), daemon=True).start()

    def _unlock_worker(self, vault, priv, pwd):
        try:
            self._log(self.unlock_log, f"  Vault   : {os.path.basename(vault)}", "mute")
            self._log(self.unlock_log, "  Decrypting private key with password...", "mute")
            self._log(self.unlock_log, "  Unwrapping session key (RSA-2048 OAEP)...", "mute")
            self._log(self.unlock_log, "  Verifying GCM authentication tag...", "mute")
            self._log(self.unlock_log, "  Decrypting file (AES-256-GCM)...", "mute")
            self._log(self.unlock_log, "  Verifying SHA-256 integrity...", "mute")
            out, sz = unlock_file(vault, priv, pwd)
            self._log(self.unlock_log, "", "")
            self._log(self.unlock_log, f"[+] Done!  ->  {os.path.basename(out)}", "ok")
            self._log(self.unlock_log, f"    Recovered: {fmt_bytes(sz)}  |  Integrity: PASSED", "ok")
            add_history("Unlock", os.path.basename(vault), "Success",
                        f"restored: {os.path.basename(out)}")
            # ── Optional: shred the .vault after successful decrypt ──────────
            if self.unlk_shred_vault.get():
                self._log(self.unlock_log, "  Secure-deleting .vault file (3-pass)...", "mute")
                _secure_delete(vault)
                self._log(self.unlock_log, "[+] .vault file shredded — plaintext only remains.", "ok")
                add_history("Vault Cleanup", os.path.basename(vault), "Success", "shredded after decrypt")
                self.unlk_vault.set("")   # clear the path field since the file is gone
            self.status_var.set(f"Decrypted -> {out}")
            messagebox.showinfo("Decrypted",
                                f"File restored:\n{out}"
                                + ("\n\n.vault file has been securely deleted." if self.unlk_shred_vault.get() else ""))
        except Exception as e:
            self._log(self.unlock_log, f"[!] Error: {e}", "err")
            add_history("Unlock", os.path.basename(vault), "Failed", str(e))
            self.status_var.set("Decryption failed.")
            messagebox.showerror("Decryption Failed", str(e))

    # ── Open in Memory ──────────────────────────────────────────────────────

    def _do_open_in_memory(self):
        vault = self.unlk_vault.get().strip()
        priv  = self.unlk_privkey.get().strip()
        if not vault or not os.path.isfile(vault):
            messagebox.showerror("Error", "Please select a valid .vault file."); return
        if not os.path.isfile(priv):
            messagebox.showerror("Error", f"Private key not found:\n{priv}"); return
        pwd = ask_password(self, "Password Required",
                           "Enter your private key password:", confirm=False)
        if pwd is None: return
        self._clear_log(self.unlock_log)
        self._log(self.unlock_log, "Decrypting into RAM buffer (no disk write)...", "info")
        threading.Thread(target=self._open_in_memory_worker,
                         args=(vault, priv, pwd.encode()), daemon=True).start()

    def _open_in_memory_worker(self, vault, priv, pwd):
        def _err(msg):
            self._log(self.unlock_log, f"[!] Error: {msg}", "err")
            self.status_var.set("Open-in-memory failed.")
            self.after(0, lambda: messagebox.showerror("Error", msg))

        try:
            out_path, sz = unlock_file(vault, priv, pwd)
            with open(out_path, "rb") as f:
                raw = f.read()
            _secure_delete(out_path)
            buf = io.BytesIO(raw)
            del raw
            self._log(self.unlock_log, f"[+] {fmt_bytes(sz)} loaded into RAM buffer.", "ok")
            self._log(self.unlock_log, "    Disk copy already shredded.", "mute")
            add_history("Open-in-Memory", os.path.basename(vault), "Success", f"{fmt_bytes(sz)} in RAM")
            self.status_var.set("File open in memory — not on disk.")
            self.after(0, lambda: self._show_memory_viewer(buf, vault, priv, pwd))
        except Exception as e:
            _err(str(e))

    def _show_memory_viewer(self, buf: io.BytesIO, vault: str, priv: str, pwd: bytes):
        win = tk.Toplevel(self)
        win.title(f"[IN MEMORY]  {os.path.basename(vault)}")
        win.configure(bg=DARK_BG)
        win.geometry("720x520")

        tk.Label(win, text="⚡ File is decrypted in RAM only — not written to disk.",
                 font=FONT_SM, bg="#1a2a1a", fg=SUCCESS, padx=10, pady=6).pack(fill="x")

        buf.seek(0)
        try:
            buf.read(512).decode("utf-8"); is_text = True
        except UnicodeDecodeError:
            is_text = False
        buf.seek(0)

        frame = tk.Frame(win, bg=DARK_BG)
        frame.pack(fill="both", expand=True, padx=10, pady=6)

        if is_text:
            tk.Label(frame, text="Text content (editable — save re-encrypts vault):",
                     font=FONT_SM, bg=DARK_BG, fg=TEXT_SUB, anchor="w").pack(fill="x")
            text_widget = tk.Text(frame, font=FONT_MONO, bg="#0a1628", fg=TEXT_MAIN,
                                  insertbackground=TEXT_MAIN, relief="flat", wrap="none", undo=True)
            sb_y = tk.Scrollbar(frame, command=text_widget.yview)
            sb_x = tk.Scrollbar(frame, command=text_widget.xview, orient="horizontal")
            text_widget.configure(yscrollcommand=sb_y.set, xscrollcommand=sb_x.set)
            sb_y.pack(side="right", fill="y")
            sb_x.pack(side="bottom", fill="x")
            text_widget.pack(fill="both", expand=True)
            text_widget.insert("1.0", buf.read().decode("utf-8", errors="replace"))
        else:
            tk.Label(frame, text="Binary file — hex preview (read-only):",
                     font=FONT_SM, bg=DARK_BG, fg=TEXT_SUB, anchor="w").pack(fill="x")
            text_widget = tk.Text(frame, font=FONT_MONO, bg="#0a1628", fg=TEXT_MAIN,
                                  relief="flat", wrap="none")
            tk.Scrollbar(frame, command=text_widget.yview).pack(side="right", fill="y")
            text_widget.pack(fill="both", expand=True)
            chunk = buf.read(4096)
            lines = []
            for i in range(0, len(chunk), 16):
                row = chunk[i:i+16]
                lines.append(f"{i:08x}  {' '.join(f'{b:02x}' for b in row):<47}  "
                              f"{''.join(chr(b) if 32 <= b < 127 else '.' for b in row)}")
            text_widget.insert("1.0", "\n".join(lines))
            text_widget.config(state="disabled")

        btn_frame = tk.Frame(win, bg=DARK_BG)
        btn_frame.pack(fill="x", padx=10, pady=(0, 8))
        status_lbl = tk.Label(btn_frame, text="", font=FONT_SM, bg=DARK_BG, fg=WARNING, anchor="w")
        status_lbl.pack(side="left", fill="x", expand=True)

        def _save_and_close():
            try:
                if is_text:
                    new_bytes = text_widget.get("1.0", "end-1c").encode("utf-8")
                else:
                    buf.seek(0)
                    new_bytes = buf.read()
                pub_path = self.unlk_relock_pub.get().strip()
                if not pub_path or not os.path.isfile(pub_path):
                    pub_path = self.lock_pubkey.get().strip()
                if not pub_path or not os.path.isfile(pub_path):
                    status_lbl.config(text="Set a public key on the Unlock tab to re-encrypt.", fg=WARNING)
                    return
                tmp = vault + ".memtmp"
                with open(tmp, "wb") as f:
                    f.write(new_bytes)
                new_vault, _, _, _ = lock_file(tmp, pub_path)
                _secure_delete(tmp)
                if new_vault != vault:
                    if os.path.exists(vault):
                        _secure_delete(vault)
                    os.rename(new_vault, vault)
                status_lbl.config(text="[+] Re-encrypted & vault updated.", fg=SUCCESS)
                add_history("Re-lock", os.path.basename(vault), "Success", "in-memory edit")
                self.after(1200, win.destroy)
            except Exception as exc:
                status_lbl.config(text=f"Error: {exc}", fg=DANGER)

        def _discard_and_close():
            buf.seek(0); buf.truncate(0)
            win.destroy()

        self._btn(btn_frame, "Save & Re-encrypt", _save_and_close,
                  color=SUCCESS, fg=DARK_BG).pack(side="right", padx=(6, 0))
        self._btn(btn_frame, "Discard & Close",   _discard_and_close,
                  color=DANGER,  fg="#fff").pack(side="right")
        win.protocol("WM_DELETE_WINDOW", _discard_and_close)

    # ══════════════════════════════════════════════════════════
    #  INTEGRITY TAB
    # ══════════════════════════════════════════════════════════

    def _build_integrity_tab(self):
        p = self.tab_integrity
        tk.Label(p, text="Verify .vault files are intact and have not been tampered with",
                 font=FONT_BODY, bg=DARK_BG, fg=TEXT_SUB).pack(anchor="w", padx=18, pady=(12, 0))

        c1 = self._card(p, "Check a single .vault file")
        self._file_row(c1, "Vault file:", self.chk_path,
                       lambda: self.chk_path.set(
                           filedialog.askopenfilename(
                               title="Select .vault file",
                               filetypes=[("Vault files", "*.vault"), ("All", "*.*")])
                           or self.chk_path.get()))
        self._drop_hint(c1, self.chk_path, ".vault file")

        bf = tk.Frame(p, bg=DARK_BG)
        bf.pack(fill="x", padx=18, pady=8)
        self._btn(bf, "Check File",         self._do_check_one,
                  color=ACCENT2, fg=DARK_BG).pack(side="left", padx=(0, 10))
        self._btn(bf, "Scan Entire Folder", self._do_check_folder,
                  color=CARD_BG, fg=ACCENT2).pack(side="left", padx=(0, 10))
        self._btn(bf, "Scan Recursively",   self._do_check_folder_recursive,
                  color=CARD_BG, fg=WARNING).pack(side="left")

        tbl_frame = tk.Frame(p, bg="#0a1628")
        tbl_frame.pack(fill="both", expand=True, padx=18, pady=(6, 10))

        cols = ("File", "Status", "Detail")
        self.chk_tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=12)
        style = ttk.Style()
        style.configure("Treeview", background="#0a1628", fieldbackground="#0a1628",
                         foreground=TEXT_MAIN, font=FONT_MONO, rowheight=22)
        style.configure("Treeview.Heading", background=CARD_BG, foreground=ACCENT2, font=FONT_HEAD)
        style.map("Treeview", background=[("selected", CARD_BG)])
        self.chk_tree.heading("File",   text="File")
        self.chk_tree.heading("Status", text="Status")
        self.chk_tree.heading("Detail", text="Detail")
        self.chk_tree.column("File",   width=200, anchor="w", minwidth=150)
        self.chk_tree.column("Status", width=80,  anchor="center", minwidth=60)
        self.chk_tree.column("Detail", width=700, anchor="w", minwidth=400)
        self.chk_tree.tag_configure("ok",      foreground=SUCCESS)
        self.chk_tree.tag_configure("invalid", foreground=DANGER)

        sb2  = tk.Scrollbar(tbl_frame, command=self.chk_tree.yview)
        sb2x = tk.Scrollbar(tbl_frame, orient="horizontal", command=self.chk_tree.xview)
        self.chk_tree.configure(yscrollcommand=sb2.set, xscrollcommand=sb2x.set)
        sb2.pack(side="right", fill="y")
        sb2x.pack(side="bottom", fill="x")
        self.chk_tree.pack(side="left", fill="both", expand=True)

    def _do_check_one(self):
        path = self.chk_path.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("Error", "Please select a valid .vault file."); return
        self._check_and_display([path], base_folder=os.path.dirname(path))

    def _do_check_folder(self):
        folder = filedialog.askdirectory(title="Select folder to scan")
        if not folder: return
        files = [os.path.join(folder, f) for f in os.listdir(folder)
                 if f.endswith(VAULT_EXT) and os.path.isfile(os.path.join(folder, f))]
        if not files:
            messagebox.showinfo("No Vaults", "No .vault files found in that folder."); return
        self._check_and_display(files, base_folder=folder)

    def _do_check_folder_recursive(self):
        folder = filedialog.askdirectory(title="Select root folder to scan recursively")
        if not folder: return
        files = [os.path.join(dp, f) for dp, _, fns in os.walk(folder)
                 for f in fns if f.endswith(VAULT_EXT)]
        if not files:
            messagebox.showinfo("No Vaults",
                                "No .vault files found in that folder or its subdirectories."); return
        self._check_and_display(files, base_folder=folder)

    def _check_and_display(self, files, base_folder=""):
        for row in self.chk_tree.get_children():
            self.chk_tree.delete(row)
        self.status_var.set("Checking integrity...")

        def worker():
            results = []
            for path in files:
                status, detail = check_vault_integrity(path)
                display_name = (os.path.relpath(path, base_folder)
                                if base_folder else os.path.basename(path))
                tag    = "ok" if status == "ok" else "invalid"
                symbol = "VALID" if status == "ok" else "INVALID"
                results.append((display_name, symbol, detail, tag))
                add_history("Integrity Check", display_name, symbol)

            def _populate():
                ok_count = bad_count = 0
                for display_name, symbol, detail, tag in results:
                    self.chk_tree.insert("", "end",
                                         values=(display_name, symbol, detail), tags=(tag,))
                    if tag == "ok": ok_count += 1
                    else: bad_count += 1
                self.status_var.set(
                    f"Integrity scan done — {ok_count} valid, {bad_count} invalid.")

            self.after(0, _populate)

        threading.Thread(target=worker, daemon=True).start()

    # ══════════════════════════════════════════════════════════
    #  HISTORY TAB
    # ══════════════════════════════════════════════════════════

    def _build_history_tab(self):
        p = self.tab_history
        tk.Label(p, text="Log of all encryption, decryption, and integrity check operations",
                 font=FONT_BODY, bg=DARK_BG, fg=TEXT_SUB).pack(anchor="w", padx=18, pady=(12, 0))

        bf = tk.Frame(p, bg=DARK_BG)
        bf.pack(fill="x", padx=18, pady=6)
        self._btn(bf, "Refresh",       self._load_history_tab,
                  color=CARD_BG, fg=ACCENT2).pack(side="left", padx=(0, 8))
        self._btn(bf, "Clear History", self._clear_history,
                  color=CARD_BG, fg=DANGER).pack(side="left")

        tbl_frame = tk.Frame(p, bg="#0a1628")
        tbl_frame.pack(fill="both", expand=True, padx=18, pady=(4, 10))

        cols = ("Time", "Action", "File", "Status", "Detail")
        self.hist_tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=16)
        for col, w in [("Time", 140), ("Action", 100), ("File", 180), ("Status", 70), ("Detail", 260)]:
            self.hist_tree.heading(col, text=col)
            self.hist_tree.column(col, width=w,
                                  anchor="center" if col in ("Action", "Status") else "w")
        self.hist_tree.tag_configure("Success", foreground=SUCCESS)
        self.hist_tree.tag_configure("Failed",  foreground=DANGER)

        sb3 = tk.Scrollbar(tbl_frame, command=self.hist_tree.yview)
        self.hist_tree.configure(yscrollcommand=sb3.set)
        self.hist_tree.pack(side="left", fill="both", expand=True)
        sb3.pack(side="right", fill="y")
        self._load_history_tab()

    def _load_history_tab(self):
        for row in self.hist_tree.get_children():
            self.hist_tree.delete(row)
        for e in reversed(load_history()):
            tag = "Success" if e.get("status") == "Success" else "Failed"
            self.hist_tree.insert("", "end",
                                  values=(e["time"], e["action"], e["file"],
                                          e["status"], e.get("detail", "")), tags=(tag,))

    def _clear_history(self):
        if messagebox.askyesno("Clear History", "Delete all history entries?"):
            save_history([])
            self._load_history_tab()

    # ══════════════════════════════════════════════════════════
    #  KEY PAIR TAB
    # ══════════════════════════════════════════════════════════

    def _build_keygen_tab(self):
        p = self.tab_keygen
        tk.Label(p, text="Generate an RSA-2048 key pair — private key is password-protected at rest",
                 font=FONT_BODY, bg=DARK_BG, fg=TEXT_SUB).pack(anchor="w", padx=18, pady=(12, 0))

        self._key_age_banner = tk.Label(
            p, text="", font=("Segoe UI", 10, "bold"),
            bg="#3a1a00", fg=WARNING, relief="flat", bd=0,
            pady=7, padx=12, anchor="w",
            highlightbackground=WARNING, highlightthickness=1,
        )

        c1 = self._card(p, "Output paths")
        self._keygen_first_card = c1.master
        self._file_row(c1, "Private key:", self.keygen_priv,
                       lambda: self.keygen_priv.set(
                           filedialog.asksaveasfilename(
                               title="Save private key", defaultextension=".pem",
                               filetypes=[("PEM", "*.pem")])
                           or self.keygen_priv.get()), "Save as...")
        self._file_row(c1, "Public key:", self.keygen_pub,
                       lambda: self.keygen_pub.set(
                           filedialog.asksaveasfilename(
                               title="Save public key", defaultextension=".pem",
                               filetypes=[("PEM", "*.pem")])
                           or self.keygen_pub.get()), "Save as...")

        fix = self._card(p, "Confidentiality fix summary")
        for lbl, det, col in [
            ("Before (insecure):",    "Private key plain text — anyone with file access can decrypt.", DANGER),
            ("After (this version):", "Private key AES-256-CBC encrypted — password required.",        SUCCESS),
            ("Public key:",           "Always plain text — intended to be shared freely.",              TEXT_SUB),
        ]:
            r = tk.Frame(fix, bg=CARD_BG); r.pack(fill="x", pady=2)
            tk.Label(r, text=lbl, font=("Segoe UI", 9, "bold"),
                     bg=CARD_BG, fg=col, width=22, anchor="w").pack(side="left")
            tk.Label(r, text=det, font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB, anchor="w").pack(side="left")

        notes = self._card(p, "Security notes")
        for n in ["  Use a strong password (12+ chars, mixed).",
                  "  Back up both the key file AND remember the password.",
                  "  Public key can be emailed, put on USB — it only encrypts.",
                  f"  NIST SP 800-57: regenerate RSA-2048 keys every {KEY_LIFETIME_DAYS} days.",
                  "  Encryption is blocked when the key is expired. Decryption is always allowed."]:
            tk.Label(notes, text=n, font=FONT_SM, bg=CARD_BG, fg=TEXT_SUB, anchor="w").pack(anchor="w")

        bf = tk.Frame(p, bg=DARK_BG)
        bf.pack(fill="x", padx=18, pady=10)
        self._btn(bf, "Generate Key Pair  (set password)", self._do_genkeys,
                  color=SUCCESS, fg=DARK_BG).pack(side="left")
        self.keygen_log = self._log_box(p, height=5)

    def _do_genkeys(self):
        priv = self.keygen_priv.get().strip()
        pub  = self.keygen_pub.get().strip()
        if not priv or not pub:
            messagebox.showwarning("Paths needed", "Set output paths for both keys."); return
        pwd = ask_password(self, "Set Private Key Password",
                           "Choose a password to protect your private key.\n"
                           "You will need this every time you decrypt a file.", confirm=True)
        if pwd is None: return
        self._clear_log(self.keygen_log)
        self._log(self.keygen_log, "Generating RSA-2048 key pair...", "info")
        self.status_var.set("Generating keys...")
        threading.Thread(target=self._keygen_worker,
                         args=(priv, pub, pwd.encode()), daemon=True).start()

    def _keygen_worker(self, priv, pub, pwd):
        try:
            self._log(self.keygen_log, "  Algorithm       : RSA-2048", "mute")
            self._log(self.keygen_log, "  Public exponent : 65537 (F4)", "mute")
            self._log(self.keygen_log, "  Key protection  : AES-256-CBC (BestAvailableEncryption)", "mute")
            generate_keys(priv, pub, pwd)
            self._log(self.keygen_log, "", "")
            self._log(self.keygen_log, f"[+] Private key (encrypted) -> {priv}", "ok")
            self._log(self.keygen_log, f"[+] Public key  (plain)     -> {pub}",  "ok")
            self._log(self.keygen_log, "    Password required to use private key.", "warn")
            write_key_info()
            self._log(self.keygen_log, f"[+] Key birth recorded -> {KEY_INFO_FILE}", "mute")
            self.after(0, self._check_key_age)
            self.lock_pubkey.set(pub)
            self.batch_pubkey.set(pub)
            self.unlk_privkey.set(priv)
            self.unlk_relock_pub.set(pub)
            add_history("KeyGen", os.path.basename(priv), "Success")
            self.status_var.set("Key pair generated.")
            messagebox.showinfo("Keys Generated",
                                f"Private (encrypted): {priv}\nPublic (plain): {pub}\n\n"
                                "Lock, Batch, Unlock, and Re-lock fields updated automatically.")
        except Exception as e:
            self._log(self.keygen_log, f"[!] Error: {e}", "err")
            self.status_var.set("Key generation failed.")
            messagebox.showerror("Error", str(e))

    # ══════════════════════════════════════════════════════════
    #  HOW IT WORKS TAB
    # ══════════════════════════════════════════════════════════

    def _build_info_tab(self):
        p = self.tab_info
        frame = tk.Frame(p, bg=DARK_BG)
        frame.pack(fill="both", expand=True, padx=18, pady=12)
        sb = tk.Scrollbar(frame); sb.pack(side="right", fill="y")
        txt = tk.Text(frame, font=FONT_BODY, bg=PANEL_BG, fg=TEXT_MAIN,
                      relief="flat", bd=10, wrap="word",
                      yscrollcommand=sb.set, state="normal")
        txt.pack(fill="both", expand=True)
        sb.config(command=txt.yview)
        txt.tag_config("h1",   font=("Segoe UI", 14, "bold"), foreground=ACCENT)
        txt.tag_config("h2",   font=("Segoe UI", 11, "bold"), foreground=ACCENT2)
        txt.tag_config("code", font=FONT_MONO,                foreground=SUCCESS)
        txt.tag_config("warn", foreground=WARNING)
        txt.tag_config("sub",  foreground=TEXT_SUB)

        def w(t, tag=""): txt.insert("end", t, tag)

        w("PRIVACRYPT — Feature Overview & How It Works\n\n", "h1")

        w("Two-Laptop Demo Flow\n", "h2")
        w("  Laptop B: Key Pair tab  -> Generate keys + set password.\n"
          "            Share vault_public.pem via USB or network to Laptop A.\n\n"
          "  Laptop A: Lock File tab -> Select file + vault_public.pem -> Encrypt.\n"
          "            Send the .vault file back to Laptop B.\n\n"
          "  Laptop B: Unlock tab    -> Select .vault + private key -> Enter password -> Decrypt.\n\n",
          "code")
        w("This mirrors PGP email encryption and how TLS key exchange works.\n\n", "warn")

        w("Secure Delete — HDD vs SSD\n", "h2")
        w("  After encrypting, the original is overwritten 3× with random bytes, flushed\n"
          "  with os.fsync, then deleted. Strong on HDD; SSDs use wear-leveling so the same\n"
          "  physical cell may not be overwritten — use full-disk encryption (BitLocker /\n"
          "  FileVault / LUKS) on SSDs for a cryptographic guarantee.\n\n", "sub")

        w("Open in Memory (RAM-only decryption)\n", "h2")
        w("  Decrypts the .vault into a Python io.BytesIO buffer — nothing written to disk.\n"
          "  The small temp file is shredded immediately. Text files are editable; binary\n"
          "  files show a hex preview. 'Save & Re-encrypt' writes a .memtmp, re-encrypts,\n"
          "  shreds .memtmp, then replaces the original vault.\n\n", "sub")

        w("Batch Encryption\n", "h2")
        w("  Flat / Recursive / Max-depth. Preview before commit. Per-file shred option.\n"
          "  History written in a single batch flush (2 disk ops total, not 2×N).\n\n", "sub")

        w("Vault Cleanup After Decrypt\n", "h2")
        w("  Unlock tab has a checkbox: 'Secure-delete .vault after successful decryption'.\n"
          "  Once the plaintext is restored and verified, the .vault is 3-pass shredded.\n"
          "  Use this to keep your filesystem clean once you no longer need the encrypted copy.\n\n", "sub")

        w("Key Lifetime Enforcement  (NIST SP 800-57)\n", "h2")
        w(f"  Threshold  : {KEY_LIFETIME_DAYS} days for RSA-2048 (vault_core.py → KEY_LIFETIME_DAYS)\n"
          f"  Encrypt    : BLOCKED when key is expired. A red banner appears on Lock and Batch\n"
          f"               tabs and the encrypt buttons are disabled. Regenerate to resume.\n"
          f"  Decrypt    : ALWAYS ALLOWED. You must be able to recover your own data regardless\n"
          f"               of key age — blocking decrypt would risk permanent data loss.\n"
          f"  This mirrors SSL certificate policy: expired cert blocks new connections but\n"
          f"  doesn't invalidate already-established sessions.\n\n", "sub")

        w("Hybrid Encryption — AES + RSA\n", "h2")
        w("  1. Random AES-256 session key per file.\n"
          "  2. File encrypted with AES-256-GCM (16-byte auth tag).\n"
          "  3. Session key encrypted with RSA-2048 OAEP.\n"
          "  4. SHA-256 of plaintext stored in vault header.\n\n", "code")

        w(".vault File Layout  (v2)\n", "h2")
        w("  [ 8 bytes]  Magic: VAULT002\n"
          "  [19 bytes]  Encrypt timestamp\n"
          "  [ 4 bytes]  RSA key length\n"
          "  [ N bytes]  RSA-encrypted AES session key\n"
          "  [12 bytes]  AES-GCM nonce\n"
          "  [ 4 bytes]  Filename length\n"
          "  [ M bytes]  Original filename\n"
          "  [64 bytes]  SHA-256 hex digest\n"
          "  [ R bytes]  Ciphertext + GCM auth tag\n\n", "code")

        w("Project Structure\n", "h2")
        w("  vault_core.py  —  crypto, file I/O, history, key lifetime logic\n"
          "  vault_app.py   —  all tkinter UI (imports from vault_core)\n\n", "sub")

        w("Required:  pip install cryptography\n", "warn")
        w("Optional:  pip install tkinterdnd2   (drag & drop)\n", "warn")
        txt.config(state="disabled")


# ══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = VaultApp()
    app.mainloop()