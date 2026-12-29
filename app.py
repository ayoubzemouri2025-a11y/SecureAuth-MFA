"""SecureAuth desktop login."""
import sqlite3
import customtkinter as ctk
import security
from dashboard import open_dashboard


def main():
    security.configure_logging()
    ctk.set_appearance_mode("dark")
    app = ctk.CTk()
    app.title("SecureAuth | Cybersecurity Lab")
    app.geometry("470x620")
    app.configure(fg_color="#0B1120")
    ctk.CTkLabel(app, text="SecureAuth", font=("Segoe UI", 34, "bold"),
                 text_color="#60A5FA").pack(pady=(35, 5))
    ctk.CTkLabel(app, text="TWO-FACTOR AUTHENTICATION").pack(pady=(0, 20))
    card = ctk.CTkFrame(app, fg_color="#151F32", corner_radius=20)
    card.pack(fill="x", padx=30)
    ctk.CTkLabel(card, text="Sign in", font=("Segoe UI", 24, "bold")).pack(pady=18)

    def field(title, hint, mask=""):
        ctk.CTkLabel(card, text=title).pack(anchor="w", padx=35)
        entry = ctk.CTkEntry(card, height=44, placeholder_text=hint, show=mask)
        entry.pack(fill="x", padx=35, pady=(4, 12))
        return entry

    password = field("Password", "Enter your password", "*")
    visible = ctk.CTkCheckBox(card, text="Show password",
        command=lambda: password.configure(show="" if visible.get() else "*"))
    visible.pack(anchor="w", padx=35, pady=(0, 12))
    code = field("Authentication code", "Enter 6-digit code")
    active = False

    def reset():
        nonlocal active
        active = False
        status.configure(text="Signed out")
        password.focus_set()

    def login(event=None):
        nonlocal active
        if active:
            return
        if not password.get() or not code.get():
            status.configure(text="Please complete both fields")
            return
        try:
            ok, message = security.authenticate(password.get(), code.get().strip())
        except (OSError, sqlite3.Error, ValueError, KeyError):
            ok, message = False, "Check registration and local state"
        for entry in (password, code):
            entry.delete(0, "end")
        visible.deselect()
        password.configure(show="*")
        status.configure(text=message, text_color="#34D399" if ok else "#F87171")
        if ok:
            active = True
            open_dashboard(app, reset)

    button = ctk.CTkButton(card, text="Authenticate", height=45,
                           command=login, fg_color="#2563EB")
    button.pack(fill="x", padx=35, pady=(8, 24))
    status = ctk.CTkLabel(app, text="Waiting for authentication")
    status.pack(pady=15)
    ctk.CTkLabel(app, text="Cybersecurity Lab  •  Ayoub Zemouri",
                 text_color="#94A3B8").pack()

    def tick():
        try:
            seconds = security.state()[1]
            if seconds:
                status.configure(text=f"Account locked | Try again in {seconds}s")
            elif button.cget("state") == "disabled":
                status.configure(text="Ready to sign in")
            button.configure(state="disabled" if seconds else "normal")
        except (OSError, ValueError, KeyError):
            status.configure(text="Authentication state unavailable")
            button.configure(state="disabled")
        app.after(1000, tick)

    app.bind("<Return>", login)
    tick()
    app.mainloop()


if __name__ == "__main__":
    main()
