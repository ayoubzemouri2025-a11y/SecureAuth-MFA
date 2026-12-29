"""Show the enrollment QR in a local window without saving an image."""
import tkinter as tk
import pyotp
import qrcode
from PIL import ImageTk
from security import BASE

if __name__ == "__main__":
    key = BASE / "secret.key"
    if not key.exists():
        raise SystemExit("Run python main.py first.")
    uri = pyotp.TOTP(key.read_text().strip()).provisioning_uri(
        name="Lab account", issuer_name="Cybersecurity Lab")
    root = tk.Tk()
    root.title("Scan privately with your authenticator")
    image = ImageTk.PhotoImage(qrcode.make(uri).get_image())
    tk.Label(root, image=image).pack()
    root.mainloop()
