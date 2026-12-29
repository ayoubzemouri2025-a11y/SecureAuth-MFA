"""Create the lab secret on first use and display rotating codes."""
import time
import pyotp
from security import BASE


def main():
    key = BASE / "secret.key"
    if not key.exists():
        with key.open("x") as output:
            output.write(pyotp.random_base32())
        print("New secret key generated and saved")
    totp = pyotp.TOTP(key.read_text().strip())
    print("SecureAuth | Press Ctrl+C to exit")
    while True:
        now = int(time.time())
        remaining = totp.interval - now % totp.interval
        print(f"\rCode: {totp.at(now)} | Expires in: {remaining:02d}s", end="", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nApplication stopped.")
