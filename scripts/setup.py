"""Generate local credentials atomically with restrictive permissions."""

import os
from pathlib import Path
from secrets import token_hex

if __name__ == "__main__":
    try:
        fd = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("Using existing .env")
    else:
        text = Path(".env.example").read_text()
        text = text.replace(
            "POSTGRES_PASSWORD=\n", f"POSTGRES_PASSWORD={token_hex(24)}\n"
        )
        text = text.replace("ADMIN_PASSWORD=\n", f"ADMIN_PASSWORD={token_hex(18)}\n")
        text = text.replace(
            "DEMO_ANALYST_PASSWORD=\n", f"DEMO_ANALYST_PASSWORD={token_hex(18)}\n"
        )
        with os.fdopen(fd, "w") as out:
            out.write(text)
        print(
            "Created .env. Local sign-in uses admin and the ADMIN_PASSWORD in that file."
        )
