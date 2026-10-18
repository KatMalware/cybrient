import subprocess


def get_changed_files(diff_base: str = "origin/main") -> list:
    try:
        cmd = ["git", "diff", "--name-only", f"{diff_base}...HEAD"]
        output = subprocess.check_output(cmd, text=True)
        return [line.strip() for line in output.splitlines() if line.strip()]
    except Exception:
        return []
