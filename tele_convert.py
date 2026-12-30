import os
import struct
import getpass
import shutil
import subprocess
import re
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from rich.console import Console
from rich.progress import (
    Progress, SpinnerColumn, BarColumn, TextColumn,
    TimeElapsedColumn, TimeRemainingColumn, DownloadColumn,
)
from rich.panel import Panel
from rich.table import Table

console = Console()

# ==========================================================
# CONFIGURATION
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent
ENCRYPTED_DIR = BASE_DIR / "Encrypted"

MAX_SIZE = 2 * 1024**3          # 2 GiB
TARGET_SIZE = int(1.75 * 1024**3)
CHUNK_SIZE = 1024 * 1024        # 1 MB

MAGIC = b"MEDIAV01"
SALT_SIZE = 16
NONCE_PREFIX_SIZE = 8
TAG_SIZE = 16

MEDIA_EXTENSIONS = {
    ".mp4", ".mkv", ".avi", ".mov", ".wmv",
    ".flv", ".webm", ".m4v", ".mpeg", ".mpg",
    ".mp3", ".wav", ".flac", ".aac", ".m4a",
    ".ogg", ".wma", ".opus", ".aiff"
}
VIDEO_EXTENSIONS = {
    ".mp4", ".mkv", ".avi", ".mov", ".wmv",
    ".flv", ".webm", ".m4v", ".mpeg", ".mpg"
}


# ==========================================================
# RICH PROGRESS HELPERS
# ==========================================================

def make_progress():
    return Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=None),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        DownloadColumn(),
        TimeElapsedColumn(),
        TimeRemainingColumn(),
        console=console,
        transient=False,
    )


def scan_with_progress(description, callback):
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(description, total=None)
        result = callback()
        progress.update(task, description=f"{description} [green]Done")
        return result


# ==========================================================
# PASSWORD KEY GENERATION
# ==========================================================

def derive_key(password, salt, progress=None):
    # Scrypt is a single blocking operation; show an indeterminate task
    # while the password-based key is derived.
    if progress is None:
        kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
        return kdf.derive(password.encode("utf-8"))

    task = progress.add_task("Deriving encryption key...", total=None)
    try:
        kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
        return kdf.derive(password.encode("utf-8"))
    finally:
        progress.remove_task(task)


# ==========================================================
# ENCRYPTION
# ==========================================================

def encrypt_file(source, destination, password, progress=None):
    source_size = source.stat().st_size
    salt = os.urandom(SALT_SIZE)
    nonce_prefix = os.urandom(NONCE_PREFIX_SIZE)

    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"Already exists: {destination}")

    temp = destination.with_name(destination.name + ".tmp")
    own_progress = progress is None

    try:
        if own_progress:
            with make_progress() as local_progress:
                return encrypt_file(source, destination, password, local_progress)

        key = derive_key(password, salt, progress)
        aes = AESGCM(key)
        task = progress.add_task(f"Encrypting {source.name}", total=max(source_size, 1))

        try:
            with open(source, "rb") as src, open(temp, "xb") as dst:
                dst.write(MAGIC)
                dst.write(salt)
                dst.write(nonce_prefix)
                counter = 0

                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    if counter >= 0xFFFFFFFF:
                        raise ValueError("File exceeds supported size.")

                    nonce = nonce_prefix + struct.pack(">I", counter)
                    aad = MAGIC + struct.pack(">I", counter)
                    encrypted = aes.encrypt(nonce, chunk, aad)
                    dst.write(struct.pack(">I", len(chunk)))
                    dst.write(encrypted)
                    counter += 1
                    progress.update(task, advance=len(chunk))

                nonce = nonce_prefix + struct.pack(">I", counter)
                aad = MAGIC + b"END" + struct.pack(">I", counter)
                end_tag = aes.encrypt(nonce, b"", aad)
                dst.write(struct.pack(">I", 0))
                dst.write(end_tag)

            os.replace(temp, destination)
            progress.update(task, completed=max(source_size, 1))
        finally:
            progress.remove_task(task)

        console.print(f"[green]✓ Encrypted:[/] {source.name}")
    except Exception:
        temp.unlink(missing_ok=True)
        raise


# ==========================================================
# DECRYPTION
# ==========================================================

def decrypt_file(source, destination, password, progress=None):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"Already exists: {destination}")

    temp = destination.with_name(destination.name + ".tmp")
    own_progress = progress is None

    try:
        if own_progress:
            with make_progress() as local_progress:
                return decrypt_file(source, destination, password, local_progress)

        with open(source, "rb") as src:
            magic = src.read(len(MAGIC))
            if magic != MAGIC:
                raise ValueError("Invalid encrypted file.")

            salt = src.read(SALT_SIZE)
            nonce_prefix = src.read(NONCE_PREFIX_SIZE)
            if len(salt) != SALT_SIZE or len(nonce_prefix) != NONCE_PREFIX_SIZE:
                raise ValueError("Corrupted encrypted header.")

            key = derive_key(password, salt, progress)
            aes = AESGCM(key)

            # The encrypted file size is a safe upper bound for progress.
            task = progress.add_task(f"Decrypting {source.name}", total=max(source.stat().st_size, 1))
            try:
                with open(temp, "xb") as dst:
                    counter = 0
                    while True:
                        length_bytes = src.read(4)
                        if len(length_bytes) != 4:
                            raise ValueError("Incomplete encrypted file.")

                        chunk_length = struct.unpack(">I", length_bytes)[0]
                        nonce = nonce_prefix + struct.pack(">I", counter)

                        if chunk_length == 0:
                            end_tag = src.read(TAG_SIZE)
                            if len(end_tag) != TAG_SIZE:
                                raise ValueError("Missing completion marker.")
                            aad = MAGIC + b"END" + struct.pack(">I", counter)
                            aes.decrypt(nonce, end_tag, aad)
                            if src.read(1):
                                raise ValueError("Unexpected trailing data.")
                            break

                        if chunk_length > CHUNK_SIZE:
                            raise ValueError("Invalid chunk length.")

                        encrypted = src.read(chunk_length + TAG_SIZE)
                        if len(encrypted) != chunk_length + TAG_SIZE:
                            raise ValueError("Incomplete encrypted chunk.")

                        aad = MAGIC + struct.pack(">I", counter)
                        decrypted = aes.decrypt(nonce, encrypted, aad)
                        dst.write(decrypted)
                        counter += 1
                        progress.update(task, advance=4 + len(encrypted))

                        if counter >= 0xFFFFFFFF:
                            raise ValueError("Invalid file size.")

                os.replace(temp, destination)
                progress.update(task, completed=max(source.stat().st_size, 1))
            finally:
                progress.remove_task(task)

        console.print(f"[green]✓ Decrypted:[/] {destination.name}")
    except Exception:
        temp.unlink(missing_ok=True)
        raise


# ==========================================================
# FILE DISCOVERY
# ==========================================================

def is_media(path):
    return (
        path.is_file()
        and path.suffix.lower() in MEDIA_EXTENSIONS
        and not path.is_symlink()
    )


def get_media_files(folder):
    return sorted(
        p for p in folder.rglob("*")
        if is_media(p) and ENCRYPTED_DIR not in p.parents
    )


def get_encrypted_files(folder):
    return sorted(
        p for p in folder.rglob("*.enc")
        if p.is_file() and not p.is_symlink()
    )


def get_items(encrypted=False):
    root = ENCRYPTED_DIR if encrypted else BASE_DIR
    files, folders = [], []

    for item in sorted(root.iterdir()):
        if item.is_file():
            if encrypted and item.suffix == ".enc":
                files.append(item)
            elif not encrypted and is_media(item):
                files.append(item)
        elif item.is_dir():
            if encrypted:
                if get_encrypted_files(item):
                    folders.append(item)
            elif item != ENCRYPTED_DIR and get_media_files(item):
                folders.append(item)
    return files, folders


# ==========================================================
# FILE / FOLDER SELECTION
# ==========================================================

def select_item(encrypted=False):
    files, folders = get_items(encrypted)
    console.print(Panel.fit("[bold cyan]MEDIA SELECTION[/]"))
    items = files + folders

    if not items:
        console.print("[yellow]No media files or folders found.[/]")
        return None

    for index, item in enumerate(items, 1):
        if item.is_dir():
            count = len(get_encrypted_files(item)) if encrypted else len(get_media_files(item))
            console.print(f"{index}. [bold]{item.name}/[/] [dim](Folder - {count} files)[/]")
        else:
            console.print(f"{index}. {item.name}")

    console.print("0. Back")
    while True:
        try:
            choice = int(input("\nSelect option: "))
            if choice == 0:
                return None
            if 1 <= choice <= len(items):
                return items[choice - 1]
            console.print("[yellow]Invalid selection.[/]")
        except ValueError:
            console.print("[yellow]Enter a valid number.[/]")


# ==========================================================
# INDIVIDUAL ENCRYPTION / DECRYPTION
# ==========================================================

def process_item(item, password, decrypt=False):
    if item is None:
        return

    if decrypt:
        source_files = get_encrypted_files(item) if item.is_dir() else [item]
    else:
        source_files = get_media_files(item) if item.is_dir() else [item]

    if not source_files:
        console.print("[yellow]No matching files found.[/]")
        return

    successful = skipped = failed = 0
    with make_progress() as progress:
        batch = progress.add_task(
            "Processing files", total=len(source_files)
        )
        for source in source_files:
            try:
                if decrypt:
                    relative = source.relative_to(ENCRYPTED_DIR)
                    destination = BASE_DIR / relative.parent / relative.name[:-4]
                    if destination.exists():
                        console.print(f"[yellow]Skipped (already exists):[/] {destination}")
                        skipped += 1
                    else:
                        decrypt_file(source, destination, password, progress)
                        successful += 1
                else:
                    relative = source.relative_to(BASE_DIR)
                    destination = ENCRYPTED_DIR / relative.parent / (relative.name + ".enc")
                    if destination.exists():
                        console.print(f"[yellow]Skipped (already encrypted):[/] {relative}")
                        skipped += 1
                    else:
                        encrypt_file(source, destination, password, progress)
                        successful += 1
            except Exception as error:
                console.print(f"[red]Failed {source.name}: {error}[/]")
                failed += 1
            progress.update(batch, advance=1)

    show_summary(successful, skipped, failed)


# ==========================================================
# ENCRYPT ALL MEDIA
# ==========================================================

def encrypt_all_media():
    all_files = scan_with_progress("Scanning media files...", lambda: get_media_files(BASE_DIR))
    if not all_files:
        console.print("[yellow]No media files found.[/]")
        return

    console.print(f"Total media files: [bold]{len(all_files)}[/]")
    password = getpass.getpass("Enter encryption password: ")
    if not password:
        console.print("[red]Password cannot be empty.[/]")
        return
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        console.print("[red]Passwords do not match.[/]")
        return

    successful = skipped = failed = 0
    with make_progress() as progress:
        batch = progress.add_task("Encrypting all media", total=len(all_files))
        for source in all_files:
            relative = source.relative_to(BASE_DIR)
            destination = ENCRYPTED_DIR / relative.parent / (relative.name + ".enc")
            try:
                if destination.exists():
                    console.print(f"[yellow]Skipped:[/] {relative} (already encrypted)")
                    skipped += 1
                else:
                    encrypt_file(source, destination, password, progress)
                    successful += 1
            except Exception as error:
                console.print(f"[red]Failed {relative}: {error}[/]")
                failed += 1
            progress.update(batch, advance=1)

    show_summary(successful, skipped, failed)


def show_summary(successful, skipped, failed):
    table = Table(title="Operation Summary")
    table.add_column("Status")
    table.add_column("Files", justify="right")
    table.add_row("[green]Successful[/]", str(successful))
    table.add_row("[yellow]Skipped[/]", str(skipped))
    table.add_row("[red]Failed[/]", str(failed))
    console.print(table)


# ==========================================================
# VIDEO COMPRESSION
# ==========================================================

def get_video_duration(path):
    result = subprocess.run(
        [
            "ffprobe", "-v", "error",
            "-show_entries", "format=duration",
            "-of", "default=noprint_wrappers=1:nokey=1",
            str(path)
        ],
        capture_output=True, text=True, check=True
    )
    return float(result.stdout.strip())


def find_large_videos():
    return sorted(
        p for p in BASE_DIR.rglob("*")
        if p.is_file()
        and not p.is_symlink()
        and p.suffix.lower() in VIDEO_EXTENSIONS
        and ENCRYPTED_DIR not in p.parents
        and p.stat().st_size > MAX_SIZE
    )


def run_ffmpeg_with_progress(command, duration, description):
    """Run FFmpeg and read its machine-readable progress stream."""
    with make_progress() as progress:
        task = progress.add_task(description, total=max(duration, 0.01))
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        last_time = 0.0
        try:
            assert process.stdout is not None
            for line in process.stdout:
                line = line.strip()
                if line.startswith("out_time_ms="):
                    try:
                        # FFmpeg's out_time_ms value is in microseconds.
                        last_time = int(line.split("=", 1)[1]) / 1_000_000
                        progress.update(task, completed=min(last_time, duration))
                    except ValueError:
                        pass
                elif line == "progress=end":
                    progress.update(task, completed=duration)
            return_code = process.wait()
            if return_code != 0:
                raise subprocess.CalledProcessError(return_code, command)
            progress.update(task, completed=duration)
        except Exception:
            process.kill()
            process.wait()
            raise


def compress_video(source):
    duration = get_video_duration(source)
    if duration <= 0:
        raise ValueError("Invalid video duration.")

    output = source.with_name(source.stem + ".compressed" + source.suffix)
    if output.exists():
        raise FileExistsError(f"Temporary file exists: {output}")

    passlog = str(output) + ".pass"
    audio_bitrate = 128_000
    video_bitrate = int((TARGET_SIZE * 8 / duration) - audio_bitrate)
    if video_bitrate < 100_000:
        raise ValueError("Video requires an extremely low bitrate.")

    try:
        for attempt in range(4):
            console.print(f"\n[bold cyan]Compression attempt {attempt + 1}/4[/]")

            common = [
                "ffmpeg", "-y", "-i", str(source),
                "-map", "0:v:0", "-c:v", "libx264",
                "-preset", "medium", "-b:v", str(video_bitrate),
                "-passlogfile", passlog,
            ]

            first_pass = common + [
                "-an", "-pass", "1", "-f", "null", os.devnull,
                "-progress", "pipe:1", "-nostats"
            ]
            run_ffmpeg_with_progress(first_pass, duration, "FFmpeg pass 1/2")

            second_pass = [
                "ffmpeg", "-y", "-i", str(source),
                "-map", "0:v:0", "-map", "0:a:0?",
                "-map_metadata", "0",
                "-c:v", "libx264", "-preset", "medium",
                "-b:v", str(video_bitrate), "-pass", "2",
                "-passlogfile", passlog, "-pix_fmt", "yuv420p",
                "-c:a", "aac", "-b:a", "128k", "-sn",
                str(output), "-progress", "pipe:1", "-nostats"
            ]
            run_ffmpeg_with_progress(second_pass, duration, "FFmpeg pass 2/2")

            if not output.exists():
                raise RuntimeError("FFmpeg did not create output.")

            new_size = output.stat().st_size
            console.print(f"Original:   {source.stat().st_size / 1024**3:.2f} GiB")
            console.print(f"Compressed: {new_size / 1024**3:.2f} GiB")

            if new_size < MAX_SIZE:
                os.replace(output, source)
                console.print(f"[green]✓ Replaced original:[/] {source.name}")
                return

            console.print("[yellow]Still above 2 GiB. Retrying with lower bitrate.[/]")
            output.unlink(missing_ok=True)
            video_bitrate = int(video_bitrate * 0.85)
            if video_bitrate < 100_000:
                break

        raise ValueError("Could not reach target size. Original preserved.")
    finally:
        output.unlink(missing_ok=True)
        for p in source.parent.glob(Path(passlog).name + "-*"):
            p.unlink(missing_ok=True)


def large_file_menu():
    if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
        console.print("[red]FFmpeg and FFprobe are required. Install FFmpeg and configure PATH.[/]")
        return

    large_files = scan_with_progress("Scanning for videos above 2 GiB...", find_large_videos)
    console.print(Panel.fit("[bold cyan]FILES ABOVE 2 GiB[/]"))

    if not large_files:
        console.print("[green]No videos above 2 GiB found.[/]")
        return

    for index, file in enumerate(large_files, 1):
        console.print(f"{index}. {file.relative_to(BASE_DIR)} - {file.stat().st_size / 1024**3:.2f} GiB")

    for file in large_files:
        console.print(f"\n[bold]File:[/] {file.relative_to(BASE_DIR)}")
        console.print(f"[bold]Size:[/] {file.stat().st_size / 1024**3:.2f} GiB")
        console.print("1. Yes - Compress and replace original")
        console.print("2. No  - Skip this file")
        choice = input("Select: ").strip()

        if choice == "1":
            try:
                compress_video(file)
            except Exception as error:
                console.print(f"[red]Compression failed: {error}[/]")
                console.print("[yellow]Original file preserved.[/]")
        elif choice == "2":
            console.print("[yellow]Skipped.[/]")
        else:
            console.print("[yellow]Invalid choice. Skipped.[/]")


# ==========================================================
# MAIN APPLICATION
# ==========================================================

def main():
    ENCRYPTED_DIR.mkdir(exist_ok=True)

    while True:
        console.print(Panel.fit(
            "[bold cyan]MEDIA VAULT[/]\n\n"
            "1. Encrypt media\n"
            "2. Decrypt media\n"
            "3. Scan and reduce files above 2 GB\n"
            "4. Exit",
            border_style="cyan"
        ))
        choice = input("Select option: ").strip()

        if choice == "1":
            console.print("\n[bold]ENCRYPT MEDIA[/]")
            console.print("1. Encrypt individual file / folder")
            console.print("2. Encrypt ALL media files")
            console.print("3. Back")
            encrypt_choice = input("Select option: ").strip()

            if encrypt_choice == "1":
                item = select_item(encrypted=False)
                if item:
                    password = getpass.getpass("Enter password: ")
                    if not password:
                        console.print("[red]Password cannot be empty.[/]")
                        continue
                    confirm = getpass.getpass("Confirm password: ")
                    if password != confirm:
                        console.print("[red]Passwords do not match.[/]")
                        continue
                    process_item(item, password)
            elif encrypt_choice == "2":
                encrypt_all_media()
            elif encrypt_choice != "3":
                console.print("[yellow]Invalid option.[/]")

        elif choice == "2":
            item = select_item(encrypted=True)
            if item:
                password = getpass.getpass("Enter decryption password: ")
                if password:
                    process_item(item, password, decrypt=True)

        elif choice == "3":
            large_file_menu()

        elif choice == "4":
            console.print("[cyan]Exiting Media Vault...[/]")
            break

        else:
            console.print("[yellow]Invalid option.[/]")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Operation cancelled by user.[/]")
