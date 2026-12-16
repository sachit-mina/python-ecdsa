"""Command-line interface for ECDSA key generation, signing, and verification.

Exposes three subcommands (`keygen`, `sign`, and `verify`) operating over the
NIST P-256 (`secp256r1`) curve with structured exit codes and clean error reporting.
"""

import argparse
import os
import sys

from src.curve import SECP256R1
from src.ecdsa import (
    generate_keypair,
    private_key_from_hex,
    private_key_to_hex,
    public_key_from_hex,
    public_key_to_hex,
    sign,
    signature_from_hex,
    signature_to_hex,
    verify,
)

# Standard process exit codes used by the CLI.
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INVALID_SIGNATURE = 2


class CliError(Exception):
    """User-facing CLI error reported cleanly to stderr without a stack trace."""


# --- Helpers -------------------------------------------------------------


def _read_text_file(path: str, what: str) -> str:
    """Read an ASCII-encoded hex file from disk and strip surrounding whitespace.

    Args:
        path: Filesystem path to the target file.
        what: Human-readable label (e.g., `"Private key"`) used in error messages.

    Returns:
        Trimmed file contents as a string.

    Raises:
        CliError: If the file does not exist, cannot be read, or contains non-ASCII bytes.
    """
    try:
        # Step 1: Open the file in ASCII text mode and strip leading/trailing whitespace.
        with open(path, "r", encoding="ascii") as handle:
            return handle.read().strip()
    except FileNotFoundError:
        raise CliError(f"{what} file not found: {path}")
    except OSError as exc:
        raise CliError(f"Could not read {what} file {path}: {exc}")
    except UnicodeDecodeError:
        raise CliError(f"{what} file {path} is not valid hex text.")


def _write_text_file(path: str, content: str, private: bool = False) -> None:
    """Write ASCII text content followed by a trailing newline to `path`.

    Args:
        path: Destination filesystem path.
        content: Hex string payload to write.
        private: If `True`, restrict POSIX file permissions to owner read/write (`0o600`).

    Raises:
        CliError: If creating, writing, or changing permissions on `path` fails.
    """
    try:
        # Step 1: Write the serialized string terminated with a newline.
        with open(path, "w", encoding="ascii") as handle:
            handle.write(content + "\n")

        # Step 2: Restrict permissions to owner-only when storing secret key material.
        if private:
            # Restrict a private key to the owner (no effect on Windows).
            os.chmod(path, 0o600)
    except OSError as exc:
        raise CliError(f"Could not write {path}: {exc}")


def _load_message(args: argparse.Namespace) -> bytes:
    """Extract the target message payload as raw bytes from CLI arguments.

    Args:
        args: Parsed CLI namespace containing either `file` or `message`.

    Returns:
        Raw bytes read from `--file` or UTF-8 encoded from `--message`.

    Raises:
        CliError: If `--file` is specified but missing or unreadable.
    """
    # Step 1: If a file path was supplied, read its exact raw bytes in binary mode.
    if args.file is not None:
        try:
            with open(args.file, "rb") as handle:
                return handle.read()
        except FileNotFoundError:
            raise CliError(f"Message file not found: {args.file}")
        except OSError as exc:
            raise CliError(f"Could not read message file {args.file}: {exc}")

    # Step 2: Otherwise encode the inline CLI string argument as UTF-8 bytes.
    return args.message.encode("utf-8")


def _add_message_options(parser: argparse.ArgumentParser) -> None:
    """Attach mutually exclusive `--message` and `--file` flags to a subparser.

    Args:
        parser: Subcommand `ArgumentParser` to configure.
    """
    # Step 1: Create a required mutually exclusive group so exactly one input source is given.
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-m", "--message", help="message text to sign or verify")
    group.add_argument("-f", "--file", help="read the message from this file instead")


# --- Commands ------------------------------------------------------------


def cmd_keygen(args: argparse.Namespace) -> int:
    """Execute the `keygen` subcommand to generate a NIST P-256 keypair.

    Prints keys to stdout if `--out` is omitted; otherwise writes `<out>.priv`
    and `<out>.pub` to disk.

    Args:
        args: Parsed CLI arguments (`out`, `force`).

    Returns:
        `EXIT_OK` (`0`) on success.

    Raises:
        CliError: If output files already exist without `--force` or cannot be written.
    """
    # Step 1: Generate a fresh ECDSA keypair (d, Q) and encode both components as hex.
    d, Q = generate_keypair(SECP256R1)
    private_hex = private_key_to_hex(d, SECP256R1)
    public_hex = public_key_to_hex(Q, SECP256R1)

    # Step 2: If no output file prefix was given, print both keys to stdout and exit.
    if args.out is None:
        print("Private key (keep secret):")
        print(private_hex)
        print("\nPublic key (share freely):")
        print(public_hex)
        return EXIT_OK

    # Step 3: Derive output filenames and guard against accidental overwrites.
    private_path = f"{args.out}.priv"
    public_path = f"{args.out}.pub"

    if not args.force:
        for path in (private_path, public_path):
            if os.path.exists(path):
                raise CliError(f"{path} already exists. Use --force to overwrite.")

    # Step 4: Write private (mode 0600) and public key files and report paths.
    _write_text_file(private_path, private_hex, private=True)
    _write_text_file(public_path, public_hex)

    print(f"Private key written to {private_path} (keep this secret)")
    print(f"Public key  written to {public_path}")
    return EXIT_OK


def cmd_sign(args: argparse.Namespace) -> int:
    """Execute the `sign` subcommand to sign a message with a private key file.

    Args:
        args: Parsed CLI arguments (`key`, `message`/`file`, `out`).

    Returns:
        `EXIT_OK` (`0`) on success.

    Raises:
        CliError: If the message or key file cannot be read, the key is invalid,
            or writing the signature fails.
    """
    # Step 1: Load raw message bytes from --message or --file.
    message = _load_message(args)

    # Step 2: Read and validate the hex-encoded private key scalar `d`.
    try:
        d = private_key_from_hex(_read_text_file(args.key, "Private key"), SECP256R1)
    except ValueError as exc:
        raise CliError(f"Invalid private key in {args.key}: {exc}")

    # Step 3: Compute the ECDSA signature `(r, s)` and serialize it to hex.
    r, s = sign(message, d, SECP256R1)
    signature_hex = signature_to_hex((r, s), SECP256R1)

    # Step 4: Write the hex signature to `--out` if provided, otherwise print to stdout.
    if args.out is not None:
        _write_text_file(args.out, signature_hex)
        print(f"Signature written to {args.out}")
    else:
        print(signature_hex)
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    """Execute the `verify` subcommand to check an ECDSA signature.

    Args:
        args: Parsed CLI arguments (`pub`, `message`/`file`, `signature`/`signature_file`).

    Returns:
        `EXIT_OK` (`0`) if valid; `EXIT_INVALID_SIGNATURE` (`2`) if invalid.

    Raises:
        CliError: If inputs cannot be read or the public key / signature format is malformed.
    """
    # Step 1: Load raw message bytes from --message or --file.
    message = _load_message(args)

    # Step 2: Read and validate the uncompressed SEC1 hex public key point `Q`.
    try:
        Q = public_key_from_hex(_read_text_file(args.pub, "Public key"), SECP256R1)
    except ValueError as exc:
        raise CliError(f"Invalid public key in {args.pub}: {exc}")

    # Step 3: Obtain the hex signature either directly from `-s` or from `-S` file.
    raw_signature = args.signature
    if raw_signature is None:
        raw_signature = _read_text_file(args.signature_file, "Signature")

    # Step 4: Parse the hex signature into `(r, s)`.
    try:
        signature = signature_from_hex(raw_signature, SECP256R1)
    except ValueError as exc:
        raise CliError(f"Invalid signature: {exc}")

    # Step 5: Run cryptographic verification and return the corresponding exit code.
    if verify(message, signature, Q, SECP256R1):
        print("VALID: the signature matches this message and public key.")
        return EXIT_OK

    print("INVALID: the signature does not match.")
    return EXIT_INVALID_SIGNATURE


# --- Argument parsing ----------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Construct and configure the top-level CLI argument parser and subcommands.

    Returns:
        Configured `argparse.ArgumentParser` instance with `keygen`, `sign`, and `verify`
        subparsers bound to their handler functions via `func` defaults.
    """
    # Step 1: Initialize root parser and require one subcommand.
    parser = argparse.ArgumentParser(
        prog="ecdsa",
        description="Sign and verify messages with ECDSA over NIST P-256.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Step 2: Configure `keygen` subcommand (`-o/--out`, `--force`).
    keygen = subparsers.add_parser("keygen", help="generate a new key pair")
    keygen.add_argument(
        "-o",
        "--out",
        help="basename for the key files (writes <name>.priv and <name>.pub); "
        "omit to print the keys instead",
    )
    keygen.add_argument(
        "--force", action="store_true", help="overwrite existing key files"
    )
    keygen.set_defaults(func=cmd_keygen)

    # Step 3: Configure `sign` subcommand (`-k/--key`, `-m/-f`, `-o/--out`).
    sign_parser = subparsers.add_parser("sign", help="sign a message")
    sign_parser.add_argument("-k", "--key", required=True, help="private key file")
    _add_message_options(sign_parser)
    sign_parser.add_argument("-o", "--out", help="write the signature to this file")
    sign_parser.set_defaults(func=cmd_sign)

    # Step 4: Configure `verify` subcommand (`-p/--pub`, `-m/-f`, `-s/-S`).
    verify_parser = subparsers.add_parser("verify", help="verify a signature")
    verify_parser.add_argument("-p", "--pub", required=True, help="public key file")
    _add_message_options(verify_parser)
    signature_source = verify_parser.add_mutually_exclusive_group(required=True)
    signature_source.add_argument("-s", "--signature", help="signature as hex")
    signature_source.add_argument(
        "-S", "--signature-file", help="read the signature from this file"
    )
    verify_parser.set_defaults(func=cmd_verify)

    return parser


def run_cli(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, dispatch the selected subcommand, and handle user errors.

    Args:
        argv: Optional list of argument strings (defaults to `sys.argv[1:]` when `None`).

    Returns:
        Process exit code (`EXIT_OK`, `EXIT_ERROR`, or `EXIT_INVALID_SIGNATURE`).
    """
    # Step 1: Parse command-line arguments into an `argparse.Namespace`.
    args = build_parser().parse_args(argv)

    # Step 2: Execute the bound command handler, translating `CliError` and Ctrl+C cleanly.
    try:
        return args.func(args)
    except CliError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return EXIT_ERROR