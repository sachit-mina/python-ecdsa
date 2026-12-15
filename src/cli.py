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

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INVALID_SIGNATURE = 2


class CliError(Exception):
    """A user-facing error: reported as a message, never as a traceback."""


# --- Helpers -------------------------------------------------------------


def _read_text_file(path: str, what: str) -> str:
    try:
        with open(path, "r", encoding="ascii") as handle:
            return handle.read().strip()
    except FileNotFoundError:
        raise CliError(f"{what} file not found: {path}")
    except OSError as exc:
        raise CliError(f"Could not read {what} file {path}: {exc}")
    except UnicodeDecodeError:
        raise CliError(f"{what} file {path} is not valid hex text.")


def _write_text_file(path: str, content: str, private: bool = False) -> None:
    try:
        with open(path, "w", encoding="ascii") as handle:
            handle.write(content + "\n")
        if private:
            # Restrict a private key to the owner (no effect on Windows).
            os.chmod(path, 0o600)
    except OSError as exc:
        raise CliError(f"Could not write {path}: {exc}")


def _load_message(args: argparse.Namespace) -> bytes:
    """Return the message bytes from --message or --file."""
    if args.file is not None:
        try:
            with open(args.file, "rb") as handle:
                return handle.read()
        except FileNotFoundError:
            raise CliError(f"Message file not found: {args.file}")
        except OSError as exc:
            raise CliError(f"Could not read message file {args.file}: {exc}")
    return args.message.encode("utf-8")


def _add_message_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-m", "--message", help="message text to sign or verify")
    group.add_argument("-f", "--file", help="read the message from this file instead")


# --- Commands ------------------------------------------------------------


def cmd_keygen(args: argparse.Namespace) -> int:
    d, Q = generate_keypair(SECP256R1)

    private_hex = private_key_to_hex(d, SECP256R1)
    public_hex = public_key_to_hex(Q, SECP256R1)

    if args.out is None:
        print("Private key (keep secret):")
        print(private_hex)
        print("\nPublic key (share freely):")
        print(public_hex)
        return EXIT_OK

    private_path = f"{args.out}.priv"
    public_path = f"{args.out}.pub"

    if not args.force:
        for path in (private_path, public_path):
            if os.path.exists(path):
                raise CliError(f"{path} already exists. Use --force to overwrite.")

    _write_text_file(private_path, private_hex, private=True)
    _write_text_file(public_path, public_hex)

    print(f"Private key written to {private_path} (keep this secret)")
    print(f"Public key  written to {public_path}")
    return EXIT_OK


def cmd_sign(args: argparse.Namespace) -> int:
    message = _load_message(args)

    try:
        d = private_key_from_hex(_read_text_file(args.key, "Private key"), SECP256R1)
    except ValueError as exc:
        raise CliError(f"Invalid private key in {args.key}: {exc}")

    r, s = sign(message, d, SECP256R1)
    signature_hex = signature_to_hex((r, s), SECP256R1)

    if args.out is not None:
        _write_text_file(args.out, signature_hex)
        print(f"Signature written to {args.out}")
    else:
        print(signature_hex)
    return EXIT_OK


def cmd_verify(args: argparse.Namespace) -> int:
    message = _load_message(args)

    try:
        Q = public_key_from_hex(_read_text_file(args.pub, "Public key"), SECP256R1)
    except ValueError as exc:
        raise CliError(f"Invalid public key in {args.pub}: {exc}")

    raw_signature = args.signature
    if raw_signature is None:
        raw_signature = _read_text_file(args.signature_file, "Signature")

    try:
        signature = signature_from_hex(raw_signature, SECP256R1)
    except ValueError as exc:
        raise CliError(f"Invalid signature: {exc}")

    if verify(message, signature, Q, SECP256R1):
        print("VALID: the signature matches this message and public key.")
        return EXIT_OK

    print("INVALID: the signature does not match.")
    return EXIT_INVALID_SIGNATURE


# --- Argument parsing ----------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ecdsa",
        description="Sign and verify messages with ECDSA over NIST P-256.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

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

    sign_parser = subparsers.add_parser("sign", help="sign a message")
    sign_parser.add_argument("-k", "--key", required=True, help="private key file")
    _add_message_options(sign_parser)
    sign_parser.add_argument("-o", "--out", help="write the signature to this file")
    sign_parser.set_defaults(func=cmd_sign)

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
    """Parse the command line, run the requested command and return an exit code."""
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CliError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return EXIT_ERROR