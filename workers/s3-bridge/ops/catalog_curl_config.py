"""Write only the TLS and proxy settings for a catalogue HTTPS request."""

import os
from pathlib import Path
import pwd
import re
import subprocess
import sys


# These take one value. In particular, do not accept prefixes, option bundles,
# includes, or proxy-pinnedpubkey (curl 8.5 can ignore a mismatched proxy pin).
VALUES = set(b"""
    cacert capath cert cert-type key key-type pass crlfile pinnedpubkey
    ciphers tls13-ciphers curves tls-max
    proxy proxy1.0 preproxy noproxy proxy-user proxy-service-name
    proxy-cacert proxy-capath proxy-cert proxy-cert-type proxy-key proxy-key-type
    proxy-pass proxy-crlfile proxy-ciphers proxy-tls13-ciphers
    socks4 socks4a socks5 socks5-hostname
""".split())
FLAGS = set(b"""
    ca-native cert-status tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3
    proxy-ca-native proxy-tlsv1 proxy-anyauth proxy-basic proxy-digest
    proxy-negotiate proxy-ntlm proxy-http2 proxytunnel
""".split())
SHORT = {b"-E": b"cert", b"-x": b"proxy", b"-U": b"proxy-user",
         b"-1": b"tlsv1", b"-p": b"proxytunnel", b"-L": b"location"}


def config_paths():
    # Follow the Linux curl 8.5 search order, including the passwd fallback.
    for key in ("CURL_HOME", "XDG_CONFIG_HOME", "HOME"):
        if os.environ.get(key):
            yield Path(os.environ[key]) / ".curlrc"
    if os.environ.get("HOME") and not (os.environ.get("CURL_HOME") or os.environ.get("XDG_CONFIG_HOME")):
        yield Path(os.environ["HOME"]) / ".config/curlrc"
    try:
        yield Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".curlrc"
    except KeyError:
        return


def option(line):
    if line[:2] in SHORT:
        name, value = SHORT[line[:2]], line[2:].lstrip()
    else:
        # With dashes curl requires whitespace. Bare names also allow : or =.
        if line.startswith(b"--"):
            match = re.fullmatch(rb"([\w.-]+)(?:\s+(.*))?", line[2:])
        else:
            match = re.fullmatch(rb"([\w.-]+)(?:(?:\s*[:=]\s*|\s+)(.+))?", line)
        if not match:
            raise ValueError
        name, value = match[1].lower(), match[2] or b""
    if name in FLAGS or name in (b"next", b"location", b"location-trusted"):
        if value:
            raise ValueError
    elif name in VALUES or name in (b"url", b"connect-to", b"resolve"):
        # Leave quoting and escape interpretation to curl. Require a single
        # complete argument so it cannot discard part of a restriction.
        if value == b'""' and name not in (b"proxy", b"noproxy", b"pass", b"proxy-pass"):
            raise ValueError
        if not re.fullmatch(rb'"(?:[^"\\]|\\.)*"|[^"\s]+', value):
            raise ValueError
    else:
        raise ValueError
    return name, value


def filter_config(path, source):
    settings = bytearray()
    denied_protocol = False
    has_url = False
    for number, raw in enumerate(source, 1):
        line = raw.strip()
        if not line or line.startswith(b"#"):
            continue
        try:
            if b"\x00" in raw or b"\r" in line:
                raise ValueError
            name, value = option(line)
        except ValueError:
            sys.exit(f"{path}:{number}: unsupported or ambiguous curl setting. "
                     "Use full TLS or proxy option names in this file.")
        if name == b"url":
            has_url = True
            if not value.strip(b'"').lower().startswith(b"https://"):
                denied_protocol = True
        elif name == b"next":
            # curl starts a new transfer only if the current one has a URL.
            if has_url:
                settings.clear()
                has_url = False
        elif name in (b"connect-to", b"resolve", b"location", b"location-trusted"):
            continue
        else:
            settings.extend(name + b" " + value + b"\n")

    # curl can warn and continue with a setting missing. Parse the same bytes
    # without a transfer first. Diagnostics may contain private option values.
    check = subprocess.run(["curl", "-q", "--config", "-", "--version"], input=settings,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    if check.returncode or check.stderr:
        sys.exit(f"{path}: curl could not accept all TLS and proxy settings")
    sys.stdout.buffer.write(settings)
    # The shell still makes the supplied request once, then reports failure.
    return 3 if denied_protocol else 0


def main():
    for path in config_paths():
        try:
            source = path.open("rb")
        except (FileNotFoundError, IsADirectoryError):
            continue
        with source:
            return filter_config(path, source)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except OSError as error:
        sys.exit(f"Could not load catalogue curl settings: {error}")
