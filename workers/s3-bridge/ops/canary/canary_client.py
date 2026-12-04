"""Load one bucket and one credential for an S3 probe."""

from contextlib import contextmanager
import json
import os
import re
import stat
from urllib.parse import urlsplit

import boto3
from botocore.config import Config


@contextmanager
def private_file(path):
    with open(path, encoding="utf-8") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("Canary credentials need a private regular file")
        yield source


def load_config(path):
    with private_file(path) as source:
        config = json.load(source)
    if not isinstance(config, dict):
        raise ValueError("Expected a canary configuration object")
    return config


def https_origin(value):
    if not isinstance(value, str):
        raise ValueError("Expected an HTTPS origin")
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("Expected an HTTPS origin")
    return url


def bucket_name(config):
    name = config["bucket"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", name):
        raise ValueError("Invalid canary bucket name")
    return name


def s3_client(config):
    endpoint = https_origin(config["endpoint"])
    access_key = config["access_key_id"]
    secret_key = config["secret_access_key"]
    if not all(isinstance(value, str) and value.strip() for value in (access_key, secret_key)):
        raise ValueError("Canary credentials are required")
    return boto3.client(
        "s3",
        endpoint_url=endpoint.geturl(),
        region_name=config.get("region", "auto"),
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=Config(
            s3={"addressing_style": "path"},
            connect_timeout=10,
            read_timeout=60,
            retries={"total_max_attempts": 3, "mode": "standard"},
        ),
    )


def open_probe(path):
    config = load_config(path)
    bucket = bucket_name(config)
    return s3_client(config), bucket
