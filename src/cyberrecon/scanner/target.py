import ipaddress
import logging
import os
import re
import socket

from urllib.parse import (
    SplitResult,
    urlsplit,
    urlunsplit,
)


ALLOWED_PORTS = {80, 443, 8080, 8443, 5001}
logger = logging.getLogger("cyberrecon")


class UnsafeTargetError(ValueError):
    """
    Raised when a URL resolves to an address that
    CyberRecon is not permitted to request.
    """


def is_production_environment():
    """
    Determine whether the application is running in production mode.
    """
    env = os.environ.get("CYBERRECON_ENV", "").strip().lower()
    prod_flag = os.environ.get("PRODUCTION", "").strip()
    return env in ("production", "prod") or prod_flag == "1"


def is_loopback_bind():
    """
    Determine whether the local server is bound to a loopback address.
    Defaults to 127.0.0.1.
    """
    bind_host = os.environ.get("CYBERRECON_BIND_HOST", "127.0.0.1").strip().lower()
    if bind_host in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(bind_host)
        return ip.is_loopback
    except ValueError:
        return False


def get_lab_mode_config():
    """
    Evaluate CYBERRECON_LAB_MODE with production guards.
    Lab mode is honored ONLY when:
    - CYBERRECON_LAB_MODE == "1"
    - CYBERRECON_ENV is not production
    - The server is bound to a loopback address.
    Otherwise it is ignored and reports enabled=False.
    """
    if os.environ.get("CYBERRECON_LAB_MODE", "0").strip() != "1":
        return {"enabled": False, "allowlist": [], "raw": "", "reason": "disabled"}

    if is_production_environment():
        logger.warning(
            "CYBERRECON_LAB_MODE is ignored because production environment is active."
        )
        return {"enabled": False, "allowlist": [], "raw": "", "reason": "production_guard"}

    if not is_loopback_bind():
        logger.warning(
            "CYBERRECON_LAB_MODE is ignored because server is not bound to a loopback address."
        )
        return {"enabled": False, "allowlist": [], "raw": "", "reason": "non_loopback_bind"}

    raw = os.environ.get("CYBERRECON_LAB_ALLOWLIST", "").strip()
    allowlist = []
    if raw:
        for item in raw.split(","):
            cleaned = item.strip()
            if cleaned:
                allowlist.append(cleaned)

    return {"enabled": True, "allowlist": allowlist, "raw": raw, "reason": "active"}


def is_cyberrecon_self(hostname, port, addresses):
    """
    Detect if the target is CyberRecon itself to prevent recursive self-scans.
    Friendly message: 'That is CyberRecon itself'
    """
    try:
        own_port = int(os.environ.get("CYBERRECON_PORT", "5000"))
    except ValueError:
        own_port = 5000

    target_port = port if port is not None else 80

    if target_port == own_port:
        if hostname.lower() in ("localhost", "127.0.0.1", "::1"):
            return True
        for addr in addresses:
            try:
                ip = ipaddress.ip_address(addr)
                if ip.is_loopback:
                    return True
            except ValueError:
                pass
    return False


def is_address_allowed_in_lab(ip_object, hostname, port, allowlist):
    """
    Validate whether an IP address is permitted in Local Lab mode.
    - Loopback (127.0.0.0/8, ::1) allowed by default.
    - RFC1918 private (10/8, 172.16/12, 192.168/16) and private hostnames allowed ONLY if in allowlist.
    - Link-local (169.254.0.0/16, fe80::/10), 0.0.0.0, multicast are NEVER allowed, even if in allowlist.
    - Global public IPs are allowed.
    """
    # 1. Hard-blocked link-local, unspecified, multicast
    if ip_object.is_link_local:
        return False, "link-local"
    try:
        if ip_object in ipaddress.ip_network("169.254.0.0/16"):
            return False, "link-local"
    except (TypeError, ValueError):
        pass

    if ip_object.is_unspecified or str(ip_object) == "0.0.0.0":
        return False, "unspecified"

    if ip_object.is_multicast:
        return False, "multicast"

    # 2. Loopback allowed by default
    if ip_object.is_loopback or hostname.lower() == "localhost":
        return True, "loopback"

    # 3. Global routable allowed
    if ip_object.is_global:
        return True, "global"

    # 4. Private networks: check allowlist
    if ip_object.is_private:
        target_host_port = f"{hostname}:{port}" if port else hostname
        for item in allowlist:
            if "/" in item:
                try:
                    net = ipaddress.ip_network(item, strict=False)
                    if ip_object in net:
                        return True, "allowlisted_network"
                except ValueError:
                    pass
            else:
                if item.lower() in (hostname.lower(), target_host_port.lower(), str(ip_object)):
                    return True, "allowlisted_host"
                try:
                    item_ip = ipaddress.ip_address(item)
                    if item_ip == ip_object:
                        return True, "allowlisted_ip"
                except ValueError:
                    pass
        return False, "private_not_allowlisted"

    return False, "non-public"


def is_lab_target(hostname, addresses):
    """
    Determine if a target destination qualifies as a local lab target.
    """
    if hostname.lower() == "localhost":
        return True
    for addr in addresses:
        try:
            ip = ipaddress.ip_address(addr)
            if ip.is_loopback or ip.is_private:
                return True
        except ValueError:
            pass
    return False


def has_explicit_scheme(raw_target):
    """
    Determine whether the user explicitly supplied
    HTTP or HTTPS.
    """

    if not isinstance(
        raw_target,
        str,
    ):
        return False

    target = raw_target.strip().lower()

    return (
        target.startswith(
            "http://"
        )
        or target.startswith(
            "https://"
        )
    )


def is_valid_hostname(hostname):
    """
    Validate a hostname or IP address.

    localhost is syntactically valid because it is
    useful for CyberRecon's controlled development
    target.

    Whether CyberRecon is actually allowed to connect
    to localhost is handled separately by the SSRF
    protection policy.
    """

    if not hostname:
        return False

    hostname = hostname.strip()

    if not hostname:
        return False

    if any(
        character.isspace()
        for character in hostname
    ):
        return False


    # -----------------------------------------------------
    # IP ADDRESS
    # -----------------------------------------------------

    try:

        ipaddress.ip_address(
            hostname
        )

        return True

    except ValueError:

        pass


    # -----------------------------------------------------
    # LOCALHOST
    # -----------------------------------------------------

    if hostname.lower() == "localhost":
        return True


    # -----------------------------------------------------
    # IDNA / DOMAIN NAME
    # -----------------------------------------------------

    try:

        ascii_hostname = (
            hostname
            .encode("idna")
            .decode("ascii")
        )

    except UnicodeError:

        return False


    if len(ascii_hostname) > 253:
        return False


    if ascii_hostname.endswith("."):

        ascii_hostname = (
            ascii_hostname[:-1]
        )


    if not ascii_hostname:
        return False


    labels = ascii_hostname.split(".")


    label_pattern = re.compile(
        r"^[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}"
        r"[A-Za-z0-9])?$"
    )


    for label in labels:

        if not label:
            return False

        if len(label) > 63:
            return False

        if not label_pattern.fullmatch(
            label
        ):
            return False


    return True


def normalize_target(raw_target, is_lab=None):
    """
    Validate and normalize a user-supplied HTTP/HTTPS
    target.

    Behaviour:
    - trims surrounding whitespace
    - rejects internal whitespace
    - prefers HTTPS if no scheme is supplied
    - allows only HTTP/HTTPS
    - rejects credentials embedded in URLs
    - validates hostname/IP
    - validates ports: standard ports {80, 443, 8080, 8443, 5001} normally;
      any port 1-65535 in lab mode
    - preserves path and query string
    - removes URL fragments
    """

    if not isinstance(
        raw_target,
        str,
    ):
        raise ValueError(
            "Target must be a string."
        )


    target = raw_target.strip()


    if not target:

        raise ValueError(
            "Enter a target domain or URL."
        )


    if any(
        character.isspace()
        for character in target
    ):

        raise ValueError(
            "Target must not contain whitespace."
        )


    if "://" not in target:

        target = (
            "https://"
            + target
        )


    parsed = urlsplit(
        target
    )


    scheme = parsed.scheme.lower()


    if scheme not in {
        "http",
        "https",
    }:

        raise ValueError(
            "Only HTTP and HTTPS targets "
            "are supported."
        )


    if (
        parsed.username is not None
        or parsed.password is not None
    ):

        raise ValueError(
            "URLs containing embedded "
            "credentials are not allowed."
        )


    hostname = parsed.hostname


    if not hostname:

        raise ValueError(
            "Target hostname is missing."
        )


    if not is_valid_hostname(
        hostname
    ):

        raise ValueError(
            "Target hostname or IP address "
            "is invalid."
        )


    # Accessing parsed.port performs urllib's
    # numeric/range validation.
    try:

        port = parsed.port

    except ValueError as error:

        raise ValueError(
            "Target contains an invalid port."
        ) from error

    if is_lab is None:
        is_lab = get_lab_mode_config()["enabled"]

    if port is not None:
        if is_lab:
            if not (1 <= port <= 65535):
                raise ValueError(
                    f"Port {port} is not permitted. Valid port range is 1-65535."
                )
        else:
            if port not in ALLOWED_PORTS:
                raise ValueError(
                    f"Port {port} is not permitted. Only standard web ports (80, 443, 8080, 8443) are supported."
                )


    # -----------------------------------------------------
    # NORMALIZE HOSTNAME
    # -----------------------------------------------------

    try:

        ip_object = ipaddress.ip_address(
            hostname
        )

        normalized_hostname = str(
            ip_object
        )


        if ip_object.version == 6:

            normalized_hostname = (
                f"[{normalized_hostname}]"
            )


    except ValueError:

        normalized_hostname = (
            hostname
            .encode("idna")
            .decode("ascii")
            .lower()
        )


    netloc = normalized_hostname


    if port is not None:

        netloc = (
            f"{netloc}:{port}"
        )


    normalized = SplitResult(
        scheme=scheme,
        netloc=netloc,
        path=parsed.path,
        query=parsed.query,
        fragment="",
    )


    return urlunsplit(
        normalized
    )


def private_targets_allowed():
    """
    Return True only when the operator has explicitly
    enabled private/local target access.

    This option exists for the controlled CyberRecon
    demonstration environment.

    It should remain disabled in normal deployments.
    """

    return (
        os.environ.get(
            "CYBERRECON_ALLOW_PRIVATE_TARGETS",
            "0",
        )
        == "1"
    )


def resolve_target_addresses(hostname):
    """
    Resolve all IPv4/IPv6 addresses currently returned
    for a hostname.

    socket.gaierror is intentionally allowed to propagate
    so the reconnaissance layer can report DNS failures
    separately from SSRF-policy failures.
    """

    results = socket.getaddrinfo(
        hostname,
        None,
        type=socket.SOCK_STREAM,
    )


    addresses = []


    for result in results:

        sockaddr = result[4]

        if not sockaddr:
            continue


        address = sockaddr[0]


        if (
            address
            not in addresses
        ):

            addresses.append(
                address
            )


    if not addresses:

        raise socket.gaierror(
            "No addresses returned by DNS."
        )


    return addresses


def describe_blocked_address(
    ip_object,
):
    """
    Produce a human-readable reason for rejecting
    a non-public destination.
    """

    if ip_object.is_loopback:

        return "loopback"


    if ip_object.is_link_local:

        return "link-local"


    if ip_object.is_multicast:

        return "multicast"


    if ip_object.is_unspecified:

        return "unspecified"


    if ip_object.is_reserved:

        return "reserved"


    if ip_object.is_private:

        return "private"


    return "non-public"


def validate_network_destination(
    target_url,
    allow_private=None,
    is_lab=None,
):
    """
    Resolve and validate a URL before CyberRecon makes
    a network request.

    In normal mode every resolved address must be a
    globally routable address.

    In lab mode:
    - loopback (127.0.0.0/8, ::1) allowed by default
    - RFC1918 private ranges and private hostnames allowed ONLY if in allowlist
    - link-local (169.254.0.0/16, fe80::/10), 0.0.0.0, multicast NEVER allowed
    - CyberRecon self-scan blocked: 'That is CyberRecon itself'

    All DNS answers are inspected. A hostname that
    resolves to both public and private addresses is
    rejected rather than selecting only the public one.
    """

    if is_lab is None:
        is_lab = get_lab_mode_config()["enabled"]

    normalized_url = normalize_target(
        target_url,
        is_lab=is_lab,
    )


    parsed = urlsplit(
        normalized_url
    )


    hostname = parsed.hostname
    port = parsed.port


    if hostname is None:

        raise ValueError(
            "Target hostname is missing."
        )


    addresses = resolve_target_addresses(
        hostname
    )


    # Check CyberRecon self-scan prevention
    if is_cyberrecon_self(hostname, port, addresses):
        raise UnsafeTargetError("That is CyberRecon itself")


    if is_lab:
        cfg = get_lab_mode_config()
        allowlist = cfg.get("allowlist", [])
        for address in addresses:
            try:
                ip_object = (
                    ipaddress.ip_address(
                        address
                    )
                )
            except ValueError as error:
                raise UnsafeTargetError(
                    "Target resolved to an "
                    "invalid IP address."
                ) from error

            # IPv4 mapped IPv6 check
            if ip_object.version == 6 and ip_object.ipv4_mapped:
                ip_check = ip_object.ipv4_mapped
            else:
                ip_check = ip_object

            allowed, reason = is_address_allowed_in_lab(
                ip_check, hostname, port, allowlist
            )
            if not allowed:
                if reason == "link-local":
                    raise UnsafeTargetError(
                        "CyberRecon blocked the target "
                        "because it resolves to a "
                        f"link-local network address: {address}"
                    )
                elif reason == "unspecified":
                    raise UnsafeTargetError(
                        "CyberRecon blocked the target "
                        "because it resolves to an "
                        f"unspecified network address: {address}"
                    )
                elif reason == "multicast":
                    raise UnsafeTargetError(
                        "CyberRecon blocked the target "
                        "because it resolves to a "
                        f"multicast network address: {address}"
                    )
                elif reason == "private_not_allowlisted":
                    raise UnsafeTargetError(
                        "CyberRecon blocked the target "
                        f"because '{address}' is a private address "
                        "not listed in CYBERRECON_LAB_ALLOWLIST."
                    )
                else:
                    raise UnsafeTargetError(
                        "CyberRecon blocked the target "
                        "because it resolves to a "
                        f"{reason} network address: {address}"
                    )

        return addresses


    if allow_private is None:

        allow_private = (
            private_targets_allowed()
        )


    if allow_private:

        return addresses


    for address in addresses:

        try:

            ip_object = (
                ipaddress.ip_address(
                    address
                )
            )

        except ValueError as error:

            raise UnsafeTargetError(
                "Target resolved to an "
                "invalid IP address."
            ) from error


        if not ip_object.is_global:

            reason = (
                describe_blocked_address(
                    ip_object
                )
            )

            msg = (
                "CyberRecon blocked the target "
                "because it resolves to a "
                f"{reason} network address: "
                f"{address}"
            )
            if not is_production_environment():
                msg += ". See Local lab mode in the README."

            raise UnsafeTargetError(msg)

        if ip_object.version == 6 and ip_object.ipv4_mapped:
            if not ip_object.ipv4_mapped.is_global:
                mapped_reason = describe_blocked_address(ip_object.ipv4_mapped)
                msg = (
                    "CyberRecon blocked the target "
                    "because it resolves to a "
                    f"{mapped_reason} network address: "
                    f"{address}"
                )
                if not is_production_environment():
                    msg += ". See Local lab mode in the README."
                raise UnsafeTargetError(msg)


    return addresses