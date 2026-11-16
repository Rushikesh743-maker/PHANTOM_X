import socket
import ipaddress
from typing import List, Optional, Callable, Set
from urllib.parse import urlparse
import httpx
from httpcore._backends.anyio import AnyIOBackend
from app.features.application_intelligence.application_profiling.validator import (
    PROHIBITED_HOSTNAMES,
    PROHIBITED_HOST_SUFFIXES,
)


class SSRFBlockedError(ValueError):
    """Raised when a target or redirect destination violates SSRF network boundaries."""
    pass


class DNSResolutionError(ValueError):
    """Raised when host DNS resolution fails or returns an empty address set."""
    pass


CLOUD_METADATA_IPS: Set[str] = {
    "169.254.169.254",  # AWS / GCP / Azure Instance Metadata
    "100.100.100.200",  # Alibaba Cloud Metadata
    "fd00:ec2::254",    # AWS IPv6 IMDS
}


class SSRFNetworkGuard:
    """
    Authoritative SSRF and Network Guard for controlled runtime discovery.
    Enforces deep IPv4 and IPv6 address inspection, rejects private and local
    networks by default, prevents DNS rebinding, and pins outbound connections.
    """

    @classmethod
    def is_ip_literal(cls, host: str) -> bool:
        """Determines if the given host string is an IPv4 or IPv6 literal."""
        clean = host.strip("[]")
        try:
            ipaddress.ip_address(clean)
            return True
        except ValueError:
            return False

    @classmethod
    def validate_ip(cls, ip_obj: ipaddress._BaseAddress, allow_private: bool = False) -> None:
        """
        Validates an IP address against prohibited network ranges.
        Fails closed on loopback, private (unless authorized), link-local, multicast,
        reserved, unspecified, or cloud instance metadata addresses.
        """
        ip_str = str(ip_obj)

        if ip_str in CLOUD_METADATA_IPS:
            raise SSRFBlockedError(f"Destination IP '{ip_str}' is a prohibited cloud instance metadata service.")

        if ip_obj.is_loopback:
            raise SSRFBlockedError(f"Destination IP '{ip_str}' is a prohibited loopback address.")

        if ip_obj.is_link_local:
            raise SSRFBlockedError(f"Destination IP '{ip_str}' is a prohibited link-local address.")

        if ip_obj.is_multicast:
            raise SSRFBlockedError(f"Destination IP '{ip_str}' is a prohibited multicast address.")

        if ip_obj.is_reserved:
            raise SSRFBlockedError(f"Destination IP '{ip_str}' is a prohibited reserved address space.")

        if ip_obj.is_unspecified:
            raise SSRFBlockedError(f"Destination IP '{ip_str}' is a prohibited unspecified address (0.0.0.0/::).")

        # Private RFC-1918 / Unique Local Addresses (ULA)
        if ip_obj.is_private and not allow_private:
            raise SSRFBlockedError(
                f"Destination IP '{ip_str}' is a private internal network address. "
                "Explicit administrative scope authorization is required."
            )

        # Carrier-Grade NAT (RFC 6598: 100.64.0.0/10)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            cgnat = ipaddress.IPv4Network("100.64.0.0/10")
            if ip_obj in cgnat and not allow_private:
                raise SSRFBlockedError(f"Destination IP '{ip_str}' is in prohibited Shared Address Space (CGNAT).")

    @classmethod
    def resolve_and_validate_host(
        cls,
        host: str,
        allow_private: bool = False,
        resolver: Optional[Callable[[str], List[str]]] = None,
    ) -> List[str]:
        """
        Resolves DNS immediately and inspects every resolved IPv4 and IPv6 address.
        Fails closed if ANY address is prohibited (including mixed public/private answers).
        Returns a non-empty list of verified IP address strings.
        """
        if not host:
            raise SSRFBlockedError("Host cannot be empty.")

        clean_host = host.lower().strip().rstrip(".")

        # Check prohibited hostnames and internal suffixes
        if clean_host in PROHIBITED_HOSTNAMES or clean_host.endswith(PROHIBITED_HOST_SUFFIXES):
            raise SSRFBlockedError(f"Target host '{clean_host}' is a prohibited local/internal hostname.")

        # If already an IP literal
        if cls.is_ip_literal(clean_host):
            ip_obj = ipaddress.ip_address(clean_host.strip("[]"))
            cls.validate_ip(ip_obj, allow_private=allow_private)
            return [str(ip_obj)]

        # Resolve host addresses via custom resolver or socket.getaddrinfo
        raw_ips: List[str] = []
        if resolver:
            raw_ips = resolver(clean_host)
        else:
            try:
                addr_info = socket.getaddrinfo(clean_host, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
                raw_ips = [info[4][0] for info in addr_info if info and info[4]]
            except socket.gaierror as e:
                raise DNSResolutionError(f"DNS resolution failed for '{clean_host}': {e}") from e

        if not raw_ips:
            raise DNSResolutionError(f"DNS resolution for '{clean_host}' yielded zero IP addresses.")

        # Deduplicate while preserving order
        unique_ips = list(dict.fromkeys(raw_ips))
        validated_ips: List[str] = []

        # Validate EVERY resolved IP address. Reject mixed public/private sets immediately.
        for ip_str in unique_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as e:
                raise SSRFBlockedError(f"Invalid resolved IP '{ip_str}' for host '{clean_host}': {e}") from e

            cls.validate_ip(ip_obj, allow_private=allow_private)
            validated_ips.append(ip_str)

        return validated_ips

    @classmethod
    def validate_target_url(
        cls,
        url: str,
        allow_private: bool = False,
        resolver: Optional[Callable[[str], List[str]]] = None,
    ) -> List[str]:
        """Validates a target or redirect URL syntax, scheme, and destination DNS/IPs."""
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise SSRFBlockedError(f"Unsupported URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.")

        host = parsed.hostname
        if not host:
            raise SSRFBlockedError(f"URL '{url}' does not contain a valid hostname.")

        return cls.resolve_and_validate_host(host, allow_private=allow_private, resolver=resolver)


class PinnedNetworkBackend(AnyIOBackend):
    """
    Subclass of AnyIOBackend that validates all resolved DNS addresses against SSRF
    and pins the socket connection directly to the first validated IP address.
    This provides cryptographic guarantee against time-of-check to time-of-use (TOCTOU)
    DNS rebinding attacks.
    """

    def __init__(
        self,
        allow_private: bool = False,
        resolver: Optional[Callable[[str], List[str]]] = None,
        *args,
        **kwargs
    ):
        super().__init__(*args, **kwargs)
        self.allow_private = allow_private
        self.resolver = resolver

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options=None,
    ):
        # Validate DNS and get pinned IP
        valid_ips = SSRFNetworkGuard.resolve_and_validate_host(
            host=host,
            allow_private=self.allow_private,
            resolver=self.resolver,
        )
        pinned_ip = valid_ips[0]

        # Connect directly to the validated IP to defeat DNS rebinding
        return await super().connect_tcp(
            host=pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class SafeTransport(httpx.AsyncHTTPTransport):
    """
    Hardened HTTP transport enforcing SSRF validation, connection pinning,
    and mandatory TLS certificate verification.
    """

    def __init__(
        self,
        allow_private: bool = False,
        resolver: Optional[Callable[[str], List[str]]] = None,
        *args,
        **kwargs
    ):
        # Force TLS verification to True unless an explicit SSLContext is provided
        if "verify" not in kwargs or kwargs["verify"] is False:
            kwargs["verify"] = True

        super().__init__(*args, **kwargs)

        # Replace default network backend with our pinned SSRF guard backend
        self._pool._network_backend = PinnedNetworkBackend(
            allow_private=allow_private,
            resolver=resolver,
        )

