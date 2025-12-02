# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""Talk to a DNS server."""

import base64
import contextlib
import random
import socket
import struct
import time
import urllib.parse
from typing import Any, Dict, Optional, Tuple, cast

import dns.asyncbackend
import dns.exception
import dns.inet
import dns.message
import dns.name
import dns.quic
import dns.rdatatype
import dns.transaction
import dns.tsig
import dns.xfr
from dns._asyncbackend import NullContext
from dns.query import (
    BadResponse,
    HTTPVersion,
    NoDOH,
    NoDOQ,
    UDPMode,
    _check_status,
    _compute_times,
    _matches_destination,
    _remaining,
    have_doh,
    make_ssl_context,
)

try:
    import ssl
except ImportError:
    import dns._no_ssl as ssl  # type: ignore

if have_doh:
    import httpx

import os

# for brevity
_lltuple = dns.inet.low_level_address_tuple


class TimeoutConfig:
    """Timeout configuration for DNS queries.

    Attributes:
        connect_timeout: Timeout for establishing a connection, in seconds.
        read_timeout: Timeout for receiving the first response data, in seconds.
        total_timeout: Total timeout for the entire query operation, in seconds.
    """

    def __init__(self,
                 connect_timeout: float | None = None,
                 read_timeout: float | None = None,
                 total_timeout: float | None = None):
        """Initialize a TimeoutConfig instance.

        Args:
            connect_timeout: Timeout for establishing a connection, in seconds.
            read_timeout: Timeout for receiving the first response data, in seconds.
            total_timeout: Total timeout for the entire query operation, in seconds.

        Environment Variables:
            DNS_CONNECT_TIMEOUT: Global default for connect_timeout.
            DNS_READ_TIMEOUT: Global default for read_timeout.
            DNS_TOTAL_TIMEOUT: Global default for total_timeout.
        """
        # Get default values from environment variables
        default_connect_timeout = float(os.getenv("DNS_CONNECT_TIMEOUT", "5.0"))
        default_read_timeout = float(os.getenv("DNS_READ_TIMEOUT", "10.0"))
        default_total_timeout = float(os.getenv("DNS_TOTAL_TIMEOUT", "30.0"))

        # Set timeout values, using defaults if not provided
        self.connect_timeout = connect_timeout or default_connect_timeout
        self.read_timeout = read_timeout or default_read_timeout
        self.total_timeout = total_timeout or default_total_timeout

    def __repr__(self) -> str:
        return (f"TimeoutConfig(connect_timeout={self.connect_timeout}, "
                f"read_timeout={self.read_timeout}, total_timeout={self.total_timeout})")


def _source_tuple(af, address, port):
    # Make a high level source tuple, or return None if address and port
    # are both None
    if address or port:
        if address is None:
            if af == socket.AF_INET:
                address = "0.0.0.0"
            elif af == socket.AF_INET6:
                address = "::"
            else:
                raise NotImplementedError(f"unknown address family {af}")
        return (address, port)
    else:
        return None


def _timeout(expiration, now=None):
    if expiration is not None:
        if not now:
            now = time.time()
        return max(expiration - now, 0)
    else:
        return None


async def send_udp(
    sock: dns.asyncbackend.DatagramSocket,
    what: dns.message.Message | bytes,
    destination: Any,
    expiration: float | None = None,
) -> Tuple[int, float]:
    """Send a DNS message to the specified UDP socket.

    *sock*, a ``dns.asyncbackend.DatagramSocket``.

    *what*, a ``bytes`` or ``dns.message.Message``, the message to send.

    *destination*, a destination tuple appropriate for the address family
    of the socket, specifying where to send the query.

    *expiration*, a ``float`` or ``None``, the absolute time at which
    a timeout exception should be raised.  If ``None``, no timeout will
    occur.  The expiration value is meaningless for the asyncio backend, as
    asyncio's transport sendto() never blocks.

    Returns an ``(int, float)`` tuple of bytes sent and the sent time.
    """

    if isinstance(what, dns.message.Message):
        what = what.to_wire()
    sent_time = time.time()
    n = await sock.sendto(what, destination, _timeout(expiration, sent_time))
    return (n, sent_time)


async def receive_udp(
    sock: dns.asyncbackend.DatagramSocket,
    destination: Any | None = None,
    expiration: float | None = None,
    ignore_unexpected: bool = False,
    one_rr_per_rrset: bool = False,
    keyring: Dict[dns.name.Name, dns.tsig.Key] | None = None,
    request_mac: bytes | None = b"",
    ignore_trailing: bool = False,
    raise_on_truncation: bool = False,
    ignore_errors: bool = False,
    query: dns.message.Message | None = None,
) -> Any:
    """Read a DNS message from a UDP socket.

    *sock*, a ``dns.asyncbackend.DatagramSocket``.

    See :py:func:`dns.query.receive_udp()` for the documentation of the other
    parameters, and exceptions.

    Returns a ``(dns.message.Message, float, tuple)`` tuple of the received message, the
    received time, and the address where the message arrived from.
    """

    wire = b""
    while True:
        (wire, from_address) = await sock.recvfrom(65535, _timeout(expiration))
        if not _matches_destination(
            sock.family, from_address, destination, ignore_unexpected
        ):
            continue
        received_time = time.time()
        try:
            r = dns.message.from_wire(
                wire,
                keyring=keyring,
                request_mac=request_mac,
                one_rr_per_rrset=one_rr_per_rrset,
                ignore_trailing=ignore_trailing,
                raise_on_truncation=raise_on_truncation,
            )
        except dns.message.Truncated as e:
            # See the comment in query.py for details.
            if (
                ignore_errors
                and query is not None
                and not query.is_response(e.message())
            ):
                continue
            else:
                raise
        except Exception:
            if ignore_errors:
                continue
            else:
                raise
        if ignore_errors and query is not None and not query.is_response(r):
            continue
        return (r, received_time, from_address)


async def udp(
    q: dns.message.Message,
    where: str,
    timeout: float | None = None,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    total_timeout: float | None = None,
    port: int = 53,
    source: str | None = None,
    source_port: int = 0,
    ignore_unexpected: bool = False,
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    raise_on_truncation: bool = False,
    sock: dns.asyncbackend.DatagramSocket | None = None,
    backend: dns.asyncbackend.Backend | None = None,
    ignore_errors: bool = False,
    retry_count: int = 1,
    cancel_callback: Optional[Callable[[], None]] = None,
) -> dns.message.Message:
    """Return the response obtained after sending a query via UDP.

    *sock*, a ``dns.asyncbackend.DatagramSocket``, or ``None``,
    the socket to use for the query.  If ``None``, the default, a
    socket is created.  Note that if a socket is provided, the
    *source*, *source_port*, and *backend* are ignored.

    *backend*, a ``dns.asyncbackend.Backend``, or ``None``.  If ``None``,
    the default, then dnspython will use the default backend.

    *timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  This parameter is deprecated in favor of
    *total_timeout* and will be removed in a future version.

    *connect_timeout*, a ``float`` or ``None``, the timeout for establishing
    a connection, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *read_timeout*, a ``float`` or ``None``, the timeout for receiving the
    first response data, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *total_timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *retry_count*, an ``int``, the number of times to retry the query if
    it times out.  Defaults to 1.

    *cancel_callback*, a ``Callable[[], None]`` or ``None``, a callback
    function to execute if the query is cancelled or times out.  Defaults
    to None.

    See :py:func:`dns.query.udp()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """
    # Initialize timeout configuration
    timeout_config = TimeoutConfig(connect_timeout, read_timeout, total_timeout)
    
    # Use timeout parameter if total_timeout is not provided (backward compatibility)
    if timeout is not None and timeout_config.total_timeout is None:
        timeout_config.total_timeout = timeout
    
    # Compute total expiration time
    begin_time = time.time()
    total_expiration = begin_time + timeout_config.total_timeout
    
    af = dns.inet.af_for_address(where)
    destination = _lltuple((where, port), af)
    
    # Try the query up to retry_count + 1 times
    for attempt in range(retry_count + 1):
        try:
            # Compute expiration times for this attempt
            attempt_begin_time = time.time()
            connect_expiration = attempt_begin_time + timeout_config.connect_timeout
            read_expiration = attempt_begin_time + timeout_config.read_timeout
            attempt_expiration = min(connect_expiration, read_expiration, total_expiration)
            
            if sock and attempt == 0:
                # Use provided socket for first attempt only
                cm: contextlib.AbstractAsyncContextManager = NullContext(sock)
            else:
                # Create a new socket for each attempt
                if not backend:
                    backend = dns.asyncbackend.get_default_backend()
                # Use a different source port for each retry
                current_source_port = source_port if attempt == 0 else 0
                stuple = _source_tuple(af, source, current_source_port)
                if backend.datagram_connection_required():
                    dtuple = (where, port)
                else:
                    dtuple = None
                cm = await backend.make_socket(
                    af, socket.SOCK_DGRAM, 0, stuple, dtuple, timeout=timeout_config.connect_timeout
                )
            
            async with cm as s:
                # Send the query
                await send_udp(s, q, destination, attempt_expiration)  # pyright: ignore
                
                # Receive the response
                (r, received_time, _) = await receive_udp(
                    s,  # pyright: ignore
                    destination,
                    attempt_expiration,
                    ignore_unexpected,
                    one_rr_per_rrset,
                    q.keyring,
                    q.mac,
                    ignore_trailing,
                    raise_on_truncation,
                    ignore_errors,
                    q,
                )
                
                # Process the response
                r.time = received_time - begin_time
                if not (ignore_errors or q.is_response(r)):
                    raise BadResponse
                return r
                
        except dns.exception.Timeout:
            # If this is the last attempt, raise a TotalTimeout exception
            if attempt == retry_count:
                if cancel_callback:
                    cancel_callback()
                raise dns.exception.TotalTimeout(
                    timeout=timeout_config.total_timeout,
                    address=where,
                    port=port,
                    protocol="UDP"
                ) from None
            # Otherwise, continue to the next attempt
            continue
        except Exception as e:
            # If an error occurs, raise it immediately (no retry)
            if cancel_callback:
                cancel_callback()
            # Convert underlying IO exceptions to dnspython custom exceptions
            if isinstance(e, (ConnectionRefusedError, socket.gaierror, socket.timeout)):
                raise dns.exception.Timeout(
                    timeout=timeout_config.total_timeout,
                    address=where,
                    port=port,
                    protocol="UDP"
                ) from e
            else:
                raise


async def udp_with_fallback(
    q: dns.message.Message,
    where: str,
    timeout: float | None = None,
    port: int = 53,
    source: str | None = None,
    source_port: int = 0,
    ignore_unexpected: bool = False,
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    udp_sock: dns.asyncbackend.DatagramSocket | None = None,
    tcp_sock: dns.asyncbackend.StreamSocket | None = None,
    backend: dns.asyncbackend.Backend | None = None,
    ignore_errors: bool = False,
) -> Tuple[dns.message.Message, bool]:
    """Return the response to the query, trying UDP first and falling back
    to TCP if UDP results in a truncated response.

    *udp_sock*, a ``dns.asyncbackend.DatagramSocket``, or ``None``,
    the socket to use for the UDP query.  If ``None``, the default, a
    socket is created.  Note that if a socket is provided the *source*,
    *source_port*, and *backend* are ignored for the UDP query.

    *tcp_sock*, a ``dns.asyncbackend.StreamSocket``, or ``None``, the
    socket to use for the TCP query.  If ``None``, the default, a
    socket is created.  Note that if a socket is provided *where*,
    *source*, *source_port*, and *backend*  are ignored for the TCP query.

    *backend*, a ``dns.asyncbackend.Backend``, or ``None``.  If ``None``,
    the default, then dnspython will use the default backend.

    See :py:func:`dns.query.udp_with_fallback()` for the documentation
    of the other parameters, exceptions, and return type of this
    method.
    """
    try:
        response = await udp(
            q,
            where,
            timeout,
            port,
            source,
            source_port,
            ignore_unexpected,
            one_rr_per_rrset,
            ignore_trailing,
            True,
            udp_sock,
            backend,
            ignore_errors,
        )
        return (response, False)
    except dns.message.Truncated:
        response = await tcp(
            q,
            where,
            timeout,
            port,
            source,
            source_port,
            one_rr_per_rrset,
            ignore_trailing,
            tcp_sock,
            backend,
        )
        return (response, True)


async def send_tcp(
    sock: dns.asyncbackend.StreamSocket,
    what: dns.message.Message | bytes,
    expiration: float | None = None,
) -> Tuple[int, float]:
    """Send a DNS message to the specified TCP socket.

    *sock*, a ``dns.asyncbackend.StreamSocket``.

    See :py:func:`dns.query.send_tcp()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """

    if isinstance(what, dns.message.Message):
        tcpmsg = what.to_wire(prepend_length=True)
    else:
        # copying the wire into tcpmsg is inefficient, but lets us
        # avoid writev() or doing a short write that would get pushed
        # onto the net
        tcpmsg = len(what).to_bytes(2, "big") + what
    sent_time = time.time()
    await sock.sendall(tcpmsg, _timeout(expiration, sent_time))
    return (len(tcpmsg), sent_time)


async def _read_exactly(sock, count, expiration):
    """Read the specified number of bytes from stream.  Keep trying until we
    either get the desired amount, or we hit EOF.
    """
    s = b""
    while count > 0:
        n = await sock.recv(count, _timeout(expiration))
        if n == b"":
            raise EOFError("EOF")
        count = count - len(n)
        s = s + n
    return s


async def receive_tcp(
    sock: dns.asyncbackend.StreamSocket,
    expiration: float | None = None,
    one_rr_per_rrset: bool = False,
    keyring: Dict[dns.name.Name, dns.tsig.Key] | None = None,
    request_mac: bytes | None = b"",
    ignore_trailing: bool = False,
) -> Tuple[dns.message.Message, float]:
    """Read a DNS message from a TCP socket.

    *sock*, a ``dns.asyncbackend.StreamSocket``.

    See :py:func:`dns.query.receive_tcp()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """

    ldata = await _read_exactly(sock, 2, expiration)
    (l,) = struct.unpack("!H", ldata)
    wire = await _read_exactly(sock, l, expiration)
    received_time = time.time()
    r = dns.message.from_wire(
        wire,
        keyring=keyring,
        request_mac=request_mac,
        one_rr_per_rrset=one_rr_per_rrset,
        ignore_trailing=ignore_trailing,
    )
    return (r, received_time)


async def tcp(
    q: dns.message.Message,
    where: str,
    timeout: float | None = None,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    total_timeout: float | None = None,
    port: int = 53,
    source: str | None = None,
    source_port: int = 0,
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    sock: dns.asyncbackend.StreamSocket | None = None,
    backend: dns.asyncbackend.Backend | None = None,
    cancel_callback: Optional[Callable[[], None]] = None,
) -> dns.message.Message:
    """Return the response obtained after sending a query via TCP.

    *sock*, a ``dns.asyncbacket.StreamSocket``, or ``None``, the
    socket to use for the query.  If ``None``, the default, a socket
    is created.  Note that if a socket is provided
    *where*, *port*, *source*, *source_port*, and *backend* are ignored.

    *backend*, a ``dns.asyncbackend.Backend``, or ``None``.  If ``None``,
    the default, then dnspython will use the default backend.

    *timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  This parameter is deprecated in favor of
    *total_timeout* and will be removed in a future version.

    *connect_timeout*, a ``float`` or ``None``, the timeout for establishing
    a connection, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *read_timeout*, a ``float`` or ``None``, the timeout for receiving the
    first response data, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *total_timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *cancel_callback*, a ``Callable[[], None]`` or ``None``, a callback
    function to execute if the query is cancelled or times out.  Defaults
    to None.

    See :py:func:`dns.query.tcp()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """

    # Initialize timeout configuration
    timeout_config = TimeoutConfig(connect_timeout, read_timeout, total_timeout)
    
    # Use timeout parameter if total_timeout is not provided (backward compatibility)
    if timeout is not None and timeout_config.total_timeout is None:
        timeout_config.total_timeout = timeout
    
    # Compute total expiration time
    begin_time = time.time()
    total_expiration = begin_time + timeout_config.total_timeout
    
    if sock:
        # Verify that the socket is connected, as if it's not connected,
        # it's not writable, and the polling in send_tcp() will time out or
        # hang forever.
        try:
            await sock.getpeername()
        except Exception as e:
            if cancel_callback:
                cancel_callback()
            raise dns.exception.ConnectTimeout(
                timeout=timeout_config.connect_timeout,
                address=where,
                port=port,
                protocol="TCP"
            ) from e
        cm: contextlib.AbstractAsyncContextManager = NullContext(sock)
    else:
        # These are simple (address, port) pairs, not family-dependent tuples
        # you pass to low-level socket code.
        af = dns.inet.af_for_address(where)
        stuple = _source_tuple(af, source, source_port)
        dtuple = (where, port)
        if not backend:
            backend = dns.asyncbackend.get_default_backend()
        try:
            cm = await backend.make_socket(
                af, socket.SOCK_STREAM, 0, stuple, dtuple, timeout=timeout_config.connect_timeout
            )
        except Exception as e:
            if cancel_callback:
                cancel_callback()
            raise dns.exception.ConnectTimeout(
                timeout=timeout_config.connect_timeout,
                address=where,
                port=port,
                protocol="TCP"
            ) from e
    
    try:
        async with cm as s:
            # Compute expiration times for send and receive operations
            current_time = time.time()
            send_expiration = min(current_time + timeout_config.read_timeout, total_expiration)
            receive_expiration = min(current_time + timeout_config.read_timeout, total_expiration)
            
            # Send the query
            await send_tcp(s, q, send_expiration)  # pyright: ignore
            
            # Receive the response
            (r, received_time) = await receive_tcp(
                s,  # pyright: ignore
                receive_expiration,
                one_rr_per_rrset,
                q.keyring,
                q.mac,
                ignore_trailing,
            )
            
            # Process the response
            r.time = received_time - begin_time
            if not q.is_response(r):
                raise BadResponse
            return r
            
    except dns.exception.Timeout:
        # Raise appropriate timeout exception based on what happened
        if sock:
            # If we were using an existing socket, it's likely a read timeout
            if cancel_callback:
                cancel_callback()
            raise dns.exception.ReadTimeout(
                timeout=timeout_config.read_timeout,
                address=where,
                port=port,
                protocol="TCP"
            ) from None
        else:
            # If we were creating a new socket, it's likely a connect timeout
            if cancel_callback:
                cancel_callback()
            raise dns.exception.ConnectTimeout(
                timeout=timeout_config.connect_timeout,
                address=where,
                port=port,
                protocol="TCP"
            ) from None
    except Exception as e:
        # If an error occurs, raise it immediately
        if cancel_callback:
            cancel_callback()
        # Convert underlying IO exceptions to dnspython custom exceptions
        if isinstance(e, (ConnectionRefusedError, socket.gaierror, socket.timeout)):
            raise dns.exception.Timeout(
                timeout=timeout_config.total_timeout,
                address=where,
                port=port,
                protocol="TCP"
            ) from e
        else:
            raise


async def tls(
    q: dns.message.Message,
    where: str,
    timeout: float | None = None,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    total_timeout: float | None = None,
    port: int = 853,
    source: str | None = None,
    source_port: int = 0,
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    sock: dns.asyncbackend.StreamSocket | None = None,
    backend: dns.asyncbackend.Backend | None = None,
    ssl_context: ssl.SSLContext | None = None,
    server_hostname: str | None = None,
    verify: bool | str = True,
    cancel_callback: Optional[Callable[[], None]] = None,
) -> dns.message.Message:
    """Return the response obtained after sending a query via TLS.

    *sock*, an ``asyncbackend.StreamSocket``, or ``None``, the socket
    to use for the query.  If ``None``, the default, a socket is
    created.  Note that if a socket is provided, it must be a
    connected SSL stream socket, and *where*, *port*,
    *source*, *source_port*, *backend*, *ssl_context*, and *server_hostname*
    are ignored.

    *backend*, a ``dns.asyncbackend.Backend``, or ``None``.  If ``None``,
    the default, then dnspython will use the default backend.

    *timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  This parameter is deprecated in favor of
    *total_timeout* and will be removed in a future version.

    *connect_timeout*, a ``float`` or ``None``, the timeout for establishing
    a connection, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *read_timeout*, a ``float`` or ``None``, the timeout for receiving the
    first response data, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *total_timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *cancel_callback*, a ``Callable[[], None]`` or ``None``, a callback
    function to execute if the query is cancelled or times out.  Defaults
    to None.

    See :py:func:`dns.query.tls()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """
    # Initialize timeout configuration
    timeout_config = TimeoutConfig(connect_timeout, read_timeout, total_timeout)
    
    # Use timeout parameter if total_timeout is not provided (backward compatibility)
    if timeout is not None and timeout_config.total_timeout is None:
        timeout_config.total_timeout = timeout
    
    # Compute total expiration time
    begin_time = time.time()
    total_expiration = begin_time + timeout_config.total_timeout
    
    if sock:
        # Verify that the socket is connected, as if it's not connected,
        # it's not writable, and the polling in send_tcp() will time out or
        # hang forever.
        try:
            await sock.getpeername()
        except Exception as e:
            if cancel_callback:
                cancel_callback()
            raise dns.exception.ConnectTimeout(
                timeout=timeout_config.connect_timeout,
                address=where,
                port=port,
                protocol="TLS"
            ) from e
        cm: contextlib.AbstractAsyncContextManager = NullContext(sock)
    else:
        if ssl_context is None:
            ssl_context = make_ssl_context(verify, server_hostname is not None, ["dot"])
        af = dns.inet.af_for_address(where)
        stuple = _source_tuple(af, source, source_port)
        dtuple = (where, port)
        if not backend:
            backend = dns.asyncbackend.get_default_backend()
        try:
            cm = await backend.make_socket(
                af,
                socket.SOCK_STREAM,
                0,
                stuple,
                dtuple,
                timeout=timeout_config.connect_timeout,
                ssl_context=ssl_context,
                server_hostname=server_hostname,
            )
        except Exception as e:
            if cancel_callback:
                cancel_callback()
            raise dns.exception.ConnectTimeout(
                timeout=timeout_config.connect_timeout,
                address=where,
                port=port,
                protocol="TLS"
            ) from e
    
    try:
        async with cm as s:
            # Compute timeout for the TCP query
            current_time = time.time()
            tcp_timeout = min(total_expiration - current_time, timeout_config.read_timeout)
            
            # Perform the TCP query over TLS
            response = await tcp(
                q,
                where,
                tcp_timeout,
                connect_timeout=timeout_config.connect_timeout,
                read_timeout=timeout_config.read_timeout,
                total_timeout=tcp_timeout,
                port=port,
                source=source,
                source_port=source_port,
                one_rr_per_rrset=one_rr_per_rrset,
                ignore_trailing=ignore_trailing,
                sock=s,
                backend=backend,
                cancel_callback=cancel_callback,
            )
            
            # Update the response time
            end_time = time.time()
            response.time = end_time - begin_time
            return response
            
    except dns.exception.Timeout as e:
        # If we get a timeout from the TCP query, raise an appropriate TLS timeout exception
        if cancel_callback:
            cancel_callback()
        if isinstance(e, dns.exception.ConnectTimeout):
            raise dns.exception.ConnectTimeout(
                timeout=timeout_config.connect_timeout,
                address=where,
                port=port,
                protocol="TLS"
            ) from e
        elif isinstance(e, dns.exception.ReadTimeout):
            raise dns.exception.ReadTimeout(
                timeout=timeout_config.read_timeout,
                address=where,
                port=port,
                protocol="TLS"
            ) from e
        else:
            raise dns.exception.TotalTimeout(
                timeout=timeout_config.total_timeout,
                address=where,
                port=port,
                protocol="TLS"
            ) from e
    except Exception as e:
        # If an error occurs, raise it immediately
        if cancel_callback:
            cancel_callback()
        # Convert underlying IO exceptions to dnspython custom exceptions
        if isinstance(e, (ConnectionRefusedError, socket.gaierror, socket.timeout, ssl.SSLError)):
            raise dns.exception.Timeout(
                timeout=timeout_config.total_timeout,
                address=where,
                port=port,
                protocol="TLS"
            ) from e
        else:
            raise


def _maybe_get_resolver(
    resolver: Optional["dns.asyncresolver.Resolver"],  # pyright: ignore
) -> "dns.asyncresolver.Resolver":  # pyright: ignore
    # We need a separate method for this to avoid overriding the global
    # variable "dns" with the as-yet undefined local variable "dns"
    # in https().
    if resolver is None:
        # pylint: disable=import-outside-toplevel,redefined-outer-name
        import dns.asyncresolver

        resolver = dns.asyncresolver.Resolver()
    return resolver


async def https(
    q: dns.message.Message,
    where: str,
    timeout: float | None = None,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    total_timeout: float | None = None,
    port: int = 443,
    source: str | None = None,
    source_port: int = 0,  # pylint: disable=W0613
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    client: Optional["httpx.AsyncClient|dns.quic.AsyncQuicConnection"] = None,
    path: str = "/dns-query",
    post: bool = True,
    verify: bool | str | ssl.SSLContext = True,
    bootstrap_address: str | None = None,
    resolver: Optional["dns.asyncresolver.Resolver"] = None,  # pyright: ignore
    family: int = socket.AF_UNSPEC,
    http_version: HTTPVersion = HTTPVersion.DEFAULT,
    cancel_callback: Optional[Callable[[], None]] = None,
) -> dns.message.Message:
    """Return the response obtained after sending a query via DNS-over-HTTPS.

    *client*, a ``httpx.AsyncClient``.  If provided, the client to use for
    the query.

    Unlike the other dnspython async functions, a backend cannot be provided
    in this function because httpx always auto-detects the async backend.

    *timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  This parameter is deprecated in favor of
    *total_timeout* and will be removed in a future version.

    *connect_timeout*, a ``float`` or ``None``, the timeout for establishing
    a connection, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *read_timeout*, a ``float`` or ``None``, the timeout for receiving the
    first response data, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *total_timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *cancel_callback*, a ``Callable[[], None]`` or ``None``, a callback
    function to execute if the query is cancelled or times out.  Defaults
    to None.

    See :py:func:`dns.query.https()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """

    # Initialize timeout configuration
    timeout_config = TimeoutConfig(connect_timeout, read_timeout, total_timeout)
    
    # Use timeout parameter if total_timeout is not provided (backward compatibility)
    if timeout is not None and timeout_config.total_timeout is None:
        timeout_config.total_timeout = timeout
    
    # Compute total expiration time
    begin_time = time.time()
    total_expiration = begin_time + timeout_config.total_timeout
    
    try:
        af = dns.inet.af_for_address(where)
    except ValueError:
        af = None
    # we bind url and then override as pyright can't figure out all paths bind.
    url = where
    if af is not None and dns.inet.is_address(where):
        if af == socket.AF_INET:
            url = f"https://{where}:{port}{path}"
        elif af == socket.AF_INET6:
            url = f"https://[{where}]:{port}{path}"

    extensions = {}
    if bootstrap_address is None:
        # pylint: disable=possibly-used-before-assignment
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname is None:
            raise ValueError("no hostname in URL")
        if dns.inet.is_address(parsed.hostname):
            bootstrap_address = parsed.hostname
            extensions["sni_hostname"] = parsed.hostname
        if parsed.port is not None:
            port = parsed.port

    if http_version == HTTPVersion.H3 or (
        http_version == HTTPVersion.DEFAULT and not have_doh
    ):
        if bootstrap_address is None:
            resolver = _maybe_get_resolver(resolver)
            assert parsed.hostname is not None  # pyright: ignore
            answers = await resolver.resolve_name(  # pyright: ignore
                parsed.hostname, family  # pyright: ignore
            )
            bootstrap_address = random.choice(list(answers.addresses()))
        if client and not isinstance(
            client, dns.quic.AsyncQuicConnection
        ):  # pyright: ignore
            raise ValueError("client parameter must be a dns.quic.AsyncQuicConnection.")
        assert client is None or isinstance(client, dns.quic.AsyncQuicConnection)
        return await _http3(
            q,
            bootstrap_address,
            url,
            timeout_config.total_timeout,
            connect_timeout=timeout_config.connect_timeout,
            read_timeout=timeout_config.read_timeout,
            port=port,
            source=source,
            source_port=source_port,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
            verify=verify,
            post=post,
            connection=client,
            cancel_callback=cancel_callback,
        )

    if not have_doh:
        raise NoDOH  # pragma: no cover
    # pylint: disable=possibly-used-before-assignment
    if client and not isinstance(client, httpx.AsyncClient):  # pyright: ignore
        raise ValueError("client parameter must be an httpx.AsyncClient")
    # pylint: enable=possibly-used-before-assignment

    wire = q.to_wire()
    headers = {"accept": "application/dns-message"}

    h1 = http_version in (HTTPVersion.H1, HTTPVersion.DEFAULT)
    h2 = http_version in (HTTPVersion.H2, HTTPVersion.DEFAULT)

    backend = dns.asyncbackend.get_default_backend()

    if source is None:
        local_address = None
        local_port = 0
    else:
        local_address = source
        local_port = source_port

    if client:
        cm: contextlib.AbstractAsyncContextManager = NullContext(client)
    else:
        transport = backend.get_transport_class()(
            local_address=local_address,
            http1=h1,
            http2=h2,
            verify=verify,
            local_port=local_port,
            bootstrap_address=bootstrap_address,
            resolver=resolver,
            family=family,
        )

        cm = httpx.AsyncClient(  # pyright: ignore
            http1=h1, http2=h2, verify=verify, transport=transport  # type: ignore
        )

    try:
        async with cm as the_client:
            # see https://tools.ietf.org/html/rfc8484#section-4.1.1 for DoH
            # GET and POST examples
            if post:
                headers.update(
                    {
                        "content-type": "application/dns-message",
                        "content-length": str(len(wire)),
                    }
                )
                # Compute timeout for the request
                current_time = time.time()
                request_timeout = min(total_expiration - current_time, timeout_config.read_timeout)
                
                response = await backend.wait_for(
                    the_client.post(  # pyright: ignore
                        url,
                        headers=headers,
                        content=wire,
                        extensions=extensions,
                    ),
                    request_timeout,
                )
            else:
                wire = base64.urlsafe_b64encode(wire).rstrip(b"=")
                twire = wire.decode()  # httpx does a repr() if we give it bytes
                # Compute timeout for the request
                current_time = time.time()
                request_timeout = min(total_expiration - current_time, timeout_config.read_timeout)
                
                response = await backend.wait_for(
                    the_client.get(  # pyright: ignore
                        url,
                        headers=headers,
                        params={"dns": twire},
                        extensions=extensions,
                    ),
                    request_timeout,
                )

        # see https://tools.ietf.org/html/rfc8484#section-4.2.1 for info about DoH
        # status codes
        if response.status_code < 200 or response.status_code > 299:
            raise ValueError(
                f"{where} responded with status code {response.status_code}"
                f"\nResponse body: {response.content!r}"
            )
        r = dns.message.from_wire(
            response.content,
            keyring=q.keyring,
            request_mac=q.request_mac,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
        )
        r.time = response.elapsed.total_seconds()
        if not q.is_response(r):
            raise BadResponse
        return r
        
    except Exception as e:
        # If an error occurs, raise it immediately
        if cancel_callback:
            cancel_callback()
        # Convert underlying IO exceptions to dnspython custom exceptions
        if isinstance(e, (ConnectionRefusedError, socket.gaierror, socket.timeout, ssl.SSLError, httpx.TimeoutException)):
            # Determine the type of timeout exception to raise
            current_time = time.time()
            if current_time - begin_time >= timeout_config.total_timeout:
                raise dns.exception.TotalTimeout(
                    timeout=timeout_config.total_timeout,
                    address=where,
                    port=port,
                    protocol="HTTPS"
                ) from e
            else:
                # Assume it's a read timeout since we're using wait_for with request_timeout
                raise dns.exception.ReadTimeout(
                    timeout=timeout_config.read_timeout,
                    address=where,
                    port=port,
                    protocol="HTTPS"
                ) from e
        else:
            raise


async def _http3(
    q: dns.message.Message,
    where: str,
    url: str,
    timeout: float | None = None,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    port: int = 443,
    source: str | None = None,
    source_port: int = 0,
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    verify: bool | str | ssl.SSLContext = True,
    backend: dns.asyncbackend.Backend | None = None,
    post: bool = True,
    connection: dns.quic.AsyncQuicConnection | None = None,
    cancel_callback: Optional[Callable[[], None]] = None,
) -> dns.message.Message:
    # Initialize timeout configuration
    timeout_config = TimeoutConfig(connect_timeout, read_timeout, timeout)
    
    if not dns.quic.have_quic:
        raise NoDOH("DNS-over-HTTP3 is not available.")  # pragma: no cover

    url_parts = urllib.parse.urlparse(url)
    hostname = url_parts.hostname
    assert hostname is not None
    if url_parts.port is not None:
        port = url_parts.port

    q.id = 0
    wire = q.to_wire()
    the_connection: dns.quic.AsyncQuicConnection
    if connection:
        cfactory = dns.quic.null_factory
        mfactory = dns.quic.null_factory
    else:
        (cfactory, mfactory) = dns.quic.factories_for_backend(backend)

    try:
        async with cfactory() as context:
            async with mfactory(
                context, verify_mode=verify, server_name=hostname, h3=True
            ) as the_manager:
                if connection:
                    the_connection = connection
                else:
                    # Use connect_timeout for establishing the connection
                    the_connection = the_manager.connect(  # pyright: ignore
                        where, port, source, source_port
                    )
                
                # Compute total expiration time
                start = time.time()
                total_expiration = start + timeout_config.total_timeout
                
                # Use connect_timeout for creating the stream
                stream = await the_connection.make_stream(timeout_config.connect_timeout)  # pyright: ignore
                async with stream:
                    # note that send_h3() does not need await
                    stream.send_h3(url, wire, post)
                    
                    # Use read_timeout for receiving the response
                    current_time = time.time()
                    receive_timeout = min(total_expiration - current_time, timeout_config.read_timeout)
                    
                    wire = await stream.receive(receive_timeout)
                    _check_status(stream.headers(), where, wire)
                finish = time.time()
            r = dns.message.from_wire(
                wire,
                keyring=q.keyring,
                request_mac=q.request_mac,
                one_rr_per_rrset=one_rr_per_rrset,
                ignore_trailing=ignore_trailing,
            )
        r.time = max(finish - start, 0.0)
        if not q.is_response(r):
            raise BadResponse
        return r
        
    except Exception as e:
        # If an error occurs, raise it immediately
        if cancel_callback:
            cancel_callback()
        # Convert underlying IO exceptions to dnspython custom exceptions
        if isinstance(e, (ConnectionRefusedError, socket.gaierror, socket.timeout, ssl.SSLError)):
            # Determine the type of timeout exception to raise
            current_time = time.time()
            if current_time - start >= timeout_config.total_timeout:
                raise dns.exception.TotalTimeout(
                    timeout=timeout_config.total_timeout,
                    address=where,
                    port=port,
                    protocol="HTTP/3"
                ) from e
            else:
                # Assume it's a read timeout since we're using receive with receive_timeout
                raise dns.exception.ReadTimeout(
                    timeout=timeout_config.read_timeout,
                    address=where,
                    port=port,
                    protocol="HTTP/3"
                ) from e
        else:
            raise


async def quic(
    q: dns.message.Message,
    where: str,
    timeout: float | None = None,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    total_timeout: float | None = None,
    port: int = 853,
    source: str | None = None,
    source_port: int = 0,
    one_rr_per_rrset: bool = False,
    ignore_trailing: bool = False,
    connection: dns.quic.AsyncQuicConnection | None = None,
    verify: bool | str = True,
    backend: dns.asyncbackend.Backend | None = None,
    hostname: str | None = None,
    server_hostname: str | None = None,
    cancel_callback: Optional[Callable[[], None]] = None,
) -> dns.message.Message:
    """Return the response obtained after sending an asynchronous query via
    DNS-over-QUIC.

    *backend*, a ``dns.asyncbackend.Backend``, or ``None``.  If ``None``,
    the default, then dnspython will use the default backend.

    *timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  This parameter is deprecated in favor of
    *total_timeout* and will be removed in a future version.

    *connect_timeout*, a ``float`` or ``None``, the timeout for establishing
    a connection, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *read_timeout*, a ``float`` or ``None``, the timeout for receiving the
    first response data, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *total_timeout*, a ``float`` or ``None``, the total timeout for the entire
    query operation, in seconds.  If not provided, the default value from
    TimeoutConfig will be used.

    *cancel_callback*, a ``Callable[[], None]`` or ``None``, a callback
    function to execute if the query is cancelled or times out.  Defaults
    to None.

    See :py:func:`dns.query.quic()` for the documentation of the other
    parameters, exceptions, and return type of this method.
    """

    # Initialize timeout configuration
    timeout_config = TimeoutConfig(connect_timeout, read_timeout, total_timeout)
    
    # Use timeout parameter if total_timeout is not provided (backward compatibility)
    if timeout is not None and timeout_config.total_timeout is None:
        timeout_config.total_timeout = timeout
    
    if not dns.quic.have_quic:
        raise NoDOQ("DNS-over-QUIC is not available.")  # pragma: no cover

    if server_hostname is not None and hostname is None:
        hostname = server_hostname

    q.id = 0
    wire = q.to_wire()
    the_connection: dns.quic.AsyncQuicConnection
    if connection:
        cfactory = dns.quic.null_factory
        mfactory = dns.quic.null_factory
        the_connection = connection
    else:
        (cfactory, mfactory) = dns.quic.factories_for_backend(backend)

    try:
        async with cfactory() as context:
            async with mfactory(
                context,
                verify_mode=verify,
                server_name=server_hostname,
            ) as the_manager:
                if not connection:
                    # Use connect_timeout for establishing the connection
                    the_connection = the_manager.connect(  # pyright: ignore
                        where, port, source, source_port
                    )
                
                # Compute total expiration time
                start = time.time()
                total_expiration = start + timeout_config.total_timeout
                
                # Use connect_timeout for creating the stream
                stream = await the_connection.make_stream(timeout_config.connect_timeout)  # pyright: ignore
                async with stream:
                    await stream.send(wire, True)
                    
                    # Use read_timeout for receiving the response
                    current_time = time.time()
                    receive_timeout = min(total_expiration - current_time, timeout_config.read_timeout)
                    
                    wire = await stream.receive(receive_timeout)
                finish = time.time()
            r = dns.message.from_wire(
                wire,
                keyring=q.keyring,
                request_mac=q.request_mac,
                one_rr_per_rrset=one_rr_per_rrset,
                ignore_trailing=ignore_trailing,
            )
        r.time = max(finish - start, 0.0)
        if not q.is_response(r):
            raise BadResponse
        return r
        
    except Exception as e:
        # If an error occurs, raise it immediately
        if cancel_callback:
            cancel_callback()
        # Convert underlying IO exceptions to dnspython custom exceptions
        if isinstance(e, (ConnectionRefusedError, socket.gaierror, socket.timeout, ssl.SSLError)):
            # Determine the type of timeout exception to raise
            current_time = time.time()
            if current_time - start >= timeout_config.total_timeout:
                raise dns.exception.TotalTimeout(
                    timeout=timeout_config.total_timeout,
                    address=where,
                    port=port,
                    protocol="QUIC"
                ) from e
            else:
                # Assume it's a read timeout since we're using receive with receive_timeout
                raise dns.exception.ReadTimeout(
                    timeout=timeout_config.read_timeout,
                    address=where,
                    port=port,
                    protocol="QUIC"
                ) from e
        else:
            raise


async def _inbound_xfr(
    txn_manager: dns.transaction.TransactionManager,
    s: dns.asyncbackend.Socket,
    query: dns.message.Message,
    serial: int | None,
    timeout: float | None,
    expiration: float,
) -> Any:
    """Given a socket, does the zone transfer."""
    rdtype = query.question[0].rdtype
    is_ixfr = rdtype == dns.rdatatype.IXFR
    origin = txn_manager.from_wire_origin()
    wire = query.to_wire()
    is_udp = s.type == socket.SOCK_DGRAM
    if is_udp:
        udp_sock = cast(dns.asyncbackend.DatagramSocket, s)
        await udp_sock.sendto(wire, None, _timeout(expiration))
    else:
        tcp_sock = cast(dns.asyncbackend.StreamSocket, s)
        tcpmsg = struct.pack("!H", len(wire)) + wire
        await tcp_sock.sendall(tcpmsg, expiration)
    with dns.xfr.Inbound(txn_manager, rdtype, serial, is_udp) as inbound:
        done = False
        tsig_ctx = None
        r: dns.message.Message | None = None
        while not done:
            (_, mexpiration) = _compute_times(timeout)
            if mexpiration is None or (
                expiration is not None and mexpiration > expiration
            ):
                mexpiration = expiration
            if is_udp:
                timeout = _timeout(mexpiration)
                (rwire, _) = await udp_sock.recvfrom(65535, timeout)  # pyright: ignore
            else:
                ldata = await _read_exactly(tcp_sock, 2, mexpiration)  # pyright: ignore
                (l,) = struct.unpack("!H", ldata)
                rwire = await _read_exactly(tcp_sock, l, mexpiration)  # pyright: ignore
            r = dns.message.from_wire(
                rwire,
                keyring=query.keyring,
                request_mac=query.mac,
                xfr=True,
                origin=origin,
                tsig_ctx=tsig_ctx,
                multi=(not is_udp),
                one_rr_per_rrset=is_ixfr,
            )
            done = inbound.process_message(r)
            yield r
            tsig_ctx = r.tsig_ctx
        if query.keyring and r is not None and not r.had_tsig:
            raise dns.exception.FormError("missing TSIG")


async def inbound_xfr(
    where: str,
    txn_manager: dns.transaction.TransactionManager,
    query: dns.message.Message | None = None,
    port: int = 53,
    timeout: float | None = None,
    lifetime: float | None = None,
    source: str | None = None,
    source_port: int = 0,
    udp_mode: UDPMode = UDPMode.NEVER,
    backend: dns.asyncbackend.Backend | None = None,
) -> None:
    """Conduct an inbound transfer and apply it via a transaction from the
    txn_manager.

    *backend*, a ``dns.asyncbackend.Backend``, or ``None``.  If ``None``,
    the default, then dnspython will use the default backend.

    See :py:func:`dns.query.inbound_xfr()` for the documentation of
    the other parameters, exceptions, and return type of this method.
    """
    if query is None:
        (query, serial) = dns.xfr.make_query(txn_manager)
    else:
        serial = dns.xfr.extract_serial_from_query(query)
    af = dns.inet.af_for_address(where)
    stuple = _source_tuple(af, source, source_port)
    dtuple = (where, port)
    if not backend:
        backend = dns.asyncbackend.get_default_backend()
    (_, expiration) = _compute_times(lifetime)
    if query.question[0].rdtype == dns.rdatatype.IXFR and udp_mode != UDPMode.NEVER:
        s = await backend.make_socket(
            af, socket.SOCK_DGRAM, 0, stuple, dtuple, _timeout(expiration)
        )
        async with s:
            try:
                async for _ in _inbound_xfr(  # pyright: ignore
                    txn_manager,
                    s,
                    query,
                    serial,
                    timeout,
                    expiration,  # pyright: ignore
                ):
                    pass
                return
            except dns.xfr.UseTCP:
                if udp_mode == UDPMode.ONLY:
                    raise

    s = await backend.make_socket(
        af, socket.SOCK_STREAM, 0, stuple, dtuple, _timeout(expiration)
    )
    async with s:
        async for _ in _inbound_xfr(  # pyright: ignore
            txn_manager, s, query, serial, timeout, expiration  # pyright: ignore
        ):
            pass
