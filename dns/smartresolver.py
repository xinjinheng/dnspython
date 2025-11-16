# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Smart DNS resolver with multi-protocol support and dynamic protocol selection"""

import asyncio
import time
import hashlib
import collections
import threading
import bisect
from typing import Dict, List, Tuple, Optional, Set, Any

import dns.asyncquery
import dns.asyncbackend
import dns.message
import dns.rdatatype
import dns.exception
import dns.name
import dns.flags


class ProtocolStats:
    """Protocol statistics for dynamic priority evaluation"""
    def __init__(self):
        self.response_times = collections.deque(maxlen=100)
        self.success_count = 0
        self.failure_count = 0
        self.consecutive_failures = 0
        self.last_check = time.time()

    def record_success(self, response_time: float):
        """Record a successful query"""
        self.response_times.append(response_time)
        self.success_count += 1
        self.consecutive_failures = 0

    def record_failure(self):
        """Record a failed query"""
        self.failure_count += 1
        self.consecutive_failures += 1

    def get_average_response_time(self) -> float:
        """Get average response time"""
        if not self.response_times:
            return float('inf')
        return sum(self.response_times) / len(self.response_times)

    def get_success_rate(self) -> float:
        """Get success rate"""
        total = self.success_count + self.failure_count
        if total == 0:
            return 0.0
        return self.success_count / total


class Protocol:
    """DNS protocol enum"""
    UDP = "udp"
    TCP = "tcp"
    DoT = "dot"
    DoH = "doh"
    DoQ = "doq"


class SmartResolver:
    """Smart DNS resolver with dynamic protocol selection"""

    def __init__(self, nameservers: Dict[str, List[str]], options: Optional[Dict] = None, dnssec_verifier: Optional[Any] = None):
        """
        Initialize smart resolver

        :param nameservers: Dict mapping protocol to list of nameservers
        :param options: Additional options
        :param dnssec_verifier: DNSSEC verifier instance for DNSSEC validation
        """
        self.nameservers = nameservers
        self.options = options or {}
        self.dnssec_verifier = dnssec_verifier
        self.protocol_stats: Dict[str, ProtocolStats] = {
            proto: ProtocolStats() for proto in nameservers
        }
        self.failed_protocols: Set[str] = set()
        self.throttling: Dict[str, TokenBucket] = {} 
        self.lock = threading.RLock()
        
        # Protocol query management for safe protocol failover
        self.active_queries: Dict[str, Set[asyncio.Task]] = {
            proto: set() for proto in nameservers
        }
        self.query_lock = asyncio.Lock()

        # Default options
        self.default_port = {
            Protocol.UDP: 53,
            Protocol.TCP: 53,
            Protocol.DoT: 853,
            Protocol.DoH: 443,
            Protocol.DoQ: 853
        }
        self.query_rate_limit = self.options.get("query_rate_limit", 100)  # QPS
        self.blacklist_duration = self.options.get("blacklist_duration", 600)  # 10 minutes
        self.failure_threshold = self.options.get("failure_threshold", 3)
        self.recovery_interval = self.options.get("recovery_interval", 300)  # 5 minutes
        
        # Nameserver load and dynamic weights
        self.nameserver_load: Dict[str, Dict[str, float]] = {}
        for proto, servers in nameservers.items():
            self.nameserver_load[proto] = {server: 0.0 for server in servers}
        self.nameserver_weight: Dict[str, Dict[str, float]] = {}
        for proto, servers in nameservers.items():
            self.nameserver_weight[proto] = {server: 1.0 for server in servers}
        self.load_update_interval = 60  # Update weights every 60 seconds

        # Start recovery and load balancing timer
        self._start_recovery_timer()
        self._start_load_balancing_timer()

    def _start_recovery_timer(self):
        """Start recovery timer for failed protocols"""
        def recovery_task():
            while True:
                time.sleep(self.recovery_interval)
                self._recover_protocols()

        thread = threading.Thread(target=recovery_task, daemon=True)
        thread.start()
        
    def _start_load_balancing_timer(self):
        """Start timer for dynamic load balancing"""
        def load_balancing_task():
            while True:
                time.sleep(self.load_update_interval)
                self._update_nameserver_weights()

        thread = threading.Thread(target=load_balancing_task, daemon=True)
        thread.start()
        
    def _update_nameserver_weights(self):
        """Update nameserver weights based on current load"""
        with self.lock:
            for proto in self.nameservers:
                servers = self.nameservers[proto]
                if not servers:
                    continue
                    
                # Calculate total load for the protocol
                total_load = sum(self.nameserver_load[proto].values())
                if total_load == 0:
                    # Reset weights to 1.0 if no load
                    for server in servers:
                        self.nameserver_weight[proto][server] = 1.0
                    continue
                
                # Adjust weights inversely proportional to load
                for server in servers:
                    # Calculate weight as 1 / (load + 0.1) to avoid division by zero
                    weight = 1.0 / (self.nameserver_load[proto][server] + 0.1)
                    self.nameserver_weight[proto][server] = weight
                
                # Normalize weights to sum to 1.0 for easier selection
                total_weight = sum(self.nameserver_weight[proto].values())
                if total_weight > 0:
                    for server in servers:
                        self.nameserver_weight[proto][server] /= total_weight
                # Reset load counters
                for server in servers:
                    self.nameserver_load[proto][server] = 0.0

    def _recover_protocols(self):
        """Attempt to recover failed protocols"""
        with self.lock:
            for proto in list(self.failed_protocols):
                if self._test_protocol(proto):
                    self.failed_protocols.remove(proto)

    def _test_protocol(self, proto: str) -> bool:
        """Test if a protocol is recoverable"""
        # Simple ICMP/TCP handshake test
        try:
            # For simplicity, we'll just try a simple DNS query
            nameserver = self.nameservers[proto][0]
            port = self.default_port[proto]

            # Create a simple A query
            qname = dns.name.from_text("example.com")
            q = dns.message.make_query(qname, dns.rdatatype.A)

            # Use the appropriate query function
            if proto == Protocol.UDP:
                response = asyncio.run(dns.asyncquery.udp(q, nameserver, timeout=5))
            elif proto == Protocol.TCP:
                response = asyncio.run(dns.asyncquery.tcp(q, nameserver, timeout=5))
            elif proto == Protocol.DoT:
                response = asyncio.run(dns.asyncquery.tls(q, nameserver, port=port, timeout=5))
            elif proto == Protocol.DoH:
                # For DoH, we need to format the URL
                doh_url = f"https://{nameserver}:{port}/dns-query"
                response = asyncio.run(dns.asyncquery.https(q, doh_url, timeout=5))
            elif proto == Protocol.DoQ:
                response = asyncio.run(dns.asyncquery.quic(q, nameserver, port=port, timeout=5))
            else:
                return False

            return response.rcode() == dns.rcode.NOERROR
        except Exception:
            return False

    def _get_protocol_priority(self) -> List[str]:
        """Get protocol priority based on current statistics"""
        with self.lock:
            # Filter out failed protocols
            available_protocols = [p for p in self.protocol_stats if p not in self.failed_protocols]

            # Calculate priority based on success rate and response time
            def priority_key(proto: str) -> Tuple[float, float]:
                stats = self.protocol_stats[proto]
                return (-stats.get_success_rate() * 100 + min(stats.get_average_response_time(), 1000) / 100)

            # Sort protocols by priority
            return sorted(available_protocols, key=priority_key)

    def _select_nameserver(self, proto: str, qname: dns.name.Name) -> str:
        """Select a nameserver using consistent hashing with virtual nodes to prevent hash avalanche"""
        nameservers = self.nameservers[proto]
        if not nameservers:
            raise dns.exception.NoNameservers

        # Use consistent hashing with virtual nodes to reduce hash avalanche
        virtual_node_factor = 10  # Number of virtual nodes per real node
        virtual_nodes = []
        node_mapping = {}  # Maps virtual node hash to real server
        
        for server in nameservers:
            for i in range(virtual_node_factor):
                # Create a combined key for virtual node
                key = f"{server}:{i}:{proto}"
                hash_obj = hashlib.sha256(key.encode())
                hash_val = int.from_bytes(hash_obj.digest(), byteorder='big')
                virtual_nodes.append(hash_val)
                node_mapping[hash_val] = server
        
        # Sort virtual nodes for binary search
        virtual_nodes.sort()
        
        # Compute hash for the query
        qname_key = f"{str(qname)}:{proto}"
        qname_hash_obj = hashlib.sha256(qname_key.encode())
        qname_hash_val = int.from_bytes(qname_hash_obj.digest(), byteorder='big')
        
        # Find the closest virtual node using binary search
        index = bisect.bisect(virtual_nodes, qname_hash_val)
        if index == len(virtual_nodes):
            index = 0  # Wrap around if necessary
        
        # Return the real server corresponding to the selected virtual node
        return node_mapping[virtual_nodes[index]]

    def _is_throttled(self, client_ip: str) -> bool:
        """Check if client IP is throttled"""
        with self.lock:
            if client_ip not in self.throttling:
                self.throttling[client_ip] = TokenBucket(self.query_rate_limit)

            bucket = self.throttling[client_ip]
            return not bucket.consume()

    async def resolve(self, qname: str | dns.name.Name,
                     rdtype: dns.rdatatype.RdataType = dns.rdatatype.A,
                     rdclass: dns.rdataclass.RdataClass = dns.rdataclass.IN,
                     client_ip: str = "127.0.0.1",
                     dnssec: bool = False) -> dns.message.Message:
        """
        Resolve a DNS query using the best available protocol

        :param qname: Query name
        :param rdtype: Query type
        :param rdclass: Query class
        :param client_ip: Client IP address for throttling
        :param dnssec: Whether to enable DNSSEC validation
        :return: DNS response message
        """
        # Check throttling
        if self._is_throttled(client_ip):
            raise dns.exception.SERVFAIL("Query rate limit exceeded")

        # Convert qname to name object if necessary
        if isinstance(qname, str):
            qname = dns.name.from_text(qname)

        # Create query message with EDNS negotiation support
        query = dns.message.make_query(qname, rdtype, rdclass)

        # Determine protocol priority
        protocol_priority = self._get_protocol_priority()

        # For MX/SRV records, force TCP/DoT for reliability
        if rdtype in [dns.rdatatype.MX, dns.rdatatype.SRV]:
            protocol_priority = [p for p in protocol_priority
                               if p in [Protocol.TCP, Protocol.DoT, Protocol.DoH, Protocol.DoQ]]

        # EDNS negotiation settings
        edns_enabled = True
        edns_payload_sizes = [1232, 1450, 4096]  # Try different payload sizes
        current_payload_idx = 0
        edns_try_disabled = False

        # Try protocols in priority order
        for proto in protocol_priority:
            try:
                # Check if protocol is in failed list before trying
                with self.lock:
                    if proto in self.failed_protocols:
                        continue
                
                nameserver = self._select_nameserver(proto, qname)
                port = self.default_port[proto]
                
                # Register the current task as active for this protocol
                current_task = asyncio.current_task()
                async with self.query_lock:
                    self.active_queries[proto].add(current_task)
                
                try:
                    # Configure EDNS
                    if edns_enabled:
                        query.use_edns(edns=0, ednsflags=dns.flags.DO if dnssec else 0,
                                     payload=edns_payload_sizes[current_payload_idx])
                    else:
                        query.use_edns(edns=-1)  # Disable EDNS

                    start_time = time.time()

                    # Send query using appropriate protocol
                    if proto == Protocol.UDP:
                        response = await dns.asyncquery.udp(query, nameserver, timeout=10)
                    elif proto == Protocol.TCP:
                        response = await dns.asyncquery.tcp(query, nameserver, timeout=10)
                    elif proto == Protocol.DoT:
                        response = await dns.asyncquery.tls(query, nameserver, port=port, timeout=10)
                    elif proto == Protocol.DoH:
                        doh_url = f"https://{nameserver}:{port}/dns-query"
                        response = await dns.asyncquery.https(query, doh_url, timeout=10)
                    elif proto == Protocol.DoQ:
                        response = await dns.asyncquery.quic(query, nameserver, port=port, timeout=10)
                    else:
                        continue

                    response_time = time.time() - start_time

                    # Validate response
                    if not query.is_response(response):
                        raise dns.exception.BadResponse

                    # Update nameserver load
                    with self.lock:
                        self.nameserver_load[proto][nameserver] += response_time  # Use response time as load metric

                    # Check EDNS response
                    rcode = response.rcode()
                    if rcode == dns.rcode.FORMERR and edns_enabled and not edns_try_disabled:
                        # Server doesn't support EDNS, try next payload size or disable
                        current_payload_idx += 1
                        if current_payload_idx >= len(edns_payload_sizes):
                            # Try disabling EDNS
                            edns_enabled = False
                            edns_try_disabled = True
                            continue  # Retry with EDNS disabled
                    elif rcode == dns.rcode.BADVERS and edns_enabled and not edns_try_disabled:
                        # Server doesn't support EDNS version, try disabling EDNS
                        edns_enabled = False
                        edns_try_disabled = True
                        continue

                    # Record success
                    with self.lock:
                        self.protocol_stats[proto].record_success(response_time)

                    # Perform DNSSEC validation if requested and verifier is available
                    if dnssec and self.dnssec_verifier:
                        # Pass DNSSEC verification context (response, query)
                        result = await self.dnssec_verifier.verify(qname, rdtype, rdclass, query=query, response=response)
                        if not result.valid:
                            # DNSSEC validation failed
                            raise dns.exception.SERVFAIL("DNSSEC validation failed")

                    return response
                except asyncio.CancelledError:
                    # Query was cancelled due to protocol failure, re-raise to try next protocol
                    raise
                finally:
                    # Deregister the task from active queries
                    async with self.query_lock:
                        if current_task in self.active_queries[proto]:
                            self.active_queries[proto].remove(current_task)
            except Exception as e:
                # Record failure
                with self.lock:
                    self.protocol_stats[proto].record_failure()

                # Check if protocol should be failed
                with self.lock:
                    if self.protocol_stats[proto].consecutive_failures >= self.failure_threshold:
                        self.failed_protocols.add(proto)
                        # Cancel all active queries for this protocol
                        async with self.query_lock:
                            for task in self.active_queries[proto]:
                                if not task.done():
                                    task.cancel()

                continue

        # All protocols failed
        raise dns.exception.NoNameservers


class TokenBucket:
    """Token bucket algorithm for rate limiting"""
    def __init__(self, rate: float, capacity: int = 10):
        """
        Initialize token bucket

        :param rate: Tokens per second
        :param capacity: Maximum tokens in bucket
        """
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.last_refill = time.time()
        self.lock = threading.Lock()

    def consume(self, tokens: int = 1) -> bool:
        """
        Consume tokens from the bucket

        :param tokens: Number of tokens to consume
        :return: True if tokens were consumed, False otherwise
        """
        with self.lock:
            now = time.time()
            time_since_refill = now - self.last_refill

            # Refill tokens
            new_tokens = time_since_refill * self.rate
            self.tokens = min(self.capacity, self.tokens + new_tokens)
            self.last_refill = now

            # Consume tokens
            if self.tokens >= tokens:
                self.tokens -= tokens
                return True
            else:
                return False
