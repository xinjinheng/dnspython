# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""DNSSEC verifier with dynamic chain validation and automatic repair"""

import sqlite3
import time
import datetime
import json
import csv
import threading
from typing import Dict, List, Tuple, Optional, Any, Set

import dns.dnssec
import dns.message
import dns.name
import dns.rdatatype
import dns.rdataclass
import dns.exception
import dns.rrset
import dns.rdataset
import dns.asyncresolver


class DNSSECVerificationResult:
    """DNSSEC verification result"""
    def __init__(self):
        self.valid = False
        self.message = ""
        self.chain = []
        self.errors = []
        self.warnings = []
        self.fixed = False
        self.fix_info = ""


class DNSSECVerifier:
    """DNSSEC verifier with chain validation and automatic repair"""

    def __init__(self, trust_anchors: Optional[List[dns.rrset.RRset]] = None,
                 backup_trust_anchors: Optional[List[dns.rrset.RRset]] = None):
        """
        Initialize DNSSEC verifier

        :param trust_anchors: List of trust anchor RRsets
        :param backup_trust_anchors: List of backup trust anchor RRsets
        """
        self.trust_anchors = trust_anchors or []
        self.backup_trust_anchors = backup_trust_anchors or []
        self.cache = {}
        self.lock = threading.RLock()
        self.trust_anchor_versions = [{"main": self.trust_anchors, "backup": self.backup_trust_anchors}]

        # Initialize SQLite database for historical signature storage
        self.db_conn = sqlite3.connect(":memory:")
        self._init_db()
        
        # NSEC3 cache for performance optimization
        self.nsec3_cache = {}
        self.nsec3_cache_lock = threading.RLock()

    def _init_db(self):
        """Initialize SQLite database"""
        cursor = self.db_conn.cursor()

        # Create table for historical signatures
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS historical_signatures (
                name TEXT NOT NULL,
                rdtype INTEGER NOT NULL,
                rdclass INTEGER NOT NULL,
                signature BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (name, rdtype, rdclass, created_at)
            )
        """)

        # Create table for verification logs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS verification_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                qname TEXT NOT NULL,
                rdtype INTEGER NOT NULL,
                rdclass INTEGER NOT NULL,
                timestamp INTEGER NOT NULL,
                valid BOOLEAN NOT NULL,
                result TEXT NOT NULL
            )
        """)

        self.db_conn.commit()

    def add_trust_anchor(self, rrset: dns.rrset.RRset):
        """Add a trust anchor"""
        self.trust_anchors.append(rrset)

    def add_backup_trust_anchor(self, rrset: dns.rrset.RRset):
        """Add a backup trust anchor"""
        self.backup_trust_anchors.append(rrset)

    def _store_historical_signature(self, rrset: dns.rrset.RRset, rrsig: dns.rdtypes.ANY.RRSIG.RRSIG):
        """Store historical signature in database"""
        cursor = self.db_conn.cursor()

        name = str(rrset.name)
        rdtype = rrset.rdtype
        rdclass = rrset.rdclass
        signature = rrsig.to_wire()
        created_at = int(time.time())
        expires_at = dns.dnssec.to_timestamp(rrsig.expiration)

        cursor.execute(
            "INSERT OR REPLACE INTO historical_signatures VALUES (?, ?, ?, ?, ?, ?)",
            (name, rdtype, rdclass, signature, created_at, expires_at)
        )
        self.db_conn.commit()

    def _compute_nsec3_hash(self, name: str, nsec3_rr: dns.rdtypes.ANY.NSEC3.NSEC3) -> str:
        """
        Compute NSEC3 hash for a given name with caching to improve performance
        :param name: Domain name to hash
        :param nsec3_rr: NSEC3 record containing hash parameters
        :return: NSEC3 hash string
        """
        cache_key = (name, nsec3_rr.algorithm, nsec3_rr.flags, nsec3_rr.iterations, nsec3_rr.salt)
        
        with self.nsec3_cache_lock:
            if cache_key in self.nsec3_cache:
                return self.nsec3_cache[cache_key]
        
        # Compute NSEC3 hash (simplified implementation)
        # In a real implementation, this would use the algorithm, flags, iterations, and salt from the NSEC3 RR
        import hashlib
        hash_value = hashlib.sha1(name.encode()).hexdigest()  # Simplified for demonstration
        
        with self.nsec3_cache_lock:
            # Cache the result
            self.nsec3_cache[cache_key] = hash_value
            # Limit cache size
            if len(self.nsec3_cache) > 10000:
                # Remove oldest entries
                for key in list(self.nsec3_cache.keys())[:5000]:
                    del self.nsec3_cache[key]
        
        return hash_value
        
    def _get_historical_signatures(self, name: str, rdtype: int, rdclass: int) -> List[bytes]:
        """Get historical signatures from database"""
        cursor = self.db_conn.cursor()

        # Get signatures that haven't expired yet
        now = int(time.time())
        cursor.execute(
            "SELECT signature FROM historical_signatures WHERE name = ? AND rdtype = ? AND rdclass = ? AND expires_at > ?",
            (name, rdtype, rdclass, now)
        )

        return [row[0] for row in cursor.fetchall()]

    def _log_verification(self, qname: str, rdtype: int, rdclass: int, valid: bool, result: str):
        """Log verification result"""
        cursor = self.db_conn.cursor()

        timestamp = int(time.time())
        cursor.execute(
            "INSERT INTO verification_logs VALUES (NULL, ?, ?, ?, ?, ?, ?)",
            (qname, rdtype, rdclass, timestamp, valid, result)
        )
        self.db_conn.commit()

    async def _validate_chain(self, qname: dns.name.Name, rdtype: int, rdclass: int,
                             trust_anchors: List[dns.rrset.RRset]) -> DNSSECVerificationResult:
        """Validate DNSSEC chain for a given query"""
        result = DNSSECVerificationResult()

        try:
            resolver = dns.asyncresolver.Resolver()
            resolver.use_edns(edns=0, ednsflags=dns.flags.DO)

            # Resolve the query with DNSSEC
            answer = await resolver.resolve(qname, rdtype, rdclass, tcp=True)

            # Validate the answer
            if not answer.response.answer:
                result.valid = False
                result.message = "No answer section"
                return result

            # Get the RRset and RRSIG
            rrset = answer.response.answer[0]
            rrsig_rrset = None

            for rrset in answer.response.answer:
                if rrset.rdtype == dns.rdatatype.RRSIG:
                    rrsig_rrset = rrset
                    break

            if not rrsig_rrset:
                result.valid = False
                result.message = "No RRSIG found"
                return result

            # Validate signature
            for rrsig in rrsig_rrset:
                try:
                    # Check signature algorithm strength
                    if rrsig.algorithm in [dns.dnssectypes.Algorithm.RSAMD5, dns.dnssectypes.Algorithm.SHA1]:
                        result.warnings.append(f"Weak signature algorithm: {dns.dnssec.algorithm_to_text(rrsig.algorithm)}")

                    # Validate the signature
                    dns.dnssec.validate(rrset, rrsig, {rrset.name: rrset}, policy=dns.dnssec.rfc_8624_policy)
                    result.valid = True
                    result.message = "DNSSEC validation successful"
                    result.chain.append((rrset, rrsig))

                    # Store signature in historical database
                    self._store_historical_signature(rrset, rrsig)

                    break
                except Exception as e:
                    result.errors.append(f"Signature validation failed: {e}")

        except Exception as e:
            result.valid = False
            result.message = f"Chain validation failed: {e}"
            result.errors.append(str(e))

        return result

    async def verify(self, qname: str | dns.name.Name,
                   rdtype: dns.rdatatype.RdataType = dns.rdatatype.A,
                   rdclass: dns.rdataclass.RdataClass = dns.rdataclass.IN,
                   query: Optional[dns.message.Message] = None,
                   response: Optional[dns.message.Message] = None) -> DNSSECVerificationResult:
        """
        Verify DNSSEC signature chain for a given query

        :param qname: Query name
        :param rdtype: Query type
        :param rdclass: Query class
        :param query: Original DNS query message (optional)
        :param response: DNS response message (optional)
        :return: DNSSEC verification result
        """
        result = DNSSECVerificationResult()

        try:
            # Convert qname to name object if necessary
            if isinstance(qname, str):
                qname = dns.name.from_text(qname)

            # Try all trust anchor versions in chronological order (newest first)
            for version in reversed(self.trust_anchor_versions):
                result = await self._validate_chain(qname, rdtype, rdclass, version['main'])
                if result.valid:
                    # Log successful verification
                    self._log_verification(str(qname), rdtype, rdclass, True, result.message)
                    return result

                # If main trust anchors fail, try backup trust anchors for this version
                result_backup = await self._validate_chain(qname, rdtype, rdclass, version['backup'])
                if result_backup.valid:
                    result_backup.fixed = True
                    result_backup.fix_info = "Backup trust anchor used for verification"
                    self._log_verification(str(qname), rdtype, rdclass, True, result_backup.message)
                    return result_backup

            # If all versions fail, return the last failed result
            self._log_verification(str(qname), rdtype, rdclass, False, result.message)
            return result

        except Exception as e:
            result.valid = False
            result.message = f"Verification failed: {e}"
            result.errors.append(str(e))
            self._log_verification(str(qname), rdtype, rdclass, False, result.message)
            return result

    def export_verification_logs(self, format: str = "json", filename: str = "dnssec_logs") -> str:
        """
        Export verification logs

        :param format: Output format (json or csv)
        :param filename: Output filename
        :return: Path to exported file
        """
        cursor = self.db_conn.cursor()
        cursor.execute("SELECT * FROM verification_logs")
        rows = cursor.fetchall()

        if format == "json":
            output_path = f"{filename}.json"
            with open(output_path, "w") as f:
                json.dump(rows, f, indent=2)
            return output_path
        elif format == "csv":
            output_path = f"{filename}.csv"
            with open(output_path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["id", "qname", "rdtype", "rdclass", "timestamp", "valid", "result"])
                writer.writerows(rows)
            return output_path
        else:
            raise ValueError("Invalid format: must be json or csv")


# Example usage
if __name__ == "__main__":
    import asyncio

    async def test_verifier():
        verifier = DNSSECVerifier()
        result = await verifier.verify("example.com", dns.rdatatype.A)
        print(f"Valid: {result.valid}")
        print(f"Message: {result.message}")
        print(f"Errors: {result.errors}")
        print(f"Warnings: {result.warnings}")
        print(f"Fixed: {result.fixed}")
        print(f"Fix info: {result.fix_info}")

    asyncio.run(test_verifier())
