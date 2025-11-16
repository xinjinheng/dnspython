# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""DNS anomaly detection and attack tracing system"""

import time
import threading
import json
import hashlib
import socket
import struct
from typing import Dict, List, Tuple, Optional, Any, Set

import dns.name
import dns.message
import dns.rdatatype

# Machine learning libraries - these would need to be installed separately
# from sklearn.ensemble import IsolationForest
# from tensorflow.keras.models import Sequential
# from tensorflow.keras.layers import LSTM, Dense, Embedding


class DNSFeatureExtractor:
    """Extract features from DNS queries"""

    @staticmethod
    def domain_entropy(domain: str) -> float:
        """Calculate Shannon entropy of a domain"""
        if not domain:
            return 0.0

        # Count character frequencies
        freq = {}
        for char in domain:
            if char in freq:
                freq[char] += 1
            else:
                freq[char] = 1

        # Calculate entropy
        entropy = 0.0
        length = len(domain)
        for count in freq.values():
            prob = count / length
            entropy -= prob * (prob ** 2)  # Simplified entropy calculation

        return entropy

    @staticmethod
    def ngram_frequency(domain: str, n: int = 2) -> Dict[str, float]:
        """Calculate N-gram frequency of a domain"""
        domain = domain.lower()
        ngrams = {}
        total = 0

        for i in range(len(domain) - n + 1):
            ngram = domain[i:i + n]
            if ngram in ngrams:
                ngrams[ngram] += 1
            else:
                ngrams[ngram] = 1
            total += 1

        # Normalize frequencies
        if total > 0:
            for ngram in ngrams:
                ngrams[ngram] /= total

        return ngrams

    @staticmethod
    def domain_features(domain: str) -> Dict[str, Any]:
        """Extract various features from a domain"""
        domain = domain.lower()
        parts = domain.split('.')
        tld = parts[-1] if parts else ''

        features = {
            'length': len(domain),
            'num_parts': len(parts),
            'tld_length': len(tld),
            'vowel_ratio': sum(1 for c in domain if c in 'aeiouy') / max(len(domain), 1),
            'digit_ratio': sum(1 for c in domain if c.isdigit()) / max(len(domain), 1),
            'entropy': DNSFeatureExtractor.domain_entropy(domain),
            'has_hyphen': '-' in domain,
            'has_underscore': '_' in domain,
            'is_subdomain': len(parts) > 2
        }

        # Add 2-gram features
        ngrams = DNSFeatureExtractor.ngram_frequency(domain, 2)
        for ngram, freq in sorted(ngrams.items())[:5]:  # Top 5 ngrams
            features[f'ngram_{ngram}'] = freq

        return features

    @staticmethod
    def query_features(query: dns.message.QueryMessage) -> Dict[str, Any]:
        """Extract features from a DNS query message"""
        if not query.question:
            return {}

        qname = query.question[0].name
        qtype = query.question[0].rdtype
        qclass = query.question[0].rdclass

        domain = str(qname).rstrip('.')

        features = {
            'qname': domain,
            'qtype': dns.rdatatype.to_text(qtype),
            'qclass': dns.rdataclass.to_text(qclass),
            'timestamp': time.time(),
            'is_edns': query.edns is not None,
            'edns_flags': query.edns.flags if query.edns else 0,
            'edns_payload_size': query.edns.payload if query.edns else 0
        }

        # Add domain features
        domain_feats = DNSFeatureExtractor.domain_features(domain)
        features.update(domain_feats)

        return features


import collections
import statistics
from collections import deque

class DNSAnomalyDetector:
    """DNS anomaly detection engine"""

    def __init__(self, threshold: float = 0.8, window_size: int = 1000, adaptive_window: int = 500):
        """Initialize anomaly detector"""
        self.query_history = []
        self.anomalies = []
        self.lock = threading.RLock()

        # Initialize models (these would need proper training in a real system)
        # self.isolation_forest = IsolationForest(n_estimators=100, contamination=0.01)
        # self.lstm_model = Sequential()

        # Configuration
        self.threshold = threshold
        self.window_size = window_size
        self.adaptive_window = adaptive_window
        self.feature_extractor = DNSFeatureExtractor()

        # Statistics for adaptive threshold
        self.score_history = deque(maxlen=window_size)
        self.mean_score = 0.0
        self.std_score = 0.0
        self.adaptive_threshold = threshold  # Dynamic threshold that adapts to concept drift

        # Cache for frequent queries and domains
        self.frequent_queries = collections.defaultdict(int)
        self.frequent_domains = collections.defaultdict(int)
        self.frequent_queries_lock = threading.RLock()
        self.frequent_domains_lock = threading.RLock()
        
        # Domain context cache (for低频异常优化)
        self.domain_context = collections.defaultdict(dict)
        self.domain_context_lock = threading.RLock()
        
        # Behavior fingerprint cache (for分布式攻击溯源)
        self.behavior_fingerprints = collections.defaultdict(list)
        self.behavior_fingerprints_lock = threading.RLock()
        
        self.max_query_history = 10000
        self.sliding_window_size = 3600  # 1 hour in seconds

    def _generate_behavior_fingerprint(self, feature_vector: dict) -> tuple:
        """
        Generate behavior fingerprint for a DNS query to identify distributed attacks
        :param feature_vector: Feature vector of the DNS query
        :return: Behavior fingerprint tuple
        """
        # Extract key behavioral features
        qtype = feature_vector.get('qtype', '')
        unusual_tld = feature_vector.get('tld', '') in ['xyz', 'top', 'pw', 'info']
        unusual_rtype = feature_vector.get('qtype', '') not in ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'SOA']
        query_length = feature_vector.get('length', 0)
        entropy = feature_vector.get('entropy', 0)
        
        key_features = [
            qtype,
            unusual_tld,
            unusual_rtype,
            'long' if query_length > 50 else 'short',
            'high_entropy' if entropy > 7.0 else 'low_entropy'
        ]
        return tuple(key_features)
        
    def add_query(self, query: dns.message.QueryMessage, source_ip: str) -> Optional[Dict[str, Any]]:
        """
        Add a DNS query to the detector and check for anomalies

        :param query: DNS query message
        :param source_ip: Source IP address
        :return: Anomaly result if detected, None otherwise
        """
        with self.lock:
            feature_vector = DNSFeatureExtractor.query_features(query)
            feature_vector['source_ip'] = source_ip
            
            # Extract domain and qname for context
            domain = feature_vector.get('qname', '')
            qname = feature_vector.get('qname', '')

            # Calculate anomaly score
            anomaly_score = self._calculate_anomaly_score(feature_vector)
            feature_vector['anomaly_score'] = anomaly_score

            # Determine if it's an anomaly based on adaptive threshold
            is_anomaly = anomaly_score > self.adaptive_threshold

            # Update frequent queries and domains
            if qname:
                with self.frequent_queries_lock:
                    self.frequent_queries[qname] += 1
            if domain:
                with self.frequent_domains_lock:
                    self.frequent_domains[domain] += 1
                
                # Update domain context
                with self.domain_context_lock:
                    context = self.domain_context[domain]
                    context['seen_count'] = context.get('seen_count', 0) + 1
                    if 'first_seen' not in context:
                        context['first_seen'] = time.time()

            # Generate and store behavior fingerprint for distributed attack detection
            behavior_fp = self._generate_behavior_fingerprint(feature_vector)
            with self.behavior_fingerprints_lock:
                self.behavior_fingerprints[behavior_fp].append(time.time())
            
            # Update feature vector with additional information
            feature_vector['behavior_fingerprint'] = behavior_fp

            # Add to history
            self.query_history.append(feature_vector)
            if len(self.query_history) > self.max_query_history:
                self.query_history.pop(0)

            if is_anomaly:
                anomaly = {
                    'timestamp': time.time(),
                    'source_ip': source_ip,
                    'query': str(query),
                    'features': feature_vector,
                    'score': anomaly_score,
                    'threshold_used': self.adaptive_threshold,
                    'type': self._classify_anomaly(feature_vector)
                }
                self.anomalies.append(anomaly)
                return anomaly

            return None

    def _update_adaptive_threshold(self):
        """Update adaptive threshold based on recent score history to handle concept drift"""
        if len(self.score_history) < self.adaptive_window:
            return
        
        recent_scores = list(self.score_history)[-self.adaptive_window:]
        mean = sum(recent_scores) / len(recent_scores)
        std_dev = statistics.stdev(recent_scores) if len(recent_scores) > 1 else 0.0
        
        # Adaptive threshold is mean + 2 * standard deviation
        self.adaptive_threshold = min(mean + 2 * std_dev, 0.95)
        
    def _calculate_domain_context_weight(self, domain: str) -> float:
        """Calculate weight for domain context to reduce false positives for low-frequency legitimate domains"""
        with self.domain_context_lock:
            context = self.domain_context.get(domain, {})
        
        weight = 1.0
        
        # Check if domain has been seen before
        if 'seen_count' in context and context['seen_count'] > 5:
            # Frequent domain, reduce anomaly weight
            weight *= 0.5
        
        # Check domain age (if available)
        if 'first_seen' in context:
            age_days = (time.time() - context['first_seen']) / (60 * 60 * 24)
            if age_days > 365:
                # Old domain, reduce anomaly weight
                weight *= 0.3
        
        # Check if domain is in any whitelist (simplified)
        if domain.endswith(('.com', '.org', '.net', '.edu', '.gov')):
            weight *= 0.4
        
        return weight
        
    def _calculate_anomaly_score(self, features: Dict[str, Any]) -> float:
        """
        Calculate anomaly score for a query

        :param features: Query features
        :return: Anomaly score (0-1, higher = more anomalous)
        """
        feature_vector = features
        score = 0.0
        features_count = 0

        # Calculate base anomaly score based on each feature
        for feature, value in feature_vector.items():
            if feature == 'entropy':
                # High entropy indicates potential DGA domain
                score += min(value / 10.0, 1.0)  # Normalize to 0-1
                features_count += 1
            elif feature == 'length':
                # Very long or very short queries are suspicious
                if value > 100 or value < 3:
                    score += 0.5
                features_count += 1
            elif feature in ['tld'] and value in ['xyz', 'top', 'pw', 'info']:
                # Unusual TLDs are suspicious
                score += 0.8
                features_count += 1
            elif feature == 'qname' and feature_vector.get('qname') not in self.frequent_queries:
                # New domains not seen before are suspicious
                score += 0.6
                features_count += 1
            elif feature == 'qname':
                # Check query rate
                with self.frequent_queries_lock:
                    query_count = self.frequent_queries.get(feature_vector.get('qname'), 0)
                score += min(query_count / 100.0, 1.0)  # Normalize to 0-1
                features_count += 1
            elif feature == 'qtype' and value not in ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'SOA']:
                # Unusual record types are suspicious
                score += 0.7
                features_count += 1

        # Normalize base score to 0-1 range
        if features_count > 0:
            score = score / features_count
        else:
            score = 0.0
        
        # Apply domain context weight to reduce false positives
        domain = feature_vector.get('qname', '')
        if domain:
            domain_weight = self._calculate_domain_context_weight(domain)
            score *= domain_weight
        
        # Update statistics for adaptive threshold
        self.score_history.append(score)
        if len(self.score_history) > 0:
            self.mean_score = sum(self.score_history) / len(self.score_history)
            self.std_score = statistics.stdev(self.score_history) if len(self.score_history) > 1 else 0.0
        
        # Update adaptive threshold
        self._update_adaptive_threshold()

        return min(score, 1.0)

    def _classify_anomaly(self, features: Dict[str, Any]) -> str:
        """
        Classify anomaly type

        :param features: Query features
        :return: Anomaly type
        """
        if features['entropy'] > 3.0 and features['length'] > 20:
            return "DGA_SUSPECT"
        elif features['qtype'] == 'ANY':
            return "DDOS_REFLECTION_SUSPECT"
        elif features['num_parts'] > 5:
            return "MULTILEVEL_SUBDOMAIN"
        else:
            return "GENERAL_ANOMALY"

    def get_anomalies(self, since: float = None) -> List[Dict[str, Any]]:
        """
        Get anomalies detected since a specific time

        :param since: Timestamp (seconds since epoch)
        :return: List of anomalies
        """
        with self.lock:
            if since is None:
                return self.anomalies.copy()
            return [a for a in self.anomalies if a['timestamp'] >= since]


class DNSAttackTracer:
    """DNS attack tracing and mitigation with behavior-based clustering"""

    def __init__(self):
        """Initialize attack tracer"""
        self.attack_clusters = collections.defaultdict(list)  # Clusters by behavior fingerprint
        self.source_clusters = collections.defaultdict(list)  # Attacks by source IP
        self.blacklist = {}
        self.lock = threading.RLock()

        # GeoIP2 integration would go here
        self.geoip_db = None

    def trace_attack(self, anomaly: Dict[str, Any]) -> Dict[str, Any]:
        """
        Trace attack source and gather information with behavior-based clustering

        :param anomaly: Anomaly detection result
        :return: Attack tracing result
        """
        with self.lock:
            source_ip = anomaly['source_ip']
            attack_type = anomaly['type']

            # Basic IP information
            ip_info = {
                'source_ip': source_ip,
                'reverse_dns': self._reverse_dns(source_ip),
                'as_number': None,  # Would get from GeoIP2
                'country': None,     # Would get from GeoIP2
                'city': None         # Would get from GeoIP2
            }

            # Create attack record
            attack = {
                'timestamp': time.time(),
                'anomaly': anomaly,
                'trace_info': ip_info,
                'status': 'active'
            }

            # Cluster attacks by behavior fingerprint
            behavior_fp = anomaly['features'].get('behavior_fingerprint', tuple())
            self.attack_clusters[behavior_fp].append((source_ip, attack))
            
            # Also track by source IP for detailed analysis
            self.source_clusters[source_ip].append(attack)

            # Add to blacklist if needed
            if attack_type in ['DDOS_REFLECTION_SUSPECT', 'DGA_SUSPECT']:
                self._add_to_blacklist(source_ip, ttl=3600)  # 1 hour

            return attack

    def _reverse_dns(self, ip: str) -> Optional[str]:
        """Perform reverse DNS lookup"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror):
            return None

    def _add_to_blacklist(self, ip: str, ttl: int = 3600):
        """
        Add IP to blacklist

        :param ip: IP address
        :param ttl: Time to live in seconds
        """
        with self.lock:
            self.blacklist[ip] = {
                'added_at': time.time(),
                'ttl': ttl,
                'expires_at': time.time() + ttl
            }

    def is_blacklisted(self, ip: str) -> bool:
        """
        Check if IP is blacklisted

        :param ip: IP address
        :return: True if blacklisted, False otherwise
        """
        with self.lock:
            if ip not in self.blacklist:
                return False

            # Check if blacklist entry has expired
            entry = self.blacklist[ip]
            if time.time() > entry['expires_at']:
                del self.blacklist[ip]
                return False

            return True

    def generate_attack_report(self, identifier: str or tuple = None, format: str = "json") -> str:
        """
        Generate attack report for a specific IP address or behavior fingerprint

        :param identifier: Source IP address or behavior fingerprint to generate report for, None for general report
        :param format: Output format (json)
        :return: Attack report
        """
        with self.lock:
            if identifier is None:
                # General report
                report = {
                    'timestamp': time.time(),
                    'total_attacks': sum(len(attacks) for attacks in self.attack_clusters.values()),
                    'active_blacklist': len(self.blacklist),
                    'top_behavior_fingerprints': self.get_top_behavior_fingerprints(10),
                    'blacklist': list(self.blacklist.keys())
                }
            elif isinstance(identifier, tuple):
                # Report for behavior fingerprint
                attacks = self.attack_clusters.get(identifier, [])
                report = {
                    'type': 'behavior_fingerprint',
                    'fingerprint': identifier,
                    'attack_count': len(attacks),
                    'source_ip_count': len(set(ip for ip, _ in attacks)),
                    'first_attack_time': attacks[0][1]['timestamp'] if attacks else None,
                    'last_attack_time': attacks[-1][1]['timestamp'] if attacks else None,
                    'total_anomaly_score': sum(attack[1]['anomaly']['score'] for _, attack in attacks),
                    'source_ips': list(set(ip for ip, _ in attacks))[:10]  # Top 10 source IPs
                }
            else:
                # Report for source IP
                attacks = self.source_clusters.get(identifier, [])
                report = {
                    'type': 'source_ip',
                    'source_ip': identifier,
                    'attack_count': len(attacks),
                    'first_attack_time': attacks[0]['timestamp'] if attacks else None,
                    'last_attack_time': attacks[-1]['timestamp'] if attacks else None,
                    'attack_types': collections.defaultdict(int),
                    'total_anomaly_score': sum(attack['anomaly']['score'] for attack in attacks)
                }

                # Analyze attack types
                for attack in attacks:
                    features = attack['anomaly']['features']
                    tld = features.get('tld', '')
                    qtype = features.get('qtype', '')
                    if tld in ['xyz', 'top', 'pw', 'info']:
                        report['attack_types']['unusual_tld'] += 1
                    if qtype not in ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'SOA']:
                        report['attack_types']['unusual_rtype'] += 1

            if format == "json":
                return json.dumps(report, indent=2, default=str)
            else:
                raise ValueError("Invalid format: only json supported")
    
    def get_top_behavior_fingerprints(self, top_n: int = 10) -> list:
        """
        Get top behavior fingerprints used in attacks
        :param top_n: Number of top fingerprints to return
        :return: List of top behavior fingerprints with attack count
        """
        with self.lock:
            sorted_fingerprints = sorted(
                self.attack_clusters.items(),
                key=lambda x: len(x[1]),
                reverse=True
            )
            return [(fp, len(attacks)) for fp, attacks in sorted_fingerprints[:top_n]]


# Example usage
if __name__ == "__main__":
    # Test feature extraction
    domain = "example.com"
    features = DNSFeatureExtractor.domain_features(domain)
    print(f"Domain features for {domain}:")
    for key, value in features.items():
        print(f"  {key}: {value}")

    # Test anomaly detection
    detector = DNSAnomalyDetector()

    # Create a test query
    import dns.message
    query = dns.message.make_query("example.com", dns.rdatatype.A)
    anomaly = detector.add_query(query, "192.0.2.1")
    if anomaly:
        print(f"Anomaly detected: {anomaly['type']} (score: {anomaly['score']:.2f})")
    else:
        print("No anomaly detected")
