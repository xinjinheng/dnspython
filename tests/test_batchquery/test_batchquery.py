# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import unittest
import asyncio
import os
import tempfile
from dns.batchquery import batch_doh_query, format_results, clear_memory_cache, clear_disk_cache, get_cache_stats

class TestBatchQuery(unittest.TestCase):
    def setUp(self):
        # Clear caches before each test
        clear_memory_cache()
        clear_disk_cache()
        
    def test_batch_query_basic(self):
        """Test basic batch query functionality."""
        domains = ["example.com", "google.com"]
        results = asyncio.run(batch_doh_query(domains, "A"))
        
        self.assertEqual(len(results), 2)
        for result in results:
            self.assertIn(result["domain"], domains)
            self.assertEqual(result["type"], "A")
            self.assertIn("result", result)
            self.assertIn("query_time", result)
            self.assertIn("source", result)
    
    def test_batch_query_multiple_types(self):
        """Test batch query with different record types."""
        domains = ["example.com"]
        types = ["A", "AAAA", "CNAME", "MX"]
        
        for rtype in types:
            results = asyncio.run(batch_doh_query(domains, rtype))
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["type"], rtype)
    
    def test_format_results_filter(self):
        """Test result formatting with filters."""
        sample_results = [
            {"domain": "example.com", "type": "A", "ttl": 300, "result": ["93.184.216.34"], "source": "doh"},
            {"domain": "google.com", "type": "A", "ttl": 600, "result": ["8.8.8.8"], "source": "doh"},
            {"domain": "test.com", "type": "A", "ttl": 100, "result": [], "source": "error"}
        ]
        
        # Test TTL filter
        filtered = format_results(sample_results, {"min_ttl": 200})
        self.assertEqual(len(filtered), 2)
        self.assertEqual(filtered[0]["domain"], "example.com")
        self.assertEqual(filtered[1]["domain"], "google.com")
        
        # Test type filter (no change)
        filtered = format_results(sample_results, {"type": "A"})
        self.assertEqual(len(filtered), 3)
        
        # Test source filter
        filtered = format_results(sample_results, {"source": "error"})
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["domain"], "test.com")
    
    def test_cache_functions(self):
        """Test cache management functions."""
        domains = ["example.com"]
        
        # First query should be from doh
        results = asyncio.run(batch_doh_query(domains, "A"))
        self.assertEqual(results[0]["source"], "doh")
        
        # Second query should be from memory
        results = asyncio.run(batch_doh_query(domains, "A"))
        self.assertEqual(results[0]["source"], "memory")
        
        # Check cache stats
        stats = get_cache_stats()
        self.assertGreater(stats["memory_cache_size"], 0)
        self.assertGreater(stats["memory_cache_hits"], 0)
        
        # Clear memory cache
        clear_memory_cache()
        stats = get_cache_stats()
        self.assertEqual(stats["memory_cache_size"], 0)
        
    def test_concurrent_control(self):
        """Test concurrent query control."""
        # Test with 50 domains to ensure concurrent control works
        domains = [f"example{i}.com" for i in range(50)]
        results = asyncio.run(batch_doh_query(domains, "A", max_concurrent=10))
        
        self.assertEqual(len(results), 50)
        for result in results:
            self.assertIn(result["domain"], [f"example{i}.com" for i in range(50)])

if __name__ == "__main__":
    unittest.main()