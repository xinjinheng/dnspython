#!/usr/bin/env python3
"""
Batch DNS-over-HTTPS query example

This example demonstrates how to use the batchquery module to perform
concurrent DNS queries over HTTPS with caching.
"""

import asyncio
import json
from dns.batchquery import batch_doh_query, format_results, get_cache_stats, clear_memory_cache

def print_results(results):
    """Print formatted query results."""
    for result in results:
        print(f"Domain: {result['domain']}")
        print(f"Type: {result['type']}")
        print(f"Source: {result['source']}")
        print(f"TTL: {result['ttl']}")
        print(f"Results: {result['result']}")
        if 'error' in result:
            print(f"Error: {result['error']}")
        print("-" * 50)

async def main():
    # Clear memory cache before starting
    clear_memory_cache()
    
    # Example domains to query
    domains = [
        "example.com",
        "google.com",
        "github.com",
        "twitter.com",
        "facebook.com",
        "microsoft.com",
        "apple.com",
        "amazon.com"
    ]
    
    # Batch query A records
    print("=== Batch querying A records ===")
    results = await batch_doh_query(domains, "A")
    print_results(results)
    
    # Batch query AAAA records
    print("\n=== Batch querying AAAA records ===")
    results = await batch_doh_query(domains, "AAAA")
    print_results(results)
    
    # Batch query MX records
    print("\n=== Batch querying MX records ===")
    results = await batch_doh_query(domains, "MX")
    print_results(results)
    
    # Format and filter results
    print("\n=== Filtered results (TTL > 600) ===")
    filtered = format_results(results, {"min_ttl": 600})
    print_results(filtered)
    
    # Show cache statistics
    print("\n=== Cache Statistics ===")
    stats = get_cache_stats()
    print(json.dumps(stats, indent=2))

if __name__ == "__main__":
    asyncio.run(main())