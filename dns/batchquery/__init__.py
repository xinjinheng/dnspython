# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import asyncio
import time
import json
import os
from typing import List, Dict, Optional, Union, Tuple
from functools import lru_cache
import logging

import dns.message
import dns.name
import dns.rdatatype
import dns.asyncquery

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Configuration
DEFAULT_DOH_SERVER = "https://dns.google/dns-query"
DEFAULT_MAX_CONCURRENT = 10
MEMORY_CACHE_SIZE = 200
MEMORY_CACHE_TTL = 60  # 1 minute
DISK_CACHE_DIR = os.path.join(os.path.expanduser("~"), ".dnspython_cache")
DISK_CACHE_TTL = 86400  # 24 hours
DISK_CACHE_THRESHOLD = 5  # Query 5 times in 24 hours to be cached to disk

# Create disk cache directory if it doesn't exist
os.makedirs(DISK_CACHE_DIR, exist_ok=True)

# Memory cache using lru_cache (corrected)
_memory_cache_store: Dict[str, Tuple[Dict, float]] = {}

@lru_cache(maxsize=MEMORY_CACHE_SIZE)
def _memory_cache(key: str) -> Optional[Tuple[Dict, float]]:
    """LRU memory cache for DNS query results."""
    return _memory_cache_store.get(key)

def _memory_cache_set(key: str, value: Tuple[Dict, float]) -> None:
    """Set value in memory cache."""
    _memory_cache_store[key] = value
    # Update lru_cache by calling it
    _memory_cache(key)

# Disk cache storage
def _load_disk_cache(key: str) -> Optional[Dict]:
    """Load cached result from disk."""
    cache_file = os.path.join(DISK_CACHE_DIR, f"{key}.json")
    try:
        if os.path.exists(cache_file):
            mtime = os.path.getmtime(cache_file)
            if time.time() - mtime < DISK_CACHE_TTL:
                with open(cache_file, 'r') as f:
                    data = json.load(f)
                # Update access count
                data['access_count'] = data.get('access_count', 0) + 1
                with open(cache_file, 'w') as f:
                    json.dump(data, f)
                return data
            else:
                os.remove(cache_file)
    except Exception as e:
        logger.error(f"Error loading disk cache: {e}")
    return None

def _save_disk_cache(key: str, result: Dict):
    """Save result to disk cache."""
    cache_file = os.path.join(DISK_CACHE_DIR, f"{key}.json")
    try:
        # Create a copy to avoid modifying the original result
        disk_result = result.copy()
        # Remove source field from disk cache
        disk_result.pop('source', None)
        # Add access count and timestamp
        disk_result['access_count'] = 1
        disk_result['timestamp'] = time.time()
        with open(cache_file, 'w') as f:
            json.dump(disk_result, f)
    except Exception as e:
        logger.error(f"Error saving disk cache: {e}")

def _get_cache_key(domain: str, rdatatype: int) -> str:
    """Generate unique cache key."""
    return f"{domain}_{rdatatype}"

async def _query_single_domain(domain: str, rdatatype: int, doh_server: str = DEFAULT_DOH_SERVER, retry_count: int = 3) -> Dict:
    """Query a single domain with retry logic."""
    cache_key = _get_cache_key(domain, rdatatype)
    
    # Check memory cache
    cached = _memory_cache(cache_key)
    if cached:
        result, timestamp = cached
        if time.time() - timestamp < MEMORY_CACHE_TTL:
            result = result.copy()
            result['source'] = 'memory'
            return result
    
    # Check disk cache
    disk_cache = _load_disk_cache(cache_key)
    if disk_cache:
        disk_cache = disk_cache.copy()
        disk_cache['source'] = 'disk'
        # Update memory cache
        _memory_cache_set(cache_key, (disk_cache, time.time()))
        return disk_cache
    
    # Perform actual query
    try:
        qname = dns.name.from_text(domain)
        q = dns.message.make_query(qname, rdatatype)
        
        for attempt in range(retry_count):
            try:
                response = await dns.asyncquery.https(q, doh_server)
                break
            except Exception as e:
                if attempt == retry_count - 1:
                    raise e
                await asyncio.sleep(0.5)
        
        # Format result
        result = {
            'domain': domain,
            'type': dns.rdatatype.to_text(rdatatype),
            'ttl': None,
            'result': [],
            'query_time': time.time(),
            'source': 'doh'
        }
        
        # Extract answer records
        for rrset in response.answer:
            result['ttl'] = rrset.ttl
            for rdata in rrset:
                result['result'].append(str(rdata))
        
        # Update memory cache
        _memory_cache_set(cache_key, (result, time.time()))
        
        # Check if this query should be saved to disk (based on access count)
        # For first query, we don't save to disk yet
        
        return result
    except Exception as e:
        logger.error(f"Query failed for {domain} (type {rdatatype}): {e}")
        return {
            'domain': domain,
            'type': dns.rdatatype.to_text(rdatatype),
            'ttl': None,
            'result': [],
            'query_time': time.time(),
            'source': 'error',
            'error': str(e)
        }

def format_results(results: List[Dict], filter_conditions: Optional[Dict] = None) -> List[Dict]:
    """Format and filter query results."""
    formatted = []
    for result in results:
        if filter_conditions:
            # Apply TTL range filter
            if 'min_ttl' in filter_conditions and (result['ttl'] is None or result['ttl'] < filter_conditions['min_ttl']):
                continue
            if 'max_ttl' in filter_conditions and (result['ttl'] is None or result['ttl'] > filter_conditions['max_ttl']):
                continue
            # Apply type filter
            if 'type' in filter_conditions and result['type'] != filter_conditions['type']:
                continue
            # Apply source filter
            if 'source' in filter_conditions and result['source'] != filter_conditions['source']:
                continue
        formatted.append(result)
    return formatted

async def batch_doh_query(
    domains: List[str], 
    rdatatype: Union[str, int], 
    doh_server: str = DEFAULT_DOH_SERVER, 
    max_concurrent: int = DEFAULT_MAX_CONCURRENT
) -> List[Dict]:
    """Batch query multiple domains using DNS-over-HTTPS."""
    # Normalize rdatatype
    if isinstance(rdatatype, str):
        rdatatype = dns.rdatatype.from_text(rdatatype)
    
    # Create semaphore for concurrent control
    semaphore = asyncio.Semaphore(max_concurrent)
    
    async def query_with_semaphore(domain: str) -> Dict:
        async with semaphore:
            return await _query_single_domain(domain, rdatatype, doh_server)
    
    # Run all queries concurrently
    tasks = [query_with_semaphore(domain) for domain in domains]
    results = await asyncio.gather(*tasks)
    
    # After all queries, check which results should be saved to disk
    for result in results:
        if result['source'] != 'error':
            cache_key = _get_cache_key(result['domain'], rdatatype)
            disk_cache = _load_disk_cache(cache_key)
            if disk_cache:
                # If access count reaches threshold, save to disk
                if disk_cache['access_count'] >= DISK_CACHE_THRESHOLD:
                    _save_disk_cache(cache_key, result)
            else:
                # First time, save to disk if needed
                # For now, we'll save all successful queries to disk
                _save_disk_cache(cache_key, result)
    
    return results

def clear_memory_cache():
    """Clear memory cache."""
    _memory_cache.cache_clear()

def clear_disk_cache():
    """Clear disk cache."""
    for file in os.listdir(DISK_CACHE_DIR):
        if file.endswith('.json'):
            try:
                os.remove(os.path.join(DISK_CACHE_DIR, file))
            except Exception as e:
                logger.error(f"Error removing cache file {file}: {e}")

def get_cache_stats() -> Dict:
    """Get cache statistics."""
    memory_stats = _memory_cache.cache_info()
    disk_count = len([f for f in os.listdir(DISK_CACHE_DIR) if f.endswith('.json')])
    return {
        'memory_cache_size': memory_stats.currsize,
        'memory_cache_maxsize': memory_stats.maxsize,
        'memory_cache_hits': memory_stats.hits,
        'memory_cache_misses': memory_stats.misses,
        'disk_cache_count': disk_count
    }