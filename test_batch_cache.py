import time
from dns.batchquery import _memory_cache, _memory_cache_set, _load_disk_cache, _save_disk_cache, _get_cache_key
import os
import json

# Test memory cache
print('Testing memory cache...')
key = 'test.com_A'
result = {'domain': 'test.com', 'type': 'A', 'ttl': 300, 'result': ['192.168.1.1'], 'source': 'doh'}

# Set memory cache
_memory_cache_set(key, (result, time.time()))

# Check memory cache
cached = _memory_cache(key)
assert cached is not None
cached_result, cached_time = cached
assert cached_result['domain'] == 'test.com'
assert cached_result['type'] == 'A'
assert cached_result['result'] == ['192.168.1.1']
print('✓ Memory cache working')

# Test disk cache
print('Testing disk cache...')
key = 'test.com_A'
disk_result = {'domain': 'test.com', 'type': 'A', 'ttl': 300, 'result': ['192.168.1.1']}

# Save to disk cache
_save_disk_cache(key, disk_result)

# Load from disk cache
loaded = _load_disk_cache(key)
assert loaded is not None
assert loaded['domain'] == 'test.com'
assert loaded['type'] == 'A'
assert loaded['result'] == ['192.168.1.1']
assert 'access_count' in loaded
assert loaded['access_count'] == 1
assert 'timestamp' in loaded
print('✓ Disk cache working')

# Clean up
disk_cache_file = os.path.join(os.path.expanduser("~"), ".dnspython_cache", f"{key}.json")
os.remove(disk_cache_file)

print('All tests passed!')