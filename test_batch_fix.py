import asyncio
from dns.batchquery import batch_doh_query, format_results

async def main():
    # Test with a few domains
    domains = ['google.com', 'cloudflare.com', 'example.com']
    
    # Test batch query
    print('Running batch query...')
    results = await batch_doh_query(domains, 'A')
    
    # Format results
    print('Formatting results...')
    formatted = format_results(results, {'min_ttl': 100})
    
    # Print results
    print('Results:')
    for result in formatted:
        print(f"{result['domain']} ({result['type']}): {result['result']} (TTL: {result['ttl']}, Source: {result['source']})")

if __name__ == '__main__':
    asyncio.run(main())