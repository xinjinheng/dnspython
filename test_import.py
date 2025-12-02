import traceback

try:
    import dns.asyncquery
    import dns.exception
    print('Successfully imported modules')
except Exception as e:
    print(f'Error importing modules: {e}')
    traceback.print_exc()