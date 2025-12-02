import traceback
try:
    import dns.asyncquery
    print('Import successful')
except Exception:
    traceback.print_exc()