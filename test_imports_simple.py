import traceback
import sys

try:
    print("Python version:", sys.version)
    import dns
    print("dns module imported successfully")
    
    import dns.smartresolver
    print("dns.smartresolver imported successfully")
    
    import dns.dnssecverifier
    print("dns.dnssecverifier imported successfully")
    
    import dns.anomaly_detector
    print("dns.anomaly_detector imported successfully")
    
    print("All modules imported successfully!")
except Exception as e:
    print("Error importing modules:", type(e).__name__, ":", e)
    print("Traceback:")
    traceback.print_exc()