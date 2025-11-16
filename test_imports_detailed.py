import traceback
import sys

try:
    print(f"Python version: {sys.version}")
    import dns
    print(f"dns module imported successfully: version {dns.__version__}")
    
    import dns.smartresolver
    print("dns.smartresolver imported successfully")
    
    import dns.dnssecverifier
    print("dns.dnssecverifier imported successfully")
    
    import dns.anomaly_detector
    print("dns.anomaly_detector imported successfully")
    
    print("\nAll modules imported successfully!")
except Exception as e:
    print(f"\nError importing modules: {type(e).__name__}: {e}")
    print("Traceback:")
    traceback.print_exc()