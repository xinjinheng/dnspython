#!/usr/bin/env python3
import sys
import os

# Add the current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    print("Python version:", sys.version)
    print("Current working directory:", os.getcwd())
    
    import dns
    print("✓ Imported dns module")
    
    import dns.smartresolver
    print("✓ Imported dns.smartresolver")
    
    import dns.dnssecverifier
    print("✓ Imported dns.dnssecverifier")
    
    import dns.anomaly_detector
    print("✓ Imported dns.anomaly_detector")
    
    print("\nAll modules imported successfully!")
    
except Exception as e:
    print(f"✗ Import failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)