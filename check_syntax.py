#!/usr/bin/env python3
import ast
import os

def check_syntax(filename):
    try:
        with open(filename, 'r') as f:
            content = f.read()
        ast.parse(content)
        print(f"✓ {filename}: No syntax errors")
        return True
    except SyntaxError as e:
        print(f"✗ {filename}: Syntax error at line {e.lineno}, column {e.offset}: {e.text.strip()}")
        return False
    except Exception as e:
        print(f"✗ {filename}: Error {e}")
        return False

# Check our three modules
check_syntax('dns\smartresolver.py')
check_syntax('dns\dnssecverifier.py')
check_syntax('dns\anomaly_detector.py')

# Also check __init__.py
check_syntax('dns\__init__.py')