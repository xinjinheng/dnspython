import traceback
import sys

try:
    print(f"Python version: {sys.version}")
    import dns.asyncquery
    with open('import_success.txt', 'w') as f:
        f.write('Import successful')
except Exception as e:
    with open('import_error.txt', 'w') as f:
        f.write(f"Error type: {type(e).__name__}\n")
        f.write(f"Error message: {str(e)}\n")
        f.write("Traceback:\n")
        traceback.print_exc(file=f)