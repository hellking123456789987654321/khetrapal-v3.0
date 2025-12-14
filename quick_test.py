import requests
import json

try:
    response = requests.get('http://127.0.0.1:5000/health', timeout=5)
    print(f"Status: {response.status_code}")
    print(f"Response: {json.dumps(response.json(), indent=2)}")
except Exception as e:
    print(f"Error: {e}")
    
try:
    response = requests.get('http://127.0.0.1:5000/api/status', timeout=5)
    print(f"Status: {response.status_code}")
    print(f"Response: {json.dumps(response.json(), indent=2)}")
except Exception as e:
    print(f"Error: {e}")
