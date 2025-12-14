#!/usr/bin/env python3
import requests
import json
import time

def test_health():
    try:
        print("Testing Khetrapal v3.2 Health Endpoint...")
        response = requests.get('http://127.0.0.1:5000/health', timeout=10)
        print(f"Status Code: {response.status_code}")
        print("Response:")
        print(json.dumps(response.json(), indent=2))
        
        print("\nTesting Status Endpoint...")
        response = requests.get('http://127.0.0.1:5000/api/status', timeout=10)
        print(f"Status Code: {response.status_code}")
        print("Response:")
        print(json.dumps(response.json(), indent=2))
        
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_health()
