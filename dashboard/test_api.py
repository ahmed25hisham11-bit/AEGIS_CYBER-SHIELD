#!/usr/bin/env python3
"""
Simple script to test the API endpoints and view the data
Run this after starting the Flask server (python app.py)
"""

import requests
import json

BASE_URL = "http://localhost:5000/api"

def test_endpoint(entity):
    """Test GET endpoint for an entity"""
    url = f"{BASE_URL}/{entity}"
    try:
        response = requests.get(url)
        response.raise_for_status()
        data = response.json()
        print(f"\n{'='*60}")
        print(f"{entity.upper()} - Found {len(data)} items")
        print(f"{'='*60}")
        if data:
            print(json.dumps(data[0], indent=2))
            if len(data) > 1:
                print(f"\n... and {len(data) - 1} more items")
        else:
            print("No data found")
    except requests.exceptions.ConnectionError:
        print(f"❌ Error: Could not connect to {BASE_URL}")
        print("   Make sure the Flask server is running (python app.py)")
    except Exception as e:
        print(f"❌ Error testing {entity}: {e}")

if __name__ == "__main__":
    print("Testing AEGIS-cybershield Platform API")
    print("=" * 60)
    
    entities = ['networks', 'logs', 'process', 'events']
    
    for entity in entities:
        test_endpoint(entity)
    
    print(f"\n{'='*60}")
    print("✅ API Test Complete!")
    print(f"{'='*60}")
    print("\nTo view the dashboard, open: http://localhost:5000")
