#!/usr/bin/env python3
import sys
import os
import logging

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

print("🐛 Testing MongoDB Manager...")

try:
    from modules.mongodb_manager import MongoDBManager, PYMONGO_AVAILABLE
    print(f"PyMongo available: {PYMONGO_AVAILABLE}")

    print("Creating MongoDB Manager...")
    manager = MongoDBManager()
    print("✅ Manager created successfully!")
    print(f"MongoDB available: {manager.is_available()}")

except Exception as e:
    print(f"❌ Failed: {e}")
    import traceback
    traceback.print_exc()
