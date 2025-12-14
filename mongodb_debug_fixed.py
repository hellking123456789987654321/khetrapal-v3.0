#!/usr/bin/env python3
"""
Khetrapal v3.2 - MongoDB Debug Script (Fixed Version)
Tests MongoDB connectivity and manager functionality
"""

import sys
import os
import socket

print("🚀 Starting MongoDB Debug Script...")

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))
print("✅ Backend path added to sys.path")


def check_mongodb_service():
    """Check if MongoDB is running"""
    print("🔍 Checking MongoDB service...")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)  # 1 second timeout
        sock.setblocking(False)
        result = sock.connect_ex(('127.0.0.1', 27017))
        sock.close()
        
        # For non-blocking sockets on Windows:
        # 0 = connected, 10056 = already connected, anything else = failed
        if result == 0:
            print("✅ MongoDB is running on localhost:27017")
            return True
        else:
            print(f"❌ MongoDB is NOT running on localhost:27017 (error: {result})")
            return False
    except OSError as e:
        print(f"❌ Error checking MongoDB: {e}")
        return False


def check_pymongo():
    """Check PyMongo installation"""
    print("\n📦 Checking PyMongo installation...")
    try:
        import pymongo
        print(f"✅ PyMongo installed: v{pymongo.version}")
        return True
    except ImportError:
        print("❌ PyMongo not installed")
        return False


def test_import():
    """Test MongoDB Manager import"""
    print("\n📥 Testing module import...")
    try:
        from modules.mongodb_manager import PYMONGO_AVAILABLE
        print("✅ MongoDB Manager imported successfully")
        print(f"   PyMongo available: {PYMONGO_AVAILABLE}")
        return True
    except ImportError as e:
        print(f"❌ Import failed: {e}")
        return False


def test_manager_creation(mongodb_running):
    """Test MongoDB Manager creation"""
    print("\n🔧 Testing MongoDB Manager creation...")
    try:
        from modules.mongodb_manager import MongoDBManager

        print("   Creating MongoDB Manager instance...")
        manager = MongoDBManager()
        
        if manager.is_available():
            print("✅ Manager created with MongoDB connection")
        else:
            print("✅ Manager created in offline mode (MongoDB not available)")
        
        print(f"   MongoDB available: {manager.is_available()}")
        return True
        
    except Exception as e:
        print(f"❌ Manager creation failed: {type(e).__name__}: {e}")
        return False


def main():
    """Main debug function"""
    print("\n🐛 KHETRAPAL v3.2 - MONGODB DEBUG")
    print("=" * 50)

    # Run all checks
    mongodb_running = check_mongodb_service()
    pymongo_ok = check_pymongo()
    import_ok = test_import()
    creation_ok = test_manager_creation(mongodb_running)

    # Summary
    print("\n📊 DEBUG SUMMARY:")
    print(f"MongoDB Running: {'✅' if mongodb_running else '❌'}")
    print(f"PyMongo Installed: {'✅' if pymongo_ok else '❌'}")
    print(f"Import Working: {'✅' if import_ok else '❌'}")
    print(f"Manager Creation: {'✅' if creation_ok else '❌'}")

    # Overall status
    print(f"\n🎯 OVERALL STATUS:")
    if pymongo_ok and import_ok and creation_ok:
        print("✅ All systems operational!")
        if mongodb_running:
            print("   Running with full MongoDB functionality")
        else:
            print("   Running in offline mode (no external database)")
        success = True
    else:
        print("⚠️  Some issues detected")
        success = False

    # Recommendations
    print("\n💡 RECOMMENDATIONS:")
    if not mongodb_running:
        print("• MongoDB is not running (offline mode is OK)")
        print("• For full functionality, install and start MongoDB:")
        print("  - Download from: https://www.mongodb.com/try/download/community")
        print("  - Install MongoDB Community Server")
        print("  - Start service: net start MongoDB")
    if not pymongo_ok:
        print("• Install PyMongo: pip install pymongo")
    if not import_ok:
        print("• Check backend module path and file permissions")
    if not creation_ok:
        print("• Check MongoDB Manager implementation")

    print("\n🏁 Debug complete!")
    return success


if __name__ == "__main__":
    try:
        print("🚀 Starting debug script execution...")
        result = main()
        print(f"\n✨ Script completed: {'SUCCESS' if result else 'ISSUES FOUND'}")
    except Exception as e:
        print(f"\n❌ Script failed with error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        print("🔚 Debug script finished.")
