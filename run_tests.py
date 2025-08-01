#!/usr/bin/env python3
"""
Test runner script for the Secure Backend API

This script runs all tests (unit and integration) and provides a summary report.
"""

import subprocess
import sys
import time
import requests
from pathlib import Path

def check_server_running():
    """Check if the server is running"""
    try:
        response = requests.get("http://localhost:12000/health", timeout=2)
        return response.status_code == 200
    except:
        return False

def run_command(command, description):
    """Run a command and return the result"""
    print(f"\n{'='*60}")
    print(f"Running: {description}")
    print(f"Command: {command}")
    print('='*60)
    
    try:
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            cwd=Path(__file__).parent
        )
        
        print(result.stdout)
        if result.stderr:
            print("STDERR:", result.stderr)
        
        return result.returncode == 0
    except Exception as e:
        print(f"Error running command: {e}")
        return False

def main():
    """Main test runner"""
    print("🚀 Secure Backend API Test Runner")
    print("=" * 60)
    
    # Check if server is running for integration tests
    server_running = check_server_running()
    if server_running:
        print("✅ Server is running - will run all tests")
    else:
        print("⚠️  Server is not running - will skip integration tests")
        print("   Start server with: python main.py")
    
    results = []
    
    # Run unit tests
    print("\n🧪 Running Unit Tests...")
    unit_success = run_command(
        "python -m pytest test_units.py -v --tb=short",
        "Unit Tests"
    )
    results.append(("Unit Tests", unit_success))
    
    # Run integration tests if server is running
    if server_running:
        print("\n🌐 Running Integration Tests...")
        integration_success = run_command(
            "python -m pytest test_integration.py -v --tb=short",
            "Integration Tests"
        )
        results.append(("Integration Tests", integration_success))
    else:
        print("\n⏭️  Skipping Integration Tests (server not running)")
        results.append(("Integration Tests", "SKIPPED"))
    
    # Run test coverage if available
    print("\n📊 Checking Test Coverage...")
    coverage_success = run_command(
        "python -m pytest test_units.py --cov=main --cov-report=term-missing",
        "Test Coverage Analysis"
    )
    results.append(("Test Coverage", coverage_success))
    
    # Print summary
    print("\n" + "="*60)
    print("📋 TEST SUMMARY")
    print("="*60)
    
    all_passed = True
    for test_type, success in results:
        if success == "SKIPPED":
            status = "⏭️  SKIPPED"
        elif success:
            status = "✅ PASSED"
        else:
            status = "❌ FAILED"
            all_passed = False
        
        print(f"{test_type:<20} {status}")
    
    print("="*60)
    
    if all_passed:
        print("🎉 All tests passed!")
        return 0
    else:
        print("💥 Some tests failed!")
        return 1

if __name__ == "__main__":
    sys.exit(main())