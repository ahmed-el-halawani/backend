#!/usr/bin/env python3
"""
Startup script for the Backend API server
"""
import uvicorn
import os

if __name__ == "__main__":
    # Check if .env file exists
    if not os.path.exists(".env"):
        print("Error: .env file not found!")
        print("Please create a .env file with the required configuration.")
        exit(1)
    
    print("Starting Backend API server...")
    print("Server will be available at:")
    print("- Local: http://localhost:12000")
    print("- Health check: http://localhost:12000/health")
    print("- API docs: http://localhost:12000/docs")
    print("\nPress Ctrl+C to stop the server")
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=12000,
        reload=True,
        access_log=True,
        log_level="info"
    )