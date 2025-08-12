#!/bin/bash

# 🪿 Goose Threat Detection System - Startup Script

echo "🪿 Goose Threat Detection System"
echo "==============================="

# Check if Docker is available
if command -v docker &> /dev/null; then
    echo "🐳 Docker detected!"
    echo ""
    echo "Choose your launch method:"
    echo "1) 🚀 Quick start (no vector DB)"
    echo "2) 🐳 Full Docker setup (with Weaviate)"
    echo "3) 🛠️  Local development mode"
    echo ""
    read -p "Enter choice (1-3): " choice
    
    case $choice in
        1)
            echo "🚀 Starting quick mode..."
            python3 main.py
            ;;
        2)
            echo "🐳 Starting full Docker setup..."
            echo "This will download and start Weaviate + Goose"
            docker-compose up --build
            ;;
        3)
            echo "🛠️ Starting development mode..."
            echo "Make sure you have Weaviate running separately if needed"
            python3 main.py
            ;;
        *)
            echo "❌ Invalid choice. Starting quick mode..."
            python3 main.py
            ;;
    esac
else
    echo "📦 Docker not found - starting in local mode"
    echo "Installing required packages..."
    
    # Install minimal dependencies
    pip3 install fastapi uvicorn pydantic loguru jinja2 aiofiles python-multipart
    
    echo "🚀 Starting Goose Threat Detection..."
    python3 main.py
fi
