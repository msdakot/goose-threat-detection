#!/usr/bin/env python3
"""
Setup script for Goose Threat Detection System.
"""
import os
import sys
import subprocess
import asyncio
from pathlib import Path


def run_command(command, description):
    """Run a command and return success status."""
    print(f"🔄 {description}...")
    try:
        result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
        print(f"✅ {description} completed")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ {description} failed: {e.stderr}")
        return False


def check_python_version():
    """Check if Python version is sufficient."""
    if sys.version_info < (3, 11):
        print("❌ Python 3.11 or higher is required")
        print(f"Current version: {sys.version}")
        return False
    
    print(f"✅ Python version: {sys.version.split()[0]}")
    return True


def check_docker():
    """Check if Docker is available."""
    return run_command("docker --version", "Checking Docker")


def setup_directories():
    """Create necessary directories."""
    directories = ["logs", "data", "frontend/static/css", "frontend/static/js"]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(f"✅ Created directory: {directory}")
    
    return True


def install_python_dependencies():
    """Install Python dependencies."""
    commands = [
        ("pip install --upgrade pip", "Upgrading pip"),
        ("pip install -r requirements.txt", "Installing Python dependencies")
    ]
    
    for command, description in commands:
        if not run_command(command, description):
            return False
    
    return True


def download_nltk_data():
    """Download required NLTK data."""
    print("🔄 Downloading NLTK data...")
    try:
        import nltk
        nltk.download('punkt', quiet=True)
        print("✅ NLTK data downloaded")
        return True
    except Exception as e:
        print(f"❌ Failed to download NLTK data: {e}")
        return False


def start_weaviate():
    """Start Weaviate using Docker."""
    print("🔄 Starting Weaviate vector database...")
    
    # Check if Weaviate is already running
    result = subprocess.run("curl -s http://localhost:8080/v1/meta", shell=True, capture_output=True)
    if result.returncode == 0:
        print("✅ Weaviate is already running")
        return True
    
    # Start Weaviate container
    weaviate_command = """
    docker run -d \
      --name goose-weaviate \
      -p 8080:8080 \
      -e QUERY_DEFAULTS_LIMIT=25 \
      -e AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true \
      -e PERSISTENCE_DATA_PATH='/var/lib/weaviate' \
      -e DEFAULT_VECTORIZER_MODULE='none' \
      -e ENABLE_MODULES='text2vec-transformers' \
      --restart unless-stopped \
      semitechnologies/weaviate:1.21.3
    """
    
    if run_command(weaviate_command.strip(), "Starting Weaviate container"):
        # Wait for Weaviate to be ready
        import time
        for i in range(30):  # Wait up to 30 seconds
            result = subprocess.run("curl -s http://localhost:8080/v1/meta", shell=True, capture_output=True)
            if result.returncode == 0:
                print("✅ Weaviate is ready")
                return True
            time.sleep(1)
        
        print("⚠️ Weaviate started but may not be fully ready yet")
        return True
    
    return False


def run_basic_tests():
    """Run basic tests to verify setup."""
    print("🔄 Running basic tests...")
    
    try:
        # Test imports
        from models.types import ThreatType, SeverityLevel
        from goose.core.subagent import GooseOrchestrator
        print("✅ Core imports successful")
        
        # Test basic functionality
        orchestrator = GooseOrchestrator()
        print("✅ Orchestrator creation successful")
        
        return True
    except Exception as e:
        print(f"❌ Basic tests failed: {e}")
        return False


def main():
    """Main setup function."""
    print("🪿 Goose Threat Detection System Setup")
    print("=" * 50)
    
    setup_steps = [
        ("Python version check", check_python_version),
        ("Directory setup", setup_directories),
        ("Python dependencies", install_python_dependencies),
        ("NLTK data download", download_nltk_data),
        ("Basic tests", run_basic_tests),
    ]
    
    # Check Docker availability
    docker_available = check_docker()
    if docker_available:
        setup_steps.insert(-1, ("Weaviate startup", start_weaviate))
    else:
        print("⚠️ Docker not available - Weaviate will need to be started manually")
    
    # Run setup steps
    failed_steps = []
    for step_name, step_function in setup_steps:
        print(f"\n📋 {step_name}")
        if not step_function():
            failed_steps.append(step_name)
    
    # Summary
    print("\n" + "=" * 50)
    if failed_steps:
        print("⚠️ Setup completed with some issues:")
        for step in failed_steps:
            print(f"   ❌ {step}")
        print("\nPlease resolve the issues above before running the system.")
    else:
        print("🎉 Setup completed successfully!")
        print("\nNext steps:")
        print("1. Run the system: python main.py")
        print("2. Open your browser: http://localhost:8000")
        print("3. Try analyzing some prompts!")
    
    if not docker_available:
        print("\n📝 Manual Weaviate setup:")
        print("   Docker is not available. To enable vector search:")
        print("   1. Install Docker")
        print("   2. Run the Weaviate container (see README.md)")
        print("   3. Restart the Goose system")
    
    print("\nFor detailed documentation, see README.md")


if __name__ == "__main__":
    main()
