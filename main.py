#!/usr/bin/env python3
"""
Main entry point for the Goose Threat Detection System.
"""
import asyncio
import uvicorn
from loguru import logger
import sys
import os

# Add project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from api.main import app


def setup_logging():
    """Set up logging configuration."""
    logger.remove()  # Remove default handler
    
    # Add console handler with colors
    logger.add(
        sys.stdout,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
        level="INFO"
    )
    
    # Add file handler
    logger.add(
        "logs/goose-threat-detection.log",
        rotation="10 MB",
        retention="7 days",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}",
        level="DEBUG"
    )


async def check_dependencies():
    """Check if required dependencies are available."""
    
    logger.info("🔍 Checking system dependencies...")
    
    # Check if logs directory exists
    os.makedirs("logs", exist_ok=True)
    
    # Check Weaviate connection
    try:
        from database.weaviate_client import GooseWeaviateClient
        weaviate_client = GooseWeaviateClient()
        
        # Try to connect
        if await weaviate_client.initialize():
            logger.success("✅ Weaviate connection successful")
            weaviate_client.close()
        else:
            logger.warning("⚠️ Weaviate connection failed - vector search will be limited")
    except Exception as e:
        logger.warning(f"⚠️ Weaviate dependency issue: {str(e)}")
    
    # Check NLTK data
    try:
        import nltk
        try:
            nltk.data.find('tokenizers/punkt')
            logger.success("✅ NLTK data available")
        except LookupError:
            logger.info("📥 Downloading NLTK data...")
            nltk.download('punkt', quiet=True)
            logger.success("✅ NLTK data downloaded")
    except Exception as e:
        logger.warning(f"⚠️ NLTK dependency issue: {str(e)}")
    
    logger.success("🪿 Dependency check completed")


def main():
    """Main entry point."""
    
    # Setup logging
    setup_logging()
    
    logger.info("🪿 Starting Goose Threat Detection System...")
    logger.info("=" * 60)
    logger.info("🔐 Advanced Prompt Threat Detection")
    logger.info("🤖 Powered by Specialized Subagents")
    logger.info("🔍 Vector-based Similarity Search")
    logger.info("💡 AI-powered Improvement Suggestions")
    logger.info("=" * 60)
    
    # Check dependencies
    asyncio.run(check_dependencies())
    
    # Start the web server
    logger.info("🚀 Starting web server on http://localhost:8000")
    
    try:
        uvicorn.run(
            "api.main:app",
            host="0.0.0.0",
            port=8000,
            reload=False,  # Set to False for production
            log_level="info",
            access_log=True
        )
    except KeyboardInterrupt:
        logger.info("🛑 Shutting down gracefully...")
    except Exception as e:
        logger.error(f"💥 Server error: {str(e)}")
        sys.exit(1)


if __name__ == "__main__":
    main()
