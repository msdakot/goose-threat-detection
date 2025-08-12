"""
FastAPI web interface for Goose threat detection system.
"""
from fastapi import FastAPI, HTTPException, Request, Form
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from typing import Dict, Any, Optional, List
import asyncio
from datetime import datetime
from loguru import logger

from goose.core.subagent import GooseOrchestrator, GooseTaskChain
from agents.analyzers.prompt_analyzer import PromptAnalyzerAgent
from agents.detectors.threat_detector import ThreatDetectorAgent
from agents.mappers.location_mapper import LocationMapperAgent
from agents.improvers.improvement_suggester import ImprovementSuggesterAgent
from agents.learners.learning_agent import LearningAgent
from database.weaviate_client import GooseWeaviateClient
from models.types import ThreatDetectionResult, ImprovementReport


# Pydantic models for API
class PromptAnalysisRequest(BaseModel):
    prompt_text: str
    user_id: Optional[str] = None
    learn_from_result: bool = True


class AnalysisResponse(BaseModel):
    analysis_id: str
    prompt_analysis: Dict[str, Any]
    threat_detection: Dict[str, Any]
    location_mapping: Dict[str, Any]
    improvement_suggestions: Dict[str, Any]
    processing_time: float
    timestamp: str


class FeedbackRequest(BaseModel):
    analysis_id: str
    user_rating: int  # 1-5 scale
    confirmed_threats: List[Dict[str, Any]] = []
    false_positives: List[Dict[str, Any]] = []
    comments: Optional[str] = None
    suggestion_feedback: List[Dict[str, Any]] = []


# Initialize FastAPI app
app = FastAPI(
    title="🪿 Goose Threat Detection System",
    description="Advanced prompt threat detection and improvement system using specialized subagents",
    version="1.0.0"
)

# Global variables for the system
orchestrator: Optional[GooseOrchestrator] = None
weaviate_client: Optional[GooseWeaviateClient] = None
templates = Jinja2Templates(directory="frontend/templates")

# Mount static files
try:
    app.mount("/static", StaticFiles(directory="frontend/static"), name="static")
except Exception:
    logger.warning("Static files directory not found, creating basic setup")


@app.on_event("startup")
async def startup_event():
    """Initialize the Goose threat detection system on startup."""
    global orchestrator, weaviate_client
    
    logger.info("🪿 Starting Goose Threat Detection System...")
    
    try:
        # Initialize Weaviate client
        weaviate_client = GooseWeaviateClient()
        await weaviate_client.initialize()
        
        # Initialize orchestrator
        orchestrator = GooseOrchestrator()
        
        # Register all subagents
        prompt_analyzer = PromptAnalyzerAgent()
        threat_detector = ThreatDetectorAgent(weaviate_client)
        location_mapper = LocationMapperAgent()
        improvement_suggester = ImprovementSuggesterAgent()
        learning_agent = LearningAgent(weaviate_client)
        
        await orchestrator.register_subagent(prompt_analyzer)
        await orchestrator.register_subagent(threat_detector)
        await orchestrator.register_subagent(location_mapper)
        await orchestrator.register_subagent(improvement_suggester)
        await orchestrator.register_subagent(learning_agent)
        
        logger.info("🪿 Goose Threat Detection System initialized successfully!")
        
    except Exception as e:
        logger.error(f"Failed to initialize system: {str(e)}")
        raise


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown."""
    global orchestrator, weaviate_client
    
    logger.info("🪿 Shutting down Goose Threat Detection System...")
    
    if orchestrator:
        await orchestrator.shutdown()
    
    if weaviate_client:
        weaviate_client.close()


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Home page with prompt analysis interface."""
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_prompt(request: PromptAnalysisRequest):
    """Analyze a prompt for threats and provide improvement suggestions."""
    
    if not orchestrator:
        raise HTTPException(status_code=503, detail="System not initialized")
    
    start_time = datetime.now()
    
    try:
        # Create task chain for the complete analysis pipeline
        task_chain = GooseTaskChain(orchestrator)
        
        # 1. Prompt Analysis (no dependencies)
        prompt_task_id = await task_chain.add_task(
            agent_name="PromptAnalyzer",
            task_data={"prompt_text": request.prompt_text},
            priority=1
        ).orchestrator.submit_task(
            "PromptAnalyzer", 
            {"prompt_text": request.prompt_text}
        )
        
        # Execute the analysis pipeline
        
        # 1. Prompt Analysis
        _, prompt_task = await orchestrator.task_queue.get()
        prompt_result = await orchestrator.execute_task(prompt_task)
        
        if not prompt_result.success:
            raise HTTPException(status_code=500, detail=f"Prompt analysis failed: {prompt_result.error_message}")
        
        # 2. Threat Detection (depends on prompt analysis)
        threat_task_id = await orchestrator.submit_task(
            "ThreatDetector",
            {"analysis": prompt_result.result_data["analysis"]},
            priority=1
        )
        
        _, threat_task = await orchestrator.task_queue.get()
        threat_result = await orchestrator.execute_task(threat_task)
        
        if not threat_result.success:
            raise HTTPException(status_code=500, detail=f"Threat detection failed: {threat_result.error_message}")
        
        # 3. Location Mapping (depends on threat detection)
        location_task_id = await orchestrator.submit_task(
            "LocationMapper",
            {"detection_result": threat_result.result_data["detection_result"]},
            priority=1
        )
        
        _, location_task = await orchestrator.task_queue.get()
        location_result = await orchestrator.execute_task(location_task)
        
        if not location_result.success:
            raise HTTPException(status_code=500, detail=f"Location mapping failed: {location_result.error_message}")
        
        # 4. Improvement Suggestions (depends on location mapping)
        improvement_task_id = await orchestrator.submit_task(
            "ImprovementSuggester",
            {
                "location_map": location_result.result_data["location_map"],
                "detection_result": threat_result.result_data["detection_result"]
            },
            priority=1
        )
        
        _, improvement_task = await orchestrator.task_queue.get()
        improvement_result = await orchestrator.execute_task(improvement_task)
        
        if not improvement_result.success:
            raise HTTPException(status_code=500, detail=f"Improvement suggestions failed: {improvement_result.error_message}")
        
        # 5. Learning (optional, depends on all previous results)
        if request.learn_from_result:
            learning_task_id = await orchestrator.submit_task(
                "LearningAgent",
                {
                    "task_type": "learn_from_detection",
                    "detection_result": threat_result.result_data["detection_result"],
                    "user_feedback": None,
                    "verified_threats": True  # Assume verified for automatic learning
                },
                priority=2  # Lower priority
            )
            
            _, learning_task = await orchestrator.task_queue.get()
            learning_result = await orchestrator.execute_task(learning_task)
            
            if learning_result.success:
                logger.info(f"🪿 Learning completed: {learning_result.result_data}")
        
        # Calculate processing time
        processing_time = (datetime.now() - start_time).total_seconds()
        
        # Create response
        analysis_id = f"analysis_{int(start_time.timestamp())}"
        
        response = AnalysisResponse(
            analysis_id=analysis_id,
            prompt_analysis=prompt_result.result_data["analysis"],
            threat_detection=threat_result.result_data["detection_result"],
            location_mapping=location_result.result_data["location_map"],
            improvement_suggestions=improvement_result.result_data["improvement_report"],
            processing_time=processing_time,
            timestamp=start_time.isoformat()
        )
        
        logger.info(f"🪿 Analysis completed in {processing_time:.2f}s")
        return response
        
    except Exception as e:
        logger.error(f"Error during analysis: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/feedback")
async def submit_feedback(feedback: FeedbackRequest):
    """Submit user feedback to improve the system."""
    
    if not orchestrator:
        raise HTTPException(status_code=503, detail="System not initialized")
    
    try:
        # Submit learning task with user feedback
        learning_task_id = await orchestrator.submit_task(
            "LearningAgent",
            {
                "task_type": "process_feedback",
                "feedback": {
                    "prompt_text": "",  # Would need to store this with analysis_id
                    "rating": feedback.user_rating,
                    "confirmed_threats": feedback.confirmed_threats,
                    "false_positives": feedback.false_positives,
                    "comments": feedback.comments
                }
            }
        )
        
        # Execute learning task
        _, learning_task = await orchestrator.task_queue.get()
        learning_result = await orchestrator.execute_task(learning_task)
        
        if learning_result.success:
            return {
                "status": "success",
                "message": "Feedback processed successfully",
                "learning_result": learning_result.result_data
            }
        else:
            return {
                "status": "error",
                "message": f"Failed to process feedback: {learning_result.error_message}"
            }
            
    except Exception as e:
        logger.error(f"Error processing feedback: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/stats")
async def get_system_stats():
    """Get system statistics and health information."""
    
    if not orchestrator:
        raise HTTPException(status_code=503, detail="System not initialized")
    
    try:
        # Get agent status
        agent_status = await orchestrator.get_agent_status()
        
        # Get learning statistics
        learning_agent = orchestrator.subagents.get("LearningAgent")
        learning_stats = {}
        
        if learning_agent:
            learning_stats = await learning_agent.get_learning_statistics()
        
        # Get Weaviate statistics
        weaviate_stats = {}
        if weaviate_client:
            weaviate_stats = await weaviate_client.get_threat_statistics()
        
        return {
            "system_status": "healthy",
            "agent_status": agent_status,
            "learning_statistics": learning_stats,
            "knowledge_base_statistics": weaviate_stats,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error getting system stats: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/health")
async def health_check():
    """Simple health check endpoint."""
    
    if not orchestrator or not weaviate_client:
        raise HTTPException(status_code=503, detail="System not fully initialized")
    
    return {
        "status": "healthy",
        "system": "Goose Threat Detection",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    }


# Form-based endpoint for web interface
@app.post("/analyze-form")
async def analyze_prompt_form(request: Request, prompt_text: str = Form(...)):
    """Form-based prompt analysis for web interface."""
    
    try:
        # Convert form data to API request
        analysis_request = PromptAnalysisRequest(prompt_text=prompt_text)
        
        # Call the main analysis function
        result = await analyze_prompt(analysis_request)
        
        # Return HTML response with results
        return templates.TemplateResponse("results.html", {
            "request": request,
            "result": result,
            "prompt_text": prompt_text
        })
        
    except Exception as e:
        logger.error(f"Error in form analysis: {str(e)}")
        return templates.TemplateResponse("error.html", {
            "request": request,
            "error": str(e)
        })


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
