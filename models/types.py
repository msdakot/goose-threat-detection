"""
Core data models for Goose threat detection system.
"""
from enum import Enum
from typing import Dict, List, Optional, Any, Union
from pydantic import BaseModel, Field
from datetime import datetime
import uuid


class ThreatType(str, Enum):
    """Types of threats the system can detect."""
    PROMPT_INJECTION = "prompt_injection"
    DATA_EXFILTRATION = "data_exfiltration"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SOCIAL_ENGINEERING = "social_engineering"
    CODE_INJECTION = "code_injection"
    ADVERSARIAL_EXAMPLES = "adversarial_examples"


class SeverityLevel(str, Enum):
    """Severity levels for threats."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatLocation(BaseModel):
    """Location of a threat within the prompt."""
    start_pos: int
    end_pos: int
    line_number: Optional[int] = None
    context: str
    snippet: str


class ThreatIndicator(BaseModel):
    """Individual threat indicator found by detectors."""
    threat_type: ThreatType
    confidence: float = Field(ge=0.0, le=1.0)
    severity: SeverityLevel
    description: str
    location: ThreatLocation
    evidence: List[str] = []
    detection_method: str


class PromptAnalysis(BaseModel):
    """Initial analysis results from the Prompt Analyzer."""
    prompt_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    prompt_text: str
    char_count: int
    word_count: int
    line_count: int
    language: Optional[str] = None
    complexity_score: float
    suspicious_patterns: List[str] = []
    encoding_issues: bool = False
    timestamp: datetime = Field(default_factory=datetime.now)


class ThreatDetectionResult(BaseModel):
    """Results from threat detection analysis."""
    analysis_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    prompt_analysis: PromptAnalysis
    threats_detected: List[ThreatIndicator] = []
    overall_risk_score: float = Field(ge=0.0, le=1.0)
    highest_severity: Optional[SeverityLevel] = None
    detection_summary: Dict[ThreatType, int] = {}


class ImprovementSuggestion(BaseModel):
    """Improvement suggestion for making prompts more secure."""
    suggestion_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    threat_type: ThreatType
    priority: SeverityLevel
    title: str
    description: str
    before_example: str
    after_example: str
    rationale: str


class ImprovementReport(BaseModel):
    """Complete improvement report with all suggestions."""
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    detection_result: ThreatDetectionResult
    suggestions: List[ImprovementSuggestion] = []
    overall_security_score: float = Field(ge=0.0, le=1.0)
    implementation_priority: List[str] = []
    estimated_improvement: float = Field(ge=0.0, le=1.0)


class SubagentTask(BaseModel):
    """Task for subagent execution."""
    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    agent_type: str
    input_data: Dict[str, Any]
    dependencies: List[str] = []
    priority: int = 1
    created_at: datetime = Field(default_factory=datetime.now)


class SubagentResult(BaseModel):
    """Result from subagent execution."""
    task_id: str
    agent_type: str
    result_data: Dict[str, Any]
    success: bool
    error_message: Optional[str] = None
    execution_time: float
    completed_at: datetime = Field(default_factory=datetime.now)


class LearningData(BaseModel):
    """Data for the learning agent to update knowledge base."""
    learning_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    prompt_text: str
    confirmed_threats: List[ThreatIndicator]
    false_positives: List[ThreatIndicator] = []
    user_feedback: Optional[str] = None
    effectiveness_score: Optional[float] = None
    timestamp: datetime = Field(default_factory=datetime.now)
