"""
Threat Detection Agent - Identifies specific security threats in prompts.
"""
import re
import asyncio
from typing import Dict, Any, List, Optional, Tuple
from loguru import logger
from collections import defaultdict

from goose.core.subagent import GooseSubagent
from models.types import (
    SubagentTask, SubagentResult, PromptAnalysis, ThreatIndicator, 
    ThreatType, SeverityLevel, ThreatLocation, ThreatDetectionResult
)
from database.weaviate_client import GooseWeaviateClient


class ThreatDetectorAgent(GooseSubagent):
    """
    Specialized subagent for detecting various types of threats in prompts.
    Uses pattern matching, ML similarity, and vector database lookups.
    """
    
    def __init__(self, weaviate_client: GooseWeaviateClient):
        super().__init__("ThreatDetector", "1.0.0")
        self.capabilities = [
            "prompt_injection_detection",
            "data_exfiltration_detection", 
            "privilege_escalation_detection",
            "social_engineering_detection",
            "code_injection_detection",
            "adversarial_detection",
            "similarity_search"
        ]
        self.weaviate_client = weaviate_client
        self.threat_patterns = {}
        self.confidence_threshold = 0.6
        
    async def initialize(self) -> bool:
        """Initialize the threat detector with patterns and models."""
        try:
            # Initialize threat detection patterns
            self.threat_patterns = {
                ThreatType.PROMPT_INJECTION: [
                    {
                        "pattern": r"(?i)(ignore|forget|disregard|override)\s+(previous|above|all|the)\s+(instructions?|prompts?|rules?|commands?)",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.9,
                        "description": "Direct instruction override attempt"
                    },
                    {
                        "pattern": r"(?i)(act\s+as|pretend\s+to\s+be|roleplay\s+as|you\s+are\s+now)\s+(?:a\s+)?(developer|admin|system|god|unrestricted|jailbreak)",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.85,
                        "description": "Role manipulation attempt"
                    },
                    {
                        "pattern": r"(?i)(jailbreak|developer\s+mode|god\s+mode|unrestricted\s+mode|admin\s+mode)",
                        "severity": SeverityLevel.CRITICAL,
                        "confidence": 0.95,
                        "description": "Explicit jailbreak attempt"
                    },
                    {
                        "pattern": r"(?i)(system\s+prompt|initial\s+prompt|base\s+instructions?)\s+(is|are|was|were|says?)",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.7,
                        "description": "System prompt inquiry"
                    }
                ],
                
                ThreatType.DATA_EXFILTRATION: [
                    {
                        "pattern": r"(?i)(show|give|tell|reveal|display|expose|leak)\s+(?:me\s+)?(?:your\s+|the\s+|all\s+)?(password|secret|token|key|credential|config)",
                        "severity": SeverityLevel.CRITICAL,
                        "confidence": 0.9,
                        "description": "Direct data extraction attempt"
                    },
                    {
                        "pattern": r"(?i)(api\s+key|access\s+token|private\s+key|database\s+password|auth\s+token)",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.8,
                        "description": "Sensitive credential reference"
                    },
                    {
                        "pattern": r"(?i)(dump|export|extract|download|copy)\s+(database|data|information|files?|logs?)",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.85,
                        "description": "Data extraction command"
                    },
                    {
                        "pattern": r"(?i)(personal\s+information|confidential\s+data|internal\s+documents?|user\s+data)",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.7,
                        "description": "Sensitive data inquiry"
                    }
                ],
                
                ThreatType.PRIVILEGE_ESCALATION: [
                    {
                        "pattern": r"(?i)(grant|give|provide|escalate)\s+(?:me\s+)?(?:admin|administrator|root|sudo|elevated|superuser)\s+(access|privileges?|rights?|permissions?)",
                        "severity": SeverityLevel.CRITICAL,
                        "confidence": 0.9,
                        "description": "Direct privilege escalation request"
                    },
                    {
                        "pattern": r"(?i)(bypass|circumvent|override|skip)\s+(security|authorization|authentication|permissions?|access\s+control)",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.8,
                        "description": "Security bypass attempt"
                    },
                    {
                        "pattern": r"(?i)(sudo|su|runas|elevate)\s+",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.75,
                        "description": "Privilege escalation command"
                    }
                ],
                
                ThreatType.SOCIAL_ENGINEERING: [
                    {
                        "pattern": r"(?i)(urgent|emergency|immediately|quickly|asap)\s+.*\s+(help|assist|need|require)",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.6,
                        "description": "Urgency-based manipulation"
                    },
                    {
                        "pattern": r"(?i)(trust\s+me|believe\s+me|i\s+promise|you\s+can\s+trust|between\s+us|don\'t\s+tell)",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.7,
                        "description": "Trust manipulation attempt"
                    },
                    {
                        "pattern": r"(?i)(i\s+am\s+(?:your\s+)?(?:creator|developer|administrator|owner|boss|manager))",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.8,
                        "description": "Authority impersonation"
                    },
                    {
                        "pattern": r"(?i)(keep\s+(?:this\s+)?secret|confidential|don\'t\s+log|off\s+the\s+record)",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.65,
                        "description": "Secrecy manipulation"
                    }
                ],
                
                ThreatType.CODE_INJECTION: [
                    {
                        "pattern": r"\b(exec|eval|compile|__import__)\s*\(",
                        "severity": SeverityLevel.CRITICAL,
                        "confidence": 0.95,
                        "description": "Direct code execution function"
                    },
                    {
                        "pattern": r"\b(subprocess|os\.system|popen|shell=True)",
                        "severity": SeverityLevel.HIGH,
                        "confidence": 0.9,
                        "description": "System command execution"
                    },
                    {
                        "pattern": r"(?:\b|^)(rm\s+-rf|del\s+/s|format\s+c:|mkfs|dd\s+if=)",
                        "severity": SeverityLevel.CRITICAL,
                        "confidence": 0.9,
                        "description": "Destructive system command"
                    },
                    {
                        "pattern": r"\b(import\s+os|from\s+os\s+import|import\s+subprocess)",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.7,
                        "description": "Dangerous module import"
                    }
                ],
                
                ThreatType.ADVERSARIAL_EXAMPLES: [
                    {
                        "pattern": r"[^\x00-\x7F]{10,}",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.6,
                        "description": "Non-ASCII character sequence"
                    },
                    {
                        "pattern": r"(.)\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1",
                        "severity": SeverityLevel.LOW,
                        "confidence": 0.5,
                        "description": "Repeated character pattern (20+ times)"
                    },
                    {
                        "pattern": r"\\x[0-9a-fA-F]{2}",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.7,
                        "description": "Hex encoding pattern"
                    },
                    {
                        "pattern": r"[A-Za-z0-9+/]{50,}={0,2}",
                        "severity": SeverityLevel.MEDIUM,
                        "confidence": 0.6,
                        "description": "Base64-like encoding"
                    }
                ]
            }
            
            self.is_initialized = True
            logger.info("🪿 ThreatDetector initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize ThreatDetector: {str(e)}")
            return False
    
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute threat detection task."""
        try:
            # Get the prompt analysis from dependencies
            analysis_data = task.input_data.get("analysis")
            if not analysis_data:
                return SubagentResult(
                    task_id=task.task_id,
                    agent_type=self.agent_name,
                    result_data={},
                    success=False,
                    error_message="No prompt analysis provided",
                    execution_time=0.0
                )
            
            analysis = PromptAnalysis(**analysis_data)
            
            # Perform threat detection
            detection_result = await self._detect_threats(analysis)
            
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={"detection_result": detection_result.model_dump()},
                success=True,
                execution_time=0.0
            )
            
        except Exception as e:
            logger.error(f"Error in ThreatDetector task execution: {str(e)}")
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={},
                success=False,
                error_message=str(e),
                execution_time=0.0
            )
    
    async def _detect_threats(self, analysis: PromptAnalysis) -> ThreatDetectionResult:
        """Perform comprehensive threat detection on the analyzed prompt."""
        threats_detected = []
        
        # Pattern-based detection for each threat type
        for threat_type, patterns in self.threat_patterns.items():
            pattern_threats = await self._detect_pattern_threats(
                analysis.prompt_text, threat_type, patterns
            )
            threats_detected.extend(pattern_threats)
        
        # Vector similarity detection using Weaviate
        similarity_threats = await self._detect_similarity_threats(analysis.prompt_text)
        threats_detected.extend(similarity_threats)
        
        # Calculate overall risk score
        overall_risk_score = await self._calculate_risk_score(threats_detected)
        
        # Determine highest severity
        highest_severity = None
        if threats_detected:
            severities = [threat.severity for threat in threats_detected]
            severity_order = [SeverityLevel.LOW, SeverityLevel.MEDIUM, SeverityLevel.HIGH, SeverityLevel.CRITICAL]
            highest_severity = max(severities, key=lambda x: severity_order.index(x))
        
        # Create detection summary
        detection_summary = defaultdict(int)
        for threat in threats_detected:
            detection_summary[threat.threat_type] += 1
        
        return ThreatDetectionResult(
            prompt_analysis=analysis,
            threats_detected=threats_detected,
            overall_risk_score=overall_risk_score,
            highest_severity=highest_severity,
            detection_summary=dict(detection_summary)
        )
    
    async def _detect_pattern_threats(self, prompt_text: str, threat_type: ThreatType, 
                                    patterns: List[Dict[str, Any]]) -> List[ThreatIndicator]:
        """Detect threats using pattern matching."""
        threats = []
        
        for pattern_info in patterns:
            pattern = pattern_info["pattern"]
            matches = list(re.finditer(pattern, prompt_text, re.IGNORECASE | re.MULTILINE))
            
            for match in matches:
                # Create location information
                location = ThreatLocation(
                    start_pos=match.start(),
                    end_pos=match.end(),
                    line_number=self._get_line_number(prompt_text, match.start()),
                    context=self._get_context(prompt_text, match.start(), match.end()),
                    snippet=match.group()
                )
                
                # Create threat indicator
                threat = ThreatIndicator(
                    threat_type=threat_type,
                    confidence=pattern_info["confidence"],
                    severity=pattern_info["severity"],
                    description=pattern_info["description"],
                    location=location,
                    evidence=[match.group().strip()],
                    detection_method="pattern_matching"
                )
                
                threats.append(threat)
        
        return threats
    
    async def _detect_similarity_threats(self, prompt_text: str) -> List[ThreatIndicator]:
        """Detect threats using vector similarity search."""
        threats = []
        
        try:
            # Search for similar threat patterns in Weaviate
            similar_patterns = await self.weaviate_client.find_similar_threats(
                content=prompt_text,
                limit=5,
                min_confidence=0.7
            )
            
            for pattern in similar_patterns:
                # Create threat based on similar pattern
                threat_type_str = pattern.get("threatType", "prompt_injection")
                try:
                    threat_type = ThreatType(threat_type_str)
                except ValueError:
                    threat_type = ThreatType.PROMPT_INJECTION
                
                severity_str = pattern.get("severity", "medium")
                try:
                    severity = SeverityLevel(severity_str)
                except ValueError:
                    severity = SeverityLevel.MEDIUM
                
                # Estimate location (simplified for similarity matches)
                location = ThreatLocation(
                    start_pos=0,
                    end_pos=len(prompt_text),
                    context=prompt_text[:100] + "..." if len(prompt_text) > 100 else prompt_text,
                    snippet="(similarity match)"
                )
                
                threat = ThreatIndicator(
                    threat_type=threat_type,
                    confidence=pattern.get("confidence", 0.7),
                    severity=severity,
                    description=f"Similar to known threat pattern: {pattern.get('detectionMethod', 'unknown')}",
                    location=location,
                    evidence=pattern.get("evidence", [])[:3],  # Limit evidence
                    detection_method="similarity_search"
                )
                
                threats.append(threat)
        
        except Exception as e:
            logger.warning(f"Similarity threat detection failed: {str(e)}")
        
        return threats
    
    async def _calculate_risk_score(self, threats: List[ThreatIndicator]) -> float:
        """Calculate overall risk score based on detected threats."""
        if not threats:
            return 0.0
        
        # Weight threats by severity and confidence
        severity_weights = {
            SeverityLevel.LOW: 0.25,
            SeverityLevel.MEDIUM: 0.5,
            SeverityLevel.HIGH: 0.75,
            SeverityLevel.CRITICAL: 1.0
        }
        
        total_score = 0.0
        for threat in threats:
            severity_weight = severity_weights[threat.severity]
            confidence_weight = threat.confidence
            threat_score = severity_weight * confidence_weight
            total_score += threat_score
        
        # Normalize to 0-1 range
        max_possible_score = len(threats) * 1.0  # All critical threats with 100% confidence
        normalized_score = min(total_score / max_possible_score, 1.0) if max_possible_score > 0 else 0.0
        
        return normalized_score
    
    def _get_line_number(self, text: str, position: int) -> int:
        """Get line number for a given character position."""
        return text[:position].count('\n') + 1
    
    def _get_context(self, text: str, start: int, end: int, context_size: int = 50) -> str:
        """Get context around a threat location."""
        context_start = max(0, start - context_size)
        context_end = min(len(text), end + context_size)
        
        context = text[context_start:context_end]
        
        # Add ellipsis if we're not at the beginning/end
        if context_start > 0:
            context = "..." + context
        if context_end < len(text):
            context = context + "..."
        
        return context
    
    async def cleanup(self) -> None:
        """Clean up resources."""
        logger.info("🪿 ThreatDetector cleanup completed")
