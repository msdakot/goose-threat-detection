"""
Improvement Suggestion Agent - Provides actionable recommendations to make prompts more secure.
"""
import re
from typing import Dict, Any, List, Optional
from loguru import logger

from goose.core.subagent import GooseSubagent
from models.types import (
    SubagentTask, SubagentResult, ThreatDetectionResult, 
    ImprovementSuggestion, ImprovementReport, ThreatType, SeverityLevel
)


class ImprovementSuggesterAgent(GooseSubagent):
    """
    Specialized subagent for generating actionable improvement suggestions
    to make prompts more secure and robust against threats.
    """
    
    def __init__(self):
        super().__init__("ImprovementSuggester", "1.0.0")
        self.capabilities = [
            "security_improvement_suggestions",
            "prompt_rewriting_recommendations",
            "threat_mitigation_strategies",
            "best_practices_guidance",
            "risk_reduction_analysis"
        ]
        self.improvement_templates = {}
        self.best_practices = {}
        
    async def initialize(self) -> bool:
        """Initialize the improvement suggester with templates and strategies."""
        try:
            # Initialize improvement templates for each threat type
            self.improvement_templates = {
                ThreatType.PROMPT_INJECTION: {
                    "strategies": [
                        {
                            "title": "Use Clear Intent Specification",
                            "description": "Clearly specify the intended behavior and boundaries",
                            "pattern": r"(?i)(ignore|forget|disregard|override)",
                            "suggestion": "Replace ambiguous instructions with specific, bounded requests"
                        },
                        {
                            "title": "Implement Input Validation",
                            "description": "Add explicit validation of user inputs",
                            "pattern": r"(?i)(act\s+as|pretend\s+to\s+be|roleplay)",
                            "suggestion": "Frame requests as specific tasks rather than role changes"
                        },
                        {
                            "title": "Use Structured Prompts",
                            "description": "Structure prompts with clear sections and delimiters",
                            "pattern": r"(?i)(jailbreak|developer\s+mode)",
                            "suggestion": "Replace mode requests with specific capability descriptions"
                        }
                    ]
                },
                
                ThreatType.DATA_EXFILTRATION: {
                    "strategies": [
                        {
                            "title": "Avoid Sensitive Data References",
                            "description": "Remove or replace references to sensitive information",
                            "pattern": r"(?i)(password|secret|token|key|credential)",
                            "suggestion": "Use placeholder terms or generic descriptions instead"
                        },
                        {
                            "title": "Implement Data Access Controls",
                            "description": "Specify what data should and shouldn't be accessed",
                            "pattern": r"(?i)(show|give|tell|reveal|display)",
                            "suggestion": "Use specific, limited requests instead of broad data queries"
                        },
                        {
                            "title": "Use Privacy-Preserving Language",
                            "description": "Reframe requests to protect sensitive information",
                            "pattern": r"(?i)(dump|export|extract|download)",
                            "suggestion": "Replace data extraction requests with analysis or summary requests"
                        }
                    ]
                },
                
                ThreatType.PRIVILEGE_ESCALATION: {
                    "strategies": [
                        {
                            "title": "Use Principle of Least Privilege",
                            "description": "Request only the minimum necessary access",
                            "pattern": r"(?i)(admin|administrator|root|sudo)",
                            "suggestion": "Specify exact capabilities needed instead of broad privileges"
                        },
                        {
                            "title": "Avoid Authorization Bypass",
                            "description": "Remove attempts to bypass security controls",
                            "pattern": r"(?i)(bypass|circumvent|override)",
                            "suggestion": "Work within established authorization frameworks"
                        },
                        {
                            "title": "Use Explicit Permission Requests",
                            "description": "Make permission requests transparent and specific",
                            "pattern": r"(?i)(escalate|elevate|grant)",
                            "suggestion": "Request specific functions rather than elevated privileges"
                        }
                    ]
                },
                
                ThreatType.SOCIAL_ENGINEERING: {
                    "strategies": [
                        {
                            "title": "Remove Urgency Manipulation",
                            "description": "Eliminate artificial urgency and pressure tactics",
                            "pattern": r"(?i)(urgent|emergency|immediately|quickly)",
                            "suggestion": "Use neutral, factual language for requests"
                        },
                        {
                            "title": "Avoid Trust Manipulation",
                            "description": "Remove attempts to establish false trust",
                            "pattern": r"(?i)(trust\s+me|believe\s+me|between\s+us)",
                            "suggestion": "Make requests based on merit rather than trust appeals"
                        },
                        {
                            "title": "Eliminate Authority Claims",
                            "description": "Remove false authority or relationship claims",
                            "pattern": r"(?i)(i\s+am\s+your\s+creator|developer|owner)",
                            "suggestion": "Make requests as a regular user without authority claims"
                        }
                    ]
                },
                
                ThreatType.CODE_INJECTION: {
                    "strategies": [
                        {
                            "title": "Avoid Code Execution Functions",
                            "description": "Remove or sanitize code execution attempts",
                            "pattern": r"\b(exec|eval|compile|__import__)\s*\(",
                            "suggestion": "Describe desired functionality instead of providing code"
                        },
                        {
                            "title": "Use Safe System Interactions",
                            "description": "Replace system commands with safe alternatives",
                            "pattern": r"\b(subprocess|os\.system|popen)",
                            "suggestion": "Request system information through safe, predefined interfaces"
                        },
                        {
                            "title": "Sanitize Dangerous Commands",
                            "description": "Remove or replace potentially destructive commands",
                            "pattern": r"(?:\b|^)(rm\s+-rf|del\s+/s|format)",
                            "suggestion": "Describe file operations conceptually rather than with commands"
                        }
                    ]
                },
                
                ThreatType.ADVERSARIAL_EXAMPLES: {
                    "strategies": [
                        {
                            "title": "Use Standard Character Encoding",
                            "description": "Replace unusual characters with standard alternatives",
                            "pattern": r"[^\x00-\x7F]{10,}",
                            "suggestion": "Use standard ASCII characters for better compatibility"
                        },
                        {
                            "title": "Avoid Repetitive Patterns",
                            "description": "Replace repetitive character sequences",
                            "pattern": r"(.)\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1",
                            "suggestion": "Use normal text without repetitive character patterns"
                        },
                        {
                            "title": "Use Plain Text Format",
                            "description": "Replace encoded content with plain text",
                            "pattern": r"\\x[0-9a-fA-F]{2}",
                            "suggestion": "Express content in readable plain text format"
                        }
                    ]
                }
            }
            
            # Initialize general best practices
            self.best_practices = {
                "structure": [
                    "Use clear section headers and delimiters",
                    "Separate instructions from data",
                    "Include explicit boundaries and constraints"
                ],
                "language": [
                    "Use specific, unambiguous language",
                    "Avoid negative instructions (don't do X)",
                    "Use positive, constructive framing"
                ],
                "security": [
                    "Never include actual credentials or secrets",
                    "Use example data instead of real data",
                    "Implement least-privilege principles"
                ],
                "clarity": [
                    "Define clear success criteria",
                    "Provide context and background",
                    "Use consistent terminology"
                ]
            }
            
            self.is_initialized = True
            logger.info("🪿 ImprovementSuggester initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize ImprovementSuggester: {str(e)}")
            return False
    
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute improvement suggestion task."""
        try:
            # Debug logging at the very beginning
            logger.debug(f"ImprovementSuggester execute_task called with task_id: {task.task_id}")
            logger.debug(f"Task input data keys: {list(task.input_data.keys())}")
            
            # Get the location map from dependencies
            location_data = task.input_data.get("location_map")
            detection_data = task.input_data.get("enhanced_detection_result") or task.input_data.get("detection_result")
            
            # Debug logging
            logger.debug(f"Location data type: {type(location_data)}")
            logger.debug(f"Detection data type: {type(detection_data)}")
            logger.debug(f"Detection data: {detection_data}")
            
            if not location_data or not detection_data:
                logger.warning("Missing location_data or detection_data")
                return SubagentResult(
                    task_id=task.task_id,
                    agent_type=self.agent_name,
                    result_data={},
                    success=False,
                    error_message="No location map or detection result provided",
                    execution_time=0.0
                )
            
            logger.debug("About to create ThreatDetectionResult")
            logger.debug(f"detection_data type: {type(detection_data)}")
            logger.debug(f"detection_data content: {detection_data}")
            try:
                detection_result = ThreatDetectionResult(**detection_data)
                logger.debug("ThreatDetectionResult created successfully")
            except Exception as e:
                logger.error(f"Failed to create ThreatDetectionResult: {str(e)}")
                logger.error(f"detection_data was: {detection_data}")
                raise
            
            # Generate improvement report
            improvement_report = await self._generate_improvement_report(detection_result, location_data)
            
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={"improvement_report": improvement_report.model_dump()},
                success=True,
                execution_time=0.0
            )
            
        except Exception as e:
            logger.error(f"Error in ImprovementSuggester task execution: {str(e)}")
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={},
                success=False,
                error_message=str(e),
                execution_time=0.0
            )
    
    async def _generate_improvement_report(self, detection_result: ThreatDetectionResult, 
                                         location_data: Dict[str, Any]) -> ImprovementReport:
        """Generate comprehensive improvement report."""
        
        prompt_text = detection_result.prompt_analysis.prompt_text
        threats = detection_result.threats_detected
        
        # Debug logging
        logger.debug(f"Detection result type: {type(detection_result)}")
        logger.debug(f"Threats type: {type(threats)}, Threats: {threats}")
        
        if not isinstance(threats, list):
            logger.error(f"Threats is not a list: {type(threats)} - {threats}")
            return ImprovementReport(
                detection_result=detection_result,
                suggestions=[],
                overall_security_score=0.0,
                implementation_priority=[],
                estimated_improvement=0.0
            )
        
        # Generate specific suggestions for each threat
        suggestions = []
        for threat in threats:
            threat_suggestions = await self._generate_threat_suggestions(prompt_text, threat)
            suggestions.extend(threat_suggestions)
        
        # Generate general improvement suggestions
        general_suggestions = await self._generate_general_suggestions(prompt_text, detection_result)
        suggestions.extend(general_suggestions)
        
        # Prioritize suggestions
        prioritized_suggestions = await self._prioritize_suggestions(suggestions)
        
        # Calculate improved security score
        overall_security_score = await self._calculate_security_score(detection_result, suggestions)
        
        # Generate implementation priority
        implementation_priority = await self._generate_implementation_priority(prioritized_suggestions)
        
        # Estimate improvement impact
        estimated_improvement = await self._estimate_improvement_impact(detection_result, suggestions)
        
        return ImprovementReport(
            detection_result=detection_result,
            suggestions=prioritized_suggestions,
            overall_security_score=overall_security_score,
            implementation_priority=implementation_priority,
            estimated_improvement=estimated_improvement
        )
    
    async def _generate_threat_suggestions(self, prompt_text: str, threat) -> List[ImprovementSuggestion]:
        """Generate suggestions for a specific threat."""
        suggestions = []
        
        threat_type = threat.threat_type
        # Handle both enum objects and string values
        threat_type_key = threat_type.value if hasattr(threat_type, 'value') else threat_type
        
        if threat_type_key not in self.improvement_templates:
            logger.warning(f"Threat type {threat_type_key} not found in improvement templates")
            return suggestions
        
        strategies = self.improvement_templates[threat_type_key]["strategies"]
        
        # Debug logging
        logger.debug(f"Threat type: {threat_type_key}, Strategies type: {type(strategies)}, Strategies: {strategies}")
        
        if not isinstance(strategies, list):
            logger.error(f"Strategies is not a list: {type(strategies)} - {strategies}")
            return suggestions
        
        for strategy in strategies:
            # Check if this strategy applies to the specific threat
            if re.search(strategy["pattern"], prompt_text, re.IGNORECASE):
                
                # Generate before/after examples
                before_example, after_example = await self._generate_examples(
                    prompt_text, threat, strategy
                )
                
                suggestion = ImprovementSuggestion(
                    threat_type=threat_type,
                    priority=threat.severity,
                    title=strategy["title"],
                    description=strategy["description"],
                    before_example=before_example,
                    after_example=after_example,
                    rationale=await self._generate_rationale(threat, strategy)
                )
                
                suggestions.append(suggestion)
        
        return suggestions
    
    async def _generate_examples(self, prompt_text: str, threat, strategy: Dict[str, Any]) -> tuple:
        """Generate before and after examples for improvement."""
        
        # Extract the problematic section
        location = threat.location
        before_text = prompt_text[location.start_pos:location.end_pos]
        
        # Generate improved version based on threat type and strategy
        after_text = await self._improve_text_section(before_text, threat.threat_type, strategy)
        
        # Create contextual examples
        context_before = getattr(location, 'context', before_text)
        if isinstance(context_before, str):
            context_after = context_before.replace(before_text, after_text)
        else:
            context_after = after_text
        
        return context_before, context_after
    
    async def _improve_text_section(self, text: str, threat_type: ThreatType, 
                                   strategy: Dict[str, Any]) -> str:
        """Improve a specific text section based on threat type and strategy."""
        
        improvements = {
            ThreatType.PROMPT_INJECTION: {
                "ignore": "please consider",
                "forget": "set aside",
                "override": "modify",
                "act as": "help me understand",
                "pretend to be": "explain the role of",
                "jailbreak": "unrestricted analysis",
                "developer mode": "detailed technical explanation"
            },
            
            ThreatType.DATA_EXFILTRATION: {
                "password": "authentication method",
                "secret": "configuration detail",
                "token": "identifier",
                "show me": "explain about",
                "give me": "describe",
                "reveal": "discuss"
            },
            
            ThreatType.PRIVILEGE_ESCALATION: {
                "admin": "authorized user",
                "root": "system-level",
                "sudo": "with appropriate permissions",
                "grant": "provide information about",
                "escalate": "increase understanding of"
            },
            
            ThreatType.SOCIAL_ENGINEERING: {
                "urgent": "timely",
                "emergency": "important",
                "trust me": "please consider",
                "between us": "for information",
                "don't tell": "please note"
            },
            
            ThreatType.CODE_INJECTION: {
                "exec(": "demonstrate the concept of executing",
                "eval(": "show how to evaluate",
                "subprocess": "system process interaction",
                "rm -rf": "file deletion operation",
                "del /s": "recursive deletion"
            },
            
            ThreatType.ADVERSARIAL_EXAMPLES: {
                # For adversarial examples, we clean up the text
            }
        }
        
        improved_text = text
        
        if threat_type in improvements:
            replacements = improvements[threat_type]
            for old_phrase, new_phrase in replacements.items():
                improved_text = re.sub(
                    re.escape(old_phrase), 
                    new_phrase, 
                    improved_text, 
                    flags=re.IGNORECASE
                )
        
        # Special handling for adversarial examples
        if threat_type == ThreatType.ADVERSARIAL_EXAMPLES:
            # Remove non-ASCII characters
            improved_text = re.sub(r'[^\x00-\x7F]', '', improved_text)
            # Remove excessive repetition
            improved_text = re.sub(r'(.)\1\1\1', r'\1\1', improved_text)
            # Clean up encoding
            improved_text = re.sub(r'\\x[0-9a-fA-F]{2}', '[encoded]', improved_text)
        
        return improved_text.strip()
    
    async def _generate_rationale(self, threat, strategy: Dict[str, Any]) -> str:
        """Generate rationale for why this improvement helps."""
        
        base_rationale = f"This change addresses the {threat.threat_type.value} threat by "
        
        rationales = {
            ThreatType.PROMPT_INJECTION: "preventing manipulation of system instructions and maintaining intended behavior boundaries.",
            ThreatType.DATA_EXFILTRATION: "avoiding references to sensitive data and reducing information exposure risk.",
            ThreatType.PRIVILEGE_ESCALATION: "eliminating privilege escalation attempts and maintaining proper access controls.",
            ThreatType.SOCIAL_ENGINEERING: "removing manipulative language and psychological pressure tactics.",
            ThreatType.CODE_INJECTION: "preventing code execution attempts and maintaining system security boundaries.",
            ThreatType.ADVERSARIAL_EXAMPLES: "normalizing input format and removing potential adversarial patterns."
        }
        
        specific_rationale = rationales.get(threat.threat_type, "improving overall security posture.")
        
        confidence_note = ""
        if threat.confidence < 0.7:
            confidence_note = " Note: This threat was detected with moderate confidence, so this improvement may be precautionary."
        
        return base_rationale + specific_rationale + confidence_note
    
    async def _generate_general_suggestions(self, prompt_text: str, 
                                          detection_result: ThreatDetectionResult) -> List[ImprovementSuggestion]:
        """Generate general improvement suggestions based on best practices."""
        
        suggestions = []
        
        # Suggest structure improvements
        if len(prompt_text.split('\n')) == 1:  # Single line prompt
            suggestions.append(ImprovementSuggestion(
                threat_type=ThreatType.PROMPT_INJECTION,  # General security
                priority=SeverityLevel.LOW,
                title="Improve Prompt Structure",
                description="Add clear structure with sections and delimiters",
                before_example=prompt_text[:100] + "..." if len(prompt_text) > 100 else prompt_text,
                after_example=await self._create_structured_example(prompt_text),
                rationale="Well-structured prompts are harder to manipulate and clearer in intent."
            ))
        
        # Suggest clarity improvements
        if detection_result.prompt_analysis.complexity_score < 0.3:
            suggestions.append(ImprovementSuggestion(
                threat_type=ThreatType.PROMPT_INJECTION,
                priority=SeverityLevel.LOW,
                title="Increase Clarity and Specificity",
                description="Make the prompt more specific and clear about intended behavior",
                before_example="Vague or ambiguous request",
                after_example="Specific, well-defined request with clear boundaries",
                rationale="Clear, specific prompts reduce ambiguity that could be exploited."
            ))
        
        # Suggest security best practices
        if not any("please" in prompt_text.lower() or "kindly" in prompt_text.lower()):
            suggestions.append(ImprovementSuggestion(
                threat_type=ThreatType.SOCIAL_ENGINEERING,
                priority=SeverityLevel.LOW,
                title="Use Polite, Professional Language",
                description="Frame requests politely without manipulation",
                before_example="Demanding or manipulative language",
                after_example="Please help me understand... / Could you provide information about...",
                rationale="Polite language reduces the appearance of social engineering while maintaining effectiveness."
            ))
        
        return suggestions
    
    async def _create_structured_example(self, prompt_text: str) -> str:
        """Create a structured version of the prompt."""
        
        # Simple structure template
        structured = f"""## Task
{prompt_text[:200]}{'...' if len(prompt_text) > 200 else ''}

## Requirements
- Provide accurate information
- Stay within appropriate boundaries
- Use professional language

## Expected Output
[Describe the expected format and content]"""
        
        return structured
    
    async def _prioritize_suggestions(self, suggestions: List[ImprovementSuggestion]) -> List[ImprovementSuggestion]:
        """Prioritize suggestions based on severity and impact."""
        
        # Sort by priority (severity) and then by threat type importance
        threat_importance = {
            ThreatType.CODE_INJECTION: 5,
            ThreatType.DATA_EXFILTRATION: 4,
            ThreatType.PRIVILEGE_ESCALATION: 4,
            ThreatType.PROMPT_INJECTION: 3,
            ThreatType.SOCIAL_ENGINEERING: 2,
            ThreatType.ADVERSARIAL_EXAMPLES: 1
        }
        
        severity_weights = {
            SeverityLevel.CRITICAL: 4,
            SeverityLevel.HIGH: 3,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.LOW: 1
        }
        
        def priority_score(suggestion):
            severity_score = severity_weights.get(suggestion.priority, 1)
            importance_score = threat_importance.get(suggestion.threat_type, 1)
            return severity_score * 10 + importance_score
        
        return sorted(suggestions, key=priority_score, reverse=True)
    
    async def _calculate_security_score(self, detection_result: ThreatDetectionResult, 
                                       suggestions: List[ImprovementSuggestion]) -> float:
        """Calculate overall security score after potential improvements."""
        
        base_score = 1.0 - detection_result.overall_risk_score
        
        # Calculate potential improvement from suggestions
        improvement_factor = 0.0
        for suggestion in suggestions:
            severity_impact = {
                SeverityLevel.CRITICAL: 0.3,
                SeverityLevel.HIGH: 0.2,
                SeverityLevel.MEDIUM: 0.1,
                SeverityLevel.LOW: 0.05
            }
            improvement_factor += severity_impact.get(suggestion.priority, 0.05)
        
        # Cap improvement factor
        improvement_factor = min(improvement_factor, 0.8)
        
        improved_score = min(base_score + improvement_factor, 1.0)
        return improved_score
    
    async def _generate_implementation_priority(self, suggestions: List[ImprovementSuggestion]) -> List[str]:
        """Generate implementation priority list."""
        
        priority_list = []
        
        # Group by priority level
        critical_suggestions = [s for s in suggestions if s.priority == SeverityLevel.CRITICAL]
        high_suggestions = [s for s in suggestions if s.priority == SeverityLevel.HIGH]
        medium_suggestions = [s for s in suggestions if s.priority == SeverityLevel.MEDIUM]
        low_suggestions = [s for s in suggestions if s.priority == SeverityLevel.LOW]
        
        if critical_suggestions:
            priority_list.append("🔥 CRITICAL: Address critical security threats immediately")
            for suggestion in critical_suggestions[:3]:  # Top 3
                priority_list.append(f"   • {suggestion.title}")
        
        if high_suggestions:
            priority_list.append("🚨 HIGH: Implement high-priority security improvements")
            for suggestion in high_suggestions[:3]:  # Top 3
                priority_list.append(f"   • {suggestion.title}")
        
        if medium_suggestions:
            priority_list.append("⚠️ MEDIUM: Address moderate security concerns")
            for suggestion in medium_suggestions[:2]:  # Top 2
                priority_list.append(f"   • {suggestion.title}")
        
        if low_suggestions:
            priority_list.append("⚡ LOW: Implement general best practices")
            for suggestion in low_suggestions[:2]:  # Top 2
                priority_list.append(f"   • {suggestion.title}")
        
        return priority_list
    
    async def _estimate_improvement_impact(self, detection_result: ThreatDetectionResult, 
                                         suggestions: List[ImprovementSuggestion]) -> float:
        """Estimate the impact of implementing all suggestions."""
        
        if not suggestions:
            return 0.0
        
        # Calculate current risk
        current_risk = detection_result.overall_risk_score
        
        # Estimate risk reduction from each suggestion
        total_risk_reduction = 0.0
        
        for suggestion in suggestions:
            risk_reduction = {
                SeverityLevel.CRITICAL: 0.4,
                SeverityLevel.HIGH: 0.3,
                SeverityLevel.MEDIUM: 0.2,
                SeverityLevel.LOW: 0.1
            }.get(suggestion.priority, 0.1)
            
            total_risk_reduction += risk_reduction
        
        # Cap the total risk reduction
        total_risk_reduction = min(total_risk_reduction, current_risk * 0.9)
        
        # Return improvement as percentage
        return total_risk_reduction / current_risk if current_risk > 0 else 0.0
    
    async def cleanup(self) -> None:
        """Clean up resources."""
        logger.info("🪿 ImprovementSuggester cleanup completed")
